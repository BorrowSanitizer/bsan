//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "bsan_allocator.h"
#include "bsan.h"
#include "bsan_flags.h"
#include "bsan_shadow.h"
#include "bsan_thread.h"
#include "sanitizer_common/sanitizer_allocator.h"
#include "sanitizer_common/sanitizer_allocator_checks.h"
#include "sanitizer_common/sanitizer_allocator_interface.h"
#include "sanitizer_common/sanitizer_allocator_report.h"
#include "sanitizer_common/sanitizer_errno.h"

using namespace __borsan;

static uptr max_malloc_size;
const uptr kMaxAllowedMallocSize = 1ULL << 40;

namespace {
static Allocator allocator;
static AllocatorCache fallback_allocator_cache;
static StaticSpinMutex fallback_mutex;
} // namespace

namespace {
static RustAllocator rust_allocator;
static RustAllocatorCache fallback_rust_allocator_cache;
static StaticSpinMutex fallback_rust_mutex;
static uptr max_rust_malloc_size;
} // namespace

namespace __borsan {
bool ShadowedMetadata::ContainsProvenance() {
  return atomic_load(&this->rc_, memory_order_relaxed) != 0;
}

void ShadowedMetadata::SetContainsProvenance(bool value) {
  if (!atomic_load(&this->rc_, memory_order_relaxed) == value)
    atomic_store(&this->rc_, value, memory_order_relaxed);
}
} // namespace __borsan

void __borsan::InitializeRustAllocator() {
  rust_allocator.Init(common_flags()->allocator_release_to_os_interval_ms);
  if (common_flags()->max_allocation_size_mb)
    max_rust_malloc_size = Min(common_flags()->max_allocation_size_mb << 20,
                               kMaxAllowedMallocSize);
  else
    max_rust_malloc_size = kMaxAllowedMallocSize;
}

void __borsan::LockRustAllocator() SANITIZER_NO_THREAD_SAFETY_ANALYSIS {
  fallback_rust_mutex.Lock();
  rust_allocator.ForceLock();
}

void __borsan::UnlockRustAllocator() SANITIZER_NO_THREAD_SAFETY_ANALYSIS {
  rust_allocator.ForceUnlock();
  fallback_rust_mutex.Unlock();
}

void __borsan::CommitBackRustCache(RustAllocatorCache *cache) {
  rust_allocator.SwallowCache(cache);
}

void __borsan::InitializeShadowedAllocator() {
  SetAllocatorMayReturnNull(common_flags()->allocator_may_return_null);
  allocator.Init(common_flags()->allocator_release_to_os_interval_ms);
  if (common_flags()->max_allocation_size_mb)
    max_malloc_size = Min(common_flags()->max_allocation_size_mb << 20,
                          kMaxAllowedMallocSize);
  else
    max_malloc_size = kMaxAllowedMallocSize;
}

void __borsan::LockShadowedAllocator() { allocator.ForceLock(); }

void __borsan::UnlockShadowedAllocator() { allocator.ForceUnlock(); }

void __borsan::CommitBackShadowedCache(AllocatorCache *cache) {
  allocator.SwallowCache(cache);
}

static void *BsanAllocate(uptr size, uptr alignment, bool zeroise) {
  if (size > max_malloc_size) {
    if (AllocatorMayReturnNull()) {
      Report("WARNING: BorrowSanitizer failed to allocate 0x%zx bytes\n", size);
      return nullptr;
    }
    UNINITIALIZED BufferedStackTrace stack;
    ReportAllocationSizeTooBig(size, max_malloc_size, &stack);
  }
  if (UNLIKELY(IsRssLimitExceeded())) {
    if (AllocatorMayReturnNull())
      return nullptr;
    UNINITIALIZED BufferedStackTrace stack;
    ReportRssLimitExceeded(&stack);
  }
  BsanThread *t = CurrentThread();
  void *allocated;
  if (t) {
    AllocatorCache *cache = t->allocator_cache();
    allocated = allocator.Allocate(cache, size, alignment);
  } else {
    SpinMutexLock l(&fallback_mutex);
    AllocatorCache *cache = &fallback_allocator_cache;
    allocated = allocator.Allocate(cache, size, alignment);
  }
  if (UNLIKELY(!allocated)) {
    SetAllocatorOutOfMemory();
    if (AllocatorMayReturnNull())
      return nullptr;
    UNINITIALIZED BufferedStackTrace stack;
    ReportOutOfMemory(size, &stack);
  }
  ShadowedMetadata *meta =
      reinterpret_cast<ShadowedMetadata *>(allocator.GetMetaData(allocated));
  meta->requested_size = size;
  if (zeroise) {
    internal_memset(allocated, 0, size);
  }
  return allocated;
}

void __borsan::bsan_deallocate(void *p) {
  CHECK(p);
  ShadowedMetadata *meta =
      reinterpret_cast<ShadowedMetadata *>(allocator.GetMetaData(p));
  if (meta->ContainsProvenance()) {
    BlockGC gc;
    ClearShadow(p, meta->requested_size);
  }
  meta->requested_size = 0;
  meta->SetContainsProvenance(false);
  BsanThread *t = CurrentThread();
  if (t) {
    AllocatorCache *cache = t->allocator_cache();
    allocator.Deallocate(cache, p);
  } else {
    SpinMutexLock l(&fallback_mutex);
    AllocatorCache *cache = &fallback_allocator_cache;
    allocator.Deallocate(cache, p);
  }
}

void *__borsan::RustAlloc(uptr size, uptr alignment) {
  if (UNLIKELY(size > max_rust_malloc_size)) {
    if (AllocatorMayReturnNull()) {
      Report("WARNING: BorrowSanitizer failed to allocate 0x%zx bytes\n", size);
      return nullptr;
    }
    UNINITIALIZED BufferedStackTrace stack;
    ReportAllocationSizeTooBig(size, max_rust_malloc_size, &stack);
  }
  if (UNLIKELY(!IsPowerOfTwo(alignment))) {
    if (AllocatorMayReturnNull())
      return nullptr;
    UNINITIALIZED BufferedStackTrace stack;
    ReportInvalidAllocationAlignment(alignment, &stack);
  }
  if (UNLIKELY(IsRssLimitExceeded())) {
    if (AllocatorMayReturnNull())
      return nullptr;
    UNINITIALIZED BufferedStackTrace stack;
    ReportRssLimitExceeded(&stack);
  }
  BsanThread *t = CurrentThread();
  void *allocated;
  if (t) {
    allocated =
        rust_allocator.Allocate(t->rust_allocator_cache(), size, alignment);
  } else {
    SpinMutexLock l(&fallback_rust_mutex);
    allocated = rust_allocator.Allocate(&fallback_rust_allocator_cache, size,
                                        alignment);
  }
  if (UNLIKELY(!allocated)) {
    SetAllocatorOutOfMemory();
    if (AllocatorMayReturnNull())
      return nullptr;
    UNINITIALIZED BufferedStackTrace stack;
    ReportOutOfMemory(size, &stack);
  }
  return allocated;
}

void __borsan::RustDealloc(void *p) {
  CHECK(p);
  BsanThread *t = CurrentThread();
  if (t) {
    rust_allocator.Deallocate(t->rust_allocator_cache(), p);
  } else {
    SpinMutexLock l(&fallback_rust_mutex);
    rust_allocator.Deallocate(&fallback_rust_allocator_cache, p);
  }
}

uptr __borsan::bsan_mz_size(const void *p) {
  if (!p)
    return 0;
  if (ShadowedMetadata *meta = GetAllocMetaData(p)) {
    return meta->requested_size;
  }
  return 0;
}

ShadowedMetadata *__borsan::GetAllocMetaData(const void *p) {
  if (!p)
    return nullptr;
  void *beg = allocator.GetBlockBegin(p);
  if (!beg)
    return nullptr;
  return reinterpret_cast<ShadowedMetadata *>(allocator.GetMetaData(beg));
}

static void *BsanReallocate(void *old_p, uptr new_size, uptr alignment) {
  ShadowedMetadata *meta =
      reinterpret_cast<ShadowedMetadata *>(allocator.GetMetaData(old_p));
  uptr old_size = meta->requested_size;
  uptr actually_allocated_size = allocator.GetActuallyAllocatedSize(old_p);
  if (new_size <= actually_allocated_size) {
    if (new_size < old_size && meta->ContainsProvenance()) {
      // If the allocation is shrinking, then clear any
      // provenance within the tail.
      BlockGC gc;
      ClearShadow((u8 *)old_p + new_size, old_size - new_size);
    }
    meta->requested_size = new_size;
    return old_p;
  }
  uptr memcpy_size = Min(new_size, old_size);
  void *new_p = BsanAllocate(new_size, alignment, false /*zeroise*/);
  if (new_p) {
    internal_memcpy(new_p, old_p, memcpy_size);
    TransferShadow(new_p, old_p, memcpy_size);
    bsan_deallocate(old_p);
  }
  return new_p;
}

static void *BsanCalloc(uptr nmemb, uptr size) {
  if (UNLIKELY(CheckForCallocOverflow(size, nmemb))) {
    if (AllocatorMayReturnNull())
      return nullptr;
    UNINITIALIZED BufferedStackTrace stack;
    ReportCallocOverflow(nmemb, size, &stack);
  }
  return BsanAllocate(nmemb * size, sizeof(u64), true /*zeroise*/);
}

static const void *AllocationBegin(const void *p) {
  if (!p)
    return nullptr;
  void *beg = allocator.GetBlockBegin(p);
  if (!beg)
    return nullptr;
  ShadowedMetadata *b = (ShadowedMetadata *)allocator.GetMetaData(beg);
  if (!b)
    return nullptr;
  if (b->requested_size == 0)
    return nullptr;
  return (const void *)beg;
}

static uptr AllocationSize(const void *p) {
  if (!p)
    return 0;
  const void *beg = allocator.GetBlockBegin(p);
  if (beg != p)
    return 0;
  ShadowedMetadata *b = (ShadowedMetadata *)allocator.GetMetaData(p);
  return b->requested_size;
}

static uptr AllocationSizeFast(const void *p) {
  return reinterpret_cast<ShadowedMetadata *>(allocator.GetMetaData(p))
      ->requested_size;
}

namespace __borsan {

bool IsHeapAddr(void *addr) { return allocator.PointerIsMine(addr); }

bool IsHeapAddr(uptr addr) { return IsHeapAddr((void *)addr); }

void *bsan_malloc(uptr size) {
  return SetErrnoOnNull(BsanAllocate(size, sizeof(u64), false /*zeroise*/));
}

void *bsan_calloc(uptr nmemb, uptr size) {
  return SetErrnoOnNull(BsanCalloc(nmemb, size));
}

void *bsan_realloc(void *ptr, uptr size) {
  if (!ptr)
    return SetErrnoOnNull(BsanAllocate(size, sizeof(u64), false /*zeroise*/));
  if (size == 0) {
    bsan_deallocate(ptr);
    return nullptr;
  }
  return SetErrnoOnNull(BsanReallocate(ptr, size, sizeof(u64)));
}

void *bsan_reallocarray(void *ptr, uptr nmemb, uptr size) {
  if (UNLIKELY(CheckForCallocOverflow(size, nmemb))) {
    errno = errno_ENOMEM;
    if (AllocatorMayReturnNull())
      return nullptr;
    UNINITIALIZED BufferedStackTrace stack;
    ReportReallocArrayOverflow(nmemb, size, &stack);
  }
  return bsan_realloc(ptr, nmemb * size);
}

void *bsan_valloc(uptr size) {
  return SetErrnoOnNull(
      BsanAllocate(size, GetPageSizeCached(), false /*zeroise*/));
}

void *bsan_pvalloc(uptr size) {
  uptr page_size = GetPageSizeCached();
  if (UNLIKELY(CheckForPvallocOverflow(size, page_size))) {
    errno = errno_ENOMEM;
    if (AllocatorMayReturnNull())
      return nullptr;
    UNINITIALIZED BufferedStackTrace stack;
    ReportPvallocOverflow(size, &stack);
  }
  // pvalloc(0) should allocate one page.
  size = size ? RoundUpTo(size, page_size) : page_size;
  return SetErrnoOnNull(BsanAllocate(size, page_size, false /*zeroise*/));
}

void *bsan_aligned_alloc(uptr alignment, uptr size) {
  if (UNLIKELY(!CheckAlignedAllocAlignmentAndSize(alignment, size))) {
    errno = errno_EINVAL;
    if (AllocatorMayReturnNull())
      return nullptr;
    UNINITIALIZED BufferedStackTrace stack;
    ReportInvalidAlignedAllocAlignment(size, alignment, &stack);
  }
  return SetErrnoOnNull(BsanAllocate(size, alignment, false /*zeroise*/));
}

void *bsan_memalign(uptr alignment, uptr size) {
  if (UNLIKELY(!IsPowerOfTwo(alignment))) {
    errno = errno_EINVAL;
    if (AllocatorMayReturnNull())
      return nullptr;
    UNINITIALIZED BufferedStackTrace stack;
    ReportInvalidAllocationAlignment(alignment, &stack);
  }
  return SetErrnoOnNull(BsanAllocate(size, alignment, false /*zeroise*/));
}

int bsan_posix_memalign(void **memptr, uptr alignment, uptr size) {
  if (UNLIKELY(!CheckPosixMemalignAlignment(alignment))) {
    if (AllocatorMayReturnNull())
      return errno_EINVAL;
    UNINITIALIZED BufferedStackTrace stack;
    ReportInvalidPosixMemalignAlignment(alignment, &stack);
  }
  void *ptr = BsanAllocate(size, alignment, false /*zeroise*/);
  if (UNLIKELY(!ptr))
    // OOM error is already taken care of by BsanAllocate.
    return errno_ENOMEM;
  CHECK(IsAligned((uptr)ptr, alignment));
  *memptr = ptr;
  return 0;
}

} // end namespace __borsan

extern "C" {
uptr __sanitizer_get_current_allocated_bytes() {
  uptr stats[AllocatorStatCount];
  allocator.GetStats(stats);
  return stats[AllocatorStatAllocated];
}

uptr __sanitizer_get_heap_size() {
  uptr stats[AllocatorStatCount];
  allocator.GetStats(stats);
  return stats[AllocatorStatMapped];
}

uptr __sanitizer_get_free_bytes() { return 1; }

uptr __sanitizer_get_unmapped_bytes() { return 1; }

uptr __sanitizer_get_estimated_allocated_size(uptr size) { return size; }

int __sanitizer_get_ownership(const void *p) { return AllocationSize(p) != 0; }

const void *__sanitizer_get_allocated_begin(const void *p) {
  return AllocationBegin(p);
}

uptr __sanitizer_get_allocated_size(const void *p) { return AllocationSize(p); }

uptr __sanitizer_get_allocated_size_fast(const void *p) {
  DCHECK_EQ(p, __sanitizer_get_allocated_begin(p));
  uptr ret = AllocationSizeFast(p);
  DCHECK_EQ(ret, __sanitizer_get_allocated_size(p));
  return ret;
}
}