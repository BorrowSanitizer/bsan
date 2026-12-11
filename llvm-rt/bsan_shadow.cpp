//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "bsan_shadow.h"
#include "bsan.h"
#include "bsan_interface_internal.h"
#include "sanitizer_common/sanitizer_common.h"
#include "sanitizer_common/sanitizer_posix.h"

#if SANITIZER_LINUX
#include <sys/mman.h>
#include <sys/personality.h>
#endif

// TODO: CheckMemoryLayout is based on MSAN.
// Consider refactoring these into a shared implementation.
static void CheckMemoryLayout() {
  uptr prev_end = 0;
  for (unsigned i = 0; i < kMemoryLayoutSize; ++i) {
    uptr start = kMemoryLayout[i].start;
    uptr end = kMemoryLayout[i].end;
    MappingDesc::Type type = kMemoryLayout[i].type;
    CHECK_LT(start, end);
    CHECK_EQ(prev_end, start);
    CHECK(addr_is_type(start, type));
    CHECK(addr_is_type((start + end) / 2, type));
    CHECK(addr_is_type(end - 1, type));
    if (type == MappingDesc::APP) {
      uptr addr = start;
      CHECK(MEM_IS_SHADOW(MEM_TO_SHADOW(addr)));
      CHECK(MEM_IS_ORIGIN(MEM_TO_ORIGIN(addr)));
      CHECK_EQ(MEM_TO_ORIGIN(addr), SHADOW_TO_ORIGIN(MEM_TO_SHADOW(addr)));

      addr = (start + end) / 2;
      CHECK(MEM_IS_SHADOW(MEM_TO_SHADOW(addr)));
      CHECK(MEM_IS_ORIGIN(MEM_TO_ORIGIN(addr)));
      CHECK_EQ(MEM_TO_ORIGIN(addr), SHADOW_TO_ORIGIN(MEM_TO_SHADOW(addr)));

      addr = end - 1;
      CHECK(MEM_IS_SHADOW(MEM_TO_SHADOW(addr)));
      CHECK(MEM_IS_ORIGIN(MEM_TO_ORIGIN(addr)));
      CHECK_EQ(MEM_TO_ORIGIN(addr), SHADOW_TO_ORIGIN(MEM_TO_SHADOW(addr)));
    }
    prev_end = end;
  }
}

// TODO: CheckMemoryRangeAvailability is based on MSAN.
// Consider refactoring these into a shared implementation.
static bool CheckMemoryRangeAvailability(uptr beg, uptr size, bool verbose,
                                         const char *name) {
  if (size > 0) {
    uptr end = beg + size - 1;
    if (!MemoryRangeIsAvailable(beg, end)) {
      if (verbose)
        Printf("FATAL: BorrowSanitizer: memory range %p - %p is not available "
               "(%s).\n",
               (void *)beg, (void *)end, name);
      return false;
    }
  }
  return true;
}

static bool ProtectMemoryRange(uptr beg, uptr size, const char *name) {
  if (size > 0) {
    void *addr = MmapFixedNoAccess(beg, size, name);
    if (beg == 0 && addr) {
      // Depending on the kernel configuration, we may not
      // be able to protect the page at address zero.
      uptr gap = 16 * GetPageSizeCached();
      beg += gap;
      size -= gap;
      addr = MmapFixedNoAccess(beg, size, name);
    }
    if ((uptr)addr != beg) {
      uptr end = beg + size - 1;
      Printf("FATAL: BorrowSanitizer: cannot protect memory range %p - %p "
             "(%s).\n",
             (void *)beg, (void *)end, name);
      return false;
    }
  }
  return true;
}

static bool InitShadow(bool init_origins, bool dry_run) {
  // Let user know mapping parameters first.
  VPrintf(1, "bsan_init %p\n", (void *)&__bsan_init);
  for (unsigned i = 0; i < kMemoryLayoutSize; ++i)
    VPrintf(1, "%s: %zx - %zx\n", kMemoryLayout[i].name, kMemoryLayout[i].start,
            kMemoryLayout[i].end - 1);

  // Verify the memory layout is internally consistent and that the
  // application-to-shadow/origin mappings stay within their regions.
  CheckMemoryLayout();

  if (!MEM_IS_APP(&__bsan_init)) {
    if (!dry_run)
      Printf("FATAL: BorrowSanitizer: code %p is out of application range."
             "Non-PIE build?\n",
             (void *)&__bsan_init);
    return false;
  }

  const uptr max_virt_addr = GetMaxUserVirtualAddress();

  for (unsigned i = 0; i < kMemoryLayoutSize; ++i) {
    uptr start = kMemoryLayout[i].start;
    uptr end = kMemoryLayout[i].end;
    uptr size = end - start;
    MappingDesc::Type type = kMemoryLayout[i].type;

    // Check if the segment should be mapped based on platform constraints.
    if (start >= max_virt_addr)
      continue;

    bool map = type == MappingDesc::SHADOW || type == MappingDesc::METADATA ||
               (init_origins && type == MappingDesc::ORIGIN);
    bool protect = type == MappingDesc::INVALID ||
                   (!init_origins && type == MappingDesc::ORIGIN);
    CHECK(!(map && protect));
    if (!map && !protect) {
      CHECK(type == MappingDesc::APP || type == MappingDesc::ALLOCATOR);

      if (dry_run && type == MappingDesc::ALLOCATOR &&
          !CheckMemoryRangeAvailability(start, size, !dry_run,
                                        kMemoryLayout[i].name))
        return false;
    }
    if (map) {
      if (dry_run && !CheckMemoryRangeAvailability(start, size, !dry_run,
                                                   kMemoryLayout[i].name))
        return false;
      if (!dry_run &&
          !MmapFixedSuperNoReserve(start, size, kMemoryLayout[i].name)) {
        Printf("FATAL: BorrowSanitizer: failed to map memory range %p - %p "
               "(%s).\n",
               (void *)start, (void *)(end - 1), kMemoryLayout[i].name);
        return false;
      }
      if (!dry_run && common_flags()->use_madv_dontdump)
        DontDumpShadowMemory(start, size);
    }
    if (protect) {
      if (dry_run && !CheckMemoryRangeAvailability(start, size, !dry_run,
                                                   kMemoryLayout[i].name))
        return false;
      if (!dry_run && !ProtectMemoryRange(start, size, kMemoryLayout[i].name))
        return false;
    }
  }

  return true;
}

static void ReportUnavailableMemoryRegions(bool init_origins) {
  const uptr max_virtual_addr = GetMaxUserVirtualAddress();
  for (unsigned i = 0; i < kMemoryLayoutSize; ++i) {
    uptr start = kMemoryLayout[i].start;
    uptr end = kMemoryLayout[i].end;
    uptr size = end - start;
    MappingDesc::Type type = kMemoryLayout[i].type;

    if (start >= max_virtual_addr)
      continue;

    bool map = type == MappingDesc::SHADOW || type == MappingDesc::METADATA ||
               (init_origins && type == MappingDesc::ORIGIN);
    bool protect = type == MappingDesc::INVALID ||
                   (!init_origins && type == MappingDesc::ORIGIN);
    if (!map && !protect) {
      if (type == MappingDesc::ALLOCATOR)
        CheckMemoryRangeAvailability(start, size, true, kMemoryLayout[i].name);
      continue;
    }
    CheckMemoryRangeAvailability(start, size, true, kMemoryLayout[i].name);
  }
}

namespace __bsan {
bool InitShadowWithReExec() {
  bool init_origins = true;
  // Start with dry run: check layout is ok, but don't print warnings because
  // warning messages will cause tests to fail (even if we successfully re-exec
  // after the warning).
  bool success = InitShadow(init_origins, true);
  if (!success) {
#if SANITIZER_LINUX
    // Perhaps ASLR entropy is too high. If ASLR is enabled, re-exec without it.
    int old_personality = personality(0xffffffff);
    bool personality_failed = (old_personality == -1);
    bool aslr_on =
        !personality_failed && ((old_personality & ADDR_NO_RANDOMIZE) == 0);
    if (aslr_on) {
      VReport(1, "WARNING: BorrowSanitizer: memory layout is incompatible, "
                 "possibly due to high-entropy ASLR.\n");
      personality_failed =
          personality(old_personality | ADDR_NO_RANDOMIZE) == -1;
      if (personality_failed) {
        VReport(1,
                "Failed to disable ASLR, `personality` syscall returned -1.\n"
                "It may have been blocked by a security setting if "
                "BorrowSanitizer is running in a containerized environment.\n"
                "Reducing ASLR entropy is preferable. Trying again...\n");
      } else {
        VReport(1, "Re-executing with a fixed virtual address space.\n"
                   "Reducing ASLR entropy is preferable.\n");
      }
      ReExec();
    }
#endif
    ReportUnavailableMemoryRegions(init_origins);
    return false;
  }

  // The earlier dry run didn't actually map or protect anything. Run again in
  // non-dry run mode.
  return InitShadow(init_origins, false);
}

// Clears the provenance in `slot` if its pointer overlaps [dst, dst + size).
ALWAYS_INLINE static void ClearIfOverlapping(ProvenanceSlot slot, uptr dst,
                                             uptr size) {
  if (slot.raw_tag() == 0)
    return;
  uptr start = slot.addr() + slot.shift();
  if (start < dst + size && start + kMinProvAlignment > dst)
    slot.Clear();
}

// Copies provenance into the destination slot, `dest_slot`, from its
// corresponding slot within the source range. If `kAligned` is true, then the
// source and destination ranges must have the same alignment. Otherwise, one of
// two source slots could correspond to the destination slot, depending on the
// alignment of any pointer stored within that range.
template <bool kAligned>
ALWAYS_INLINE static void TransferSlot(ProvenanceSlot dest_slot,
                                       uptr dest_start_addr,
                                       uptr src_start_addr, uptr size) {
  DCHECK(kAligned && SHIFT_OF(dest_start_addr) == SHIFT_OF(src_start_addr));
  // Each slot in the destination corresponds
  // to at most 8 bytes of the source: (0, 8]
  uptr src_lo = (slot.addr() + src_start_addr) - dest_start_addr;
  // The maximum address where we can transfer a slot.
  // For example, if we are copying 8 bytes, then we
  // can only copy a full pointer if we are starting
  // at the 0th byte.
  uptr src_max = src_start_addr + size - (kMinProvAlignment - 1);
  uptr src_ptr_addr = 0;
  if constexpr (kAligned) {
    // When the source and destination are equally
    // aligned, `src_lo` is itself a slot, so a pointer
    // can only come from that one slot, and it keeps
    // its offset when it is copied.
    auto src_slot = ProvenanceSlot::FromAligned(src_lo);
    src_ptr_addr = src_slot.ContainsPointerWithin(src_start_addr, src_max);
  } else {
    uptr src_hi = src_lo + kMinProvAlignment;
    // However, the first slot copied might be
    // before the start of the source address.
    // If our destination is unaligned, then our
    // slot will be positioned at `-align_rem`,
    // The inclusive lower bound of the source
    // range is either the low end above, or the
    // start of the source range—whichever is
    // greater.
    uptr lo = Max(src_lo, src_start_addr);
    // The exclusive upper bound of the source
    // range being copied.
    uptr hi = Min(src_hi, src_max);
    if (lo < hi) {
      auto lo_slot = ProvenanceSlot::FromUnaligned(lo);
      auto hi_slot = ProvenanceSlot::FromUnaligned(hi - 1);
      // Since the bounds span 8 bytes, a pointer could
      // begin in either of two source slots.
      src_ptr_addr = lo_slot.ContainsPointerWithin(lo, hi);
      if (hi_slot.addr() != lo_slot.addr()) {
        uptr other = hi_slot.ContainsPointerWithin(lo, hi);
        // If this pointer could correspond to either slot,
        // then we always take the provenance of the higher
        // slot. This is because when we copy provenance, we
        // clear the provenance of a pointers that overlaps
        // with the high end of the range being copied, but
        // we do not clear for the low end of the range.
        // Mostly because this would add a constant overhead
        // for aligned stores in main memory. So if two provenance
        // values correspond to the same slot, we know that either
        // they are both stale values, or the higher one is valid.
        if (other)
          src_ptr_addr = other;
      }
    }
  }
  if (src_ptr_addr) {
    // The pointer keeps its provenance, but it may
    // begin at a different offset within its new slot.
    uptr to = src_ptr_addr + dest_start_addr - src_start_addr;
    Provenance prov = ProvenanceSlot::FromUnaligned(src_ptr_addr).Load();
    slot.Store(prov, SHIFT_OF(to));
  } else {
    ClearIfOverlapping(slot, dest_start_addr, size);
  }
}

// Transfers provenance into every destination slot that
// overlaps `[dest_addr, dest_addr + size)`. Slots are
// visited in the same order as `memmove`, so that
// overlapping source slots are read before they are
// overwritten.
template <bool kAligned>
static void TransferSlots(void *dest, void *src, uptr size) {
  uptr dest_addr = (uptr)dest;
  uptr src_addr = (uptr)src;
  ShadowRange range(dest_addr, size);
  if (dest_addr >= src_addr)
    range = range.Reversed();
  for (ProvenanceSlot slot : range)
    TransferSlot<kAligned>(slot, dest_addr, src_addr, size);
}

void JoinShadow(void *dest, const void *s_shadow, const void *s_origin,
                uptr s_size) {
  // This operation relies on our instrumentation pass
  // to ensure that the source and size are aligned.
  uptr d_aligned = RM_SHIFT(dest);
  BorTag *s_tags = reinterpret_cast<BorTag *>(s_shadow);
  Block **s_blocks = reinterpret_cast<Block **>(s_origin);
  for (uptr i = 0; i * kMinProvAlignment < s_size; i++) {
    ProvenanceSlot::FromAligned(d_aligned + i * kMinProvAlignment)
        .StoreRaw(s_tags[i], s_blocks[i]);
  }
}

void TransferShadow(void *dest, const void *src, uptr size) {
  if (!MEM_IS_APP(dest) || !MEM_IS_APP(src))
    return;
  if (size == 0 || dest == src)
    return;
  // In most cases, the source and destination address
  // have the same alignment. We defer to a fast path
  // which preserves the shift of every provenance value.
  if (SHIFT_OF(src) == SHIFT_OF(dest))
    TransferSlots<true>(dest, src, size);
  else
    // Otherwise, we take a slower path, which consults
    // and adjusts the shift of every provenance value
    // in the source range relative to the destination
    // range.
    TransferSlots<false>(dest, src, size);
}

void ClearShadow(void *dest, uptr size) {
  if (!MEM_IS_APP(dest) || size == 0)
    return;
  uptr dst = (uptr)dest;
  for (ProvenanceSlot slot : ShadowRange(dst, size))
    ClearIfOverlapping(slot, dst, size);
}

// Zeroes the range [beg, end) of shadow memory. Every page
// that lies entirely within the range is dropped instead
// of being written to.
static void ZeroShadowRange(uptr beg, uptr end) {
  uptr page_size = GetPageSizeCached();
  uptr beg_aligned = RoundUpTo(beg, page_size);
  uptr end_aligned = RoundDownTo(end, page_size);
  if (beg_aligned >= end_aligned) {
    internal_memset((void *)beg, 0, end - beg);
    return;
  }
  internal_memset((void *)beg, 0, beg_aligned - beg);
  // Shadow memory is a private, anonymous mapping, so the pages that
  // we drop here will read as zero the next time that they are touched.
  // Pages that were never touched to begin with are skipped by the kernel.
  if (internal_madvise(beg_aligned, end_aligned - beg_aligned, MADV_DONTNEED))
    internal_memset((void *)beg_aligned, 0, end_aligned - beg_aligned);
  internal_memset((void *)end_aligned, 0, end - end_aligned);
}

void ReleaseShadow(uptr begin, uptr end) {
  begin = RoundUpTo(begin, kMinProvAlignment);
  end = RoundDownTo(end, kMinProvAlignment);
  if (begin >= end)
    return;
  ZeroShadowRange(MEM_TO_SHADOW(begin), MEM_TO_SHADOW(end));
  ZeroShadowRange(MEM_TO_ORIGIN(begin), MEM_TO_ORIGIN(end));
}

void WriteShadow(void *dest, Provenance prov) {
  if (!MEM_IS_APP(dest))
    return;
  // Record where the pointer begins within its slot.
  uptr dest_addr = (uptr)dest;
  ProvenanceSlot::FromUnaligned(dest_addr).Store(prov, SHIFT_OF(dest_addr));
}

} // namespace __bsan
