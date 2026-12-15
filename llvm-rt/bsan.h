//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef BSAN_H
#define BSAN_H

#include "bsan_dense_slab.h"
#include "bsan_platform.h"
#include "sanitizer_common/sanitizer_atomic.h"
#include "sanitizer_common/sanitizer_common.h"
#include "sanitizer_common/sanitizer_dense_map.h"
#include "sanitizer_common/sanitizer_dense_map_info.h"
#include "sanitizer_common/sanitizer_placement_new.h"

using __sanitizer::atomic_uintptr_t;
using __sanitizer::DenseMap;
using __sanitizer::Mutex;
using __sanitizer::u32;
using __sanitizer::u64;
using __sanitizer::u8;
using __sanitizer::uptr;

namespace __borsan {

// BorrowSanitizer associates every pointer with provenance metadata.
// Provenance is two words: a tag and an allocation ID.

typedef u64 BorTag;

// The allocation ID is a pointer to metadata object, which we refer to as
// as "block". Blocks are handed out by a concurrent "slab" allocator. Its
// design is similar to mimalloc, but it was based on another slab allocator
// used by TSAN.

typedef DenseSlabAlloc<kMetadataSpace> BlockAllocator;
extern BlockAllocator block_allocator;

// Every block is uniquely identified by a 32-bit `BlockIndex`.
typedef BlockAllocator::BlockIndex BlockIndex;

// Provenance is tracked at the granularity of 8-byte slots.
static constexpr uptr kMinProvAlignment = 8;

// Borrow tags are 61 bits, so we allocate them in multiples of 8.
static constexpr u64 kBorTagStride = 1 << 3;

// After loading a borrow tag from memory, we need to mask out the lower
// bits of the shift to accurately read its value.
static constexpr u64 kBorTagOffsetMask = (kBorTagStride - 1);

// Tags in shadow memory carry a "shift" in their low bits: the offset of
// the pointer's first byte within its slot. The same mask also splits an
// application address into its slot and its offset within that slot.

// Removes the shift from `val`. For a tag loaded from shadow memory, this
// yields the borrow tag; for an address, the start of its slot.
#define RM_SHIFT(val) ((uptr)(val) & ~kBorTagOffsetMask)

// Returns the shift of `val`. For a tag loaded from shadow memory, this is
// where its pointer begins within the slot; for an address, its offset
// within its slot.
#define SHIFT_OF(val) ((uptr)(val) & kBorTagOffsetMask)

static_assert(kBorTagStride == kMinProvAlignment,
              "tag offset bits must cover every byte of a provenance slot");

// We reserve the first three values of the borrow tag to represent universal
// permission states. If provenance has an omnivalid tag, then every access
// using it is allowed.
static constexpr BorTag kOmnivalidTag = BorTag(0 * kBorTagStride);

// If a provenance value has an invalid tag, then every access is undefined
// behavior. This is assigned to pointers to stack allocations before their
// `lifetime.start`.
static constexpr BorTag kInvalidTag = 1 * kBorTagStride;

// If a provenance value has a wildcard tag, then it is optimistically resolved
// against any allocation that has been globally "exposed" to integer to pointer
// conversion.
static constexpr BorTag kWildcardTag = 2 * kBorTagStride;

static constexpr BorTag kFirstConcreteTag = 3 * kBorTagStride;

// Every tag >=3 identifies a permission to access a concrete allocation.
static constexpr bool IsConcrete(BorTag tag) {
  return tag >= 3 * kBorTagStride;
}

// Pointer-level metadata.
class Provenance {
public:
  constexpr Provenance() = default;
  constexpr Provenance(BorTag tag, Block *block) : tag_(tag), block_(block) {}
  Provenance(BorTag tag, BlockIndex idx) : tag_(tag), block_(idx.block()) {}

  static constexpr Provenance omnivalid() {
    return Provenance(kOmnivalidTag, nullptr);
  }

  static constexpr Provenance invalid() {
    return Provenance(kInvalidTag, nullptr);
  }

  static constexpr Provenance wildcard() {
    return Provenance(kWildcardTag, nullptr);
  }

  BlockIndex idx() const { return BlockIndex::MapInv(block_); }

  constexpr BorTag tag() const { return tag_; }
  constexpr Block *block() const { return block_; }

  constexpr bool operator==(Provenance o) const {
    return tag_ == o.tag_ && block_ == o.block_;
  }
  constexpr bool operator!=(Provenance o) const { return !(*this == o); }

private:
  BorTag tag_ = kOmnivalidTag;
  Block *block_ = nullptr;
};

// We pass whole provenance values into Rust by value,
// so `Provenance` needs to be C-ABI-compatible.
static_assert(__is_trivially_copyable(Provenance));
static_assert(__is_standard_layout(Provenance));
static_assert(sizeof(Provenance) == 2 * sizeof(uptr));

// A program counter, indicating the location of an error.
// We refer to this as a "span".
typedef uptr Span;

// A function call registered via `atexit` or similar.
struct AtExitRecord {
  void (*func)(void *arg);
  void *arg;
};

// The state of a mutator thread. This is inspired
// the Mono garbage collector.
enum GCState : u32 {
  // This thread is executing uninstrumented
  // code. The garbage collector can ignore it.
  // It will be paused at the boundary if it
  // reaches instrumented code again.
  kSafe = 0,
  // This thread is executing instrumented code
  // We need to wait until it reaches a safepoint
  // before we can pause its execution.
  kUnsafe = 1,
  // This thread is currently waiting for the GC
  // to finish.
  kWaiting = 2
};

// Read the value of the GC trigger with the
// specified ordering.
bool GetGCTrigger(memory_order order);

// Write the value of the GC trigger using the
// specified ordering.
void SetGCTrigger(bool state, memory_order order);

// A flag that blocks interceptors from being activated
// for operations occuring in this thread. This is necessary
// to prevent reentry from the Rust core, which might call
// one of our intercepted memory intrinsics (e.g., memcpy).
extern THREADLOCAL int block_interception;

// Creates a scope in which interception will be disabled.
struct InterceptorBarrier {
  InterceptorBarrier() { ++block_interception; }
  ~InterceptorBarrier() { --block_interception; }
};

// Should interceptors be blocked?
bool BlockInterception();

// Is the runtime initialized?
bool BsanInited();

// Initialize the runtime
void BsanInitFromRtl();

// Attempt to initialize the runtime.
bool TryBsanInitFromRtl();

// Wrappers for TLS / TSD
void InitializeTSD(void (*destructor)(void *tsd));
void *TSDGet();
void TSDSet(void *tsd);
void PlatformTSDDtor(void *tsd);

/// Creates metadata for a new allocation;
Provenance BsanAllocateMeta(void *ptr, uptr size, uptr span);

/// Marks a provenance value as potentially
/// viable for garbage collection.
void AcquireProvenance(Provenance prov);

/// Enables interception.
void InitializeInterceptors();

u32 GetStackTraceLen();
void PrintStackTrace(StackTrace &stack);
uptr FindUserFramePc(uptr pc, uptr bp);

Provenance GetParamSlot(uptr Idx);
Provenance *GetRetValSlot(uptr Idx);
void ClearParamSlot(uptr Idx);
void ClearRetValSlot(uptr Idx);

bool CallerIsInstrumented(void *sym);

void InitMembarrier();
void Membarrier();

} // namespace __borsan

extern "C" {
// Formats and prints the pending UB error stored by handle_error, using
// user_frame_pc as the primary source location (0 = fall back to the original
// trigger span).
void __borsan_format_pending_ub(uptr user_frame_pc);
}

// These symbols need to be globally available because
// they are used in API definitions.
using __borsan::BorTag;
using __borsan::kMinProvAlignment;
using __borsan::Provenance;

// We pass parameters' provenance values between function calls
// using a static TLS array, much like MSan and DFsan. This must
// be kept in-sync with the instrumentation pass.
static constexpr uptr kTLSSizeBytes = 800;

// A contiguous array of provenance values that have been
// "rooted" by the current thread. We scan this array and
// the shadow of the stack to identify roots during collection.
extern SANITIZER_INTERFACE_ATTRIBUTE THREADLOCAL Provenance
    *__borsan_shadow_stack;

// A flag that triggers the garbage collector. This is set by the collector
// thread, signaling to every mutator thread that it should perform a handshake
// to briefly "stop the world" so that we can prune every tree.
extern SANITIZER_INTERFACE_ATTRIBUTE atomic_uint32_t __borsan_gc_trigger;

// A global atomic counter used to allocate borrow tags. Tags must be
// globally unique to ensure consistent lookup for nodes belonging to trees
// for allocations that are accessed concurrently.
extern SANITIZER_INTERFACE_ATTRIBUTE atomic_uintptr_t __borsan_bor_tag_ctr;

// We trigger the garbage collector based on how many nodes have been visited
// by each thread. When one thread reaches a global visit count threshold or
// its zct has grown past its threshold, it attempts to start the gc.
extern SANITIZER_INTERFACE_ATTRIBUTE THREADLOCAL uptr __borsan_visits_since_gc;

namespace __borsan {

// Capture the immediate caller PC of the runtime hook as the span.
#define GET_SPAN uptr span = GET_CALLER_PC();

#define GET_SPAN_PC_BP                                                         \
  GET_SPAN;                                                                    \
  GET_CURRENT_PC_BP;

#define HANDLE_ERROR(had_error)                                                \
  if (UNLIKELY(had_error)) {                                                   \
    uptr pc = StackTrace::GetCurrentPc();                                      \
    uptr bp = GET_CURRENT_FRAME();                                             \
    ScopedErrorReportLock::Lock();                                             \
    __borsan_format_pending_ub(__borsan::FindUserFramePc(pc, bp));             \
    UNINITIALIZED BufferedStackTrace stack;                                    \
    stack.Unwind(pc, bp, nullptr, true, __borsan::GetStackTraceLen());         \
    PrintStackTrace(stack);                                                    \
    Die();                                                                     \
  }

#define HANDLE_ERROR_PC_BP(had_error, pc, bp)                                  \
  if (UNLIKELY(had_error)) {                                                   \
    ScopedErrorReportLock::Lock();                                             \
    __borsan_format_pending_ub(__borsan::FindUserFramePc(pc, bp));             \
    UNINITIALIZED BufferedStackTrace stack;                                    \
    stack.Unwind(pc, bp, nullptr, true, __borsan::GetStackTraceLen());         \
    PrintStackTrace(stack);                                                    \
    Die();                                                                     \
  }

} // namespace __borsan

#endif // BSAN_H
