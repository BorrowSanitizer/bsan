//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef BSAN_THREAD_H
#define BSAN_THREAD_H
#include "bsan.h"
#include "bsan_allocator.h"
#include "bsan_set.h"
#include "sanitizer_common/sanitizer_array_ref.h"
#include "sanitizer_common/sanitizer_common.h"
#include "sanitizer_common/sanitizer_internal_defs.h"
#include "sanitizer_common/sanitizer_posix.h"
#include "sanitizer_common/sanitizer_thread_arg_retval.h"
#include "sanitizer_common/sanitizer_thread_registry.h"

using namespace __sanitizer;

namespace __bsan {

struct BlockGC;
struct AllowGC;

class BsanThread;
class BsanThreadContext final : public ThreadContextBase {
public:
  explicit BsanThreadContext(int tid)
      : ThreadContextBase(tid),
        destructor_iterations(GetPthreadDestructorIterations()),
        thread(nullptr) {}
  u8 destructor_iterations;
  BsanThread *thread;
  void OnCreated(void *arg) override;
  void OnFinished() override;
};

// BsanThreadContext objects are never freed, so we need many of them.
COMPILER_CHECK(sizeof(BsanThreadContext) <= 256);

class BsanThread {
public:
  template <typename T>
  static BsanThread *Create(const T &data, u32 parent_tid, bool detached) {
    return Create(&data, sizeof(data), parent_tid, detached);
  }
  static BsanThread *Create(u32 parent_tid, bool detached) {
    return Create(nullptr, 0, parent_tid, detached);
  }

  // A destructor called when this thread's context is deinitialized.
  // A pointer to the context is stored in a thread-local variable.
  static void TSDDtor(void *tsd);

  // Destroys an instance of `BsanThread` stored at the given address,
  // which is a thread-local allocation.
  void Destroy();

  // Initializes the object, allocating its shadow stack.
  // This must be called from the thread itself, before it
  // executes its start routine.
  void Init();

  void ThreadStart(ThreadID os_id);

  template <typename T> void GetStartData(T &data) const {
    GetStartData(&data, sizeof(data));
  }
  uptr os_id;

  u32 tid() { return context_->tid; }
  BsanThreadContext *context() { return context_; }
  void SetContext(BsanThreadContext *context) { context_ = context; }

  // Returns the top of the "real" stack associated with this thread.
  uptr stack_top() const { return stack_top_; }

  // Returns the bottom of the "real" stack associated with this thread.
  uptr stack_bottom() const { return stack_bottom_; }

  ArrayRef<Provenance> ShadowRoots() const {
    Provenance *cursor = shadow_stack_ptr_ ? *shadow_stack_ptr_ : nullptr;
    Provenance *top =
        (Provenance *)((uptr)shadow_stack_bottom_ + shadow_stack_size_);
    if (cursor == nullptr || cursor > top) {
      return {};
    }
    return ArrayRef<Provenance>(cursor, top - cursor);
  }

  // Returns the shadow memory for the live region of this thread's "real"
  // stack, from the given stack pointer up to the top of the stack.
  // This can only be called when the world has been stopped.
  ShadowRange ShadowStack(uptr sp) const {
    return ShadowRange::Between(sp, stack_top_);
  }

  // Zeroes the shadow memory for the dead region of this thread's "real"
  // stack, from the bottom of the stack up to the given stack pointer.
  // This can only be called when the world has been stopped.
  void ReleaseDeadShadowStack(uptr sp) const {
    ReleaseShadow(stack_bottom_, sp & ~(kMinProvAlignment - 1));
  }

  // Returns the lowest address that this thread's shadow stack can grow to.
  Provenance *ShadowRootsLimit() const {
    return (Provenance *)shadow_stack_bottom_;
  }

  void PublishStackPointer(memory_order order);
  void PublishStackPointer(uptr addr, memory_order order);
  uptr GetStackPointer(memory_order order);

  // Restarts this thread's GC triggers by zeroing its tree-node visit counter
  // and its count of ZCT insertions. This writes to another thread's TLS
  // so it can only be called when the world has been stopped.
  void ResetGCCounters() {
    if (visits_ptr_)
      *visits_ptr_ = 0;
    zct_inserts_since_gc_ = 0;
  }

  uptr ZctGrowthSinceGC() const { return zct_inserts_since_gc_; }

  AllocatorCache *allocator_cache() { return &allocator_cache_; }
  RustAllocatorCache *rust_allocator_cache() { return &rust_allocator_cache_; }

  void AcquireProvenance(Provenance prov) {
    zct_inserts_since_gc_ += zct_.Insert(prov);
  }

  bool EnterSafeMode();
  bool TryEnterUnsafeMode();
  bool EnterUnsafeMode();

  void poll();
  GCState GetGCState(memory_order order);
  void SetGCState(GCState state, memory_order order);

  // Allocates a metadata block
  BlockIndex AllocBlock();
  void FreeBlock(BlockIndex idx);
  bool OwnsAddress(uptr addr);
  bool OwnsAddress(void *addr);

private:
  friend class BsanThreadContext;
  friend struct GlobalContext;
  static BsanThread *Create(const void *start_data, uptr data_size,
                            u32 parent_tid, bool detached);

  void GetStartData(void *out, uptr out_size) const;

  // Signal handler settings.
  __sanitizer_sigset_t starting_sigset_;

  // The base of this thread's alternate signal stack.
  // This is needed when deadly signal handlers run on
  // a thread whose stack has overflowed.
  void *altstack_base_ = nullptr;

  BsanThreadContext *context_;

  ProvenanceSet zct_;

  thread_callback_t start_routine_;
  void *arg_;

  // The top of the stack (a fixed value).
  uptr stack_top_;
  // The bottom of the stack.
  uptr stack_bottom_;
  // The value of the current stack pointer.
  // This needs to be atomic so that it can be
  // reliably observed by the thread that triggers
  // the garbage collector.
  atomic_uintptr_t curr_stack_bottom_;

  void *shadow_stack_bottom_;
  uptr shadow_stack_size_;

  // Per-thread caches for each allocator. These are zero-initialized,
  // since `BsanThread` is allocated via mmap().
  AllocatorCache allocator_cache_;
  RustAllocatorCache rust_allocator_cache_;
  // This thread's block-index cache for the `Block` metadata slab.
  BlockAllocator::Cache block_cache_;
  // The address of this thread's thread-local allocation
  // containing the current value of its shadow stack
  // pointer (`__bsan_shadow_stack`).
  Provenance **shadow_stack_ptr_;

  // The address of this thread's thread-local visit counter
  // (`__bsan_visits_since_gc`), so that the GC can reset it
  // when it stops the world.
  uptr *visits_ptr_;
  // The number of new entries inserted into `zct_` since the last collection.
  uptr zct_inserts_since_gc_ = 0;
  atomic_uint32_t gc_state_{kSafe};

  char start_data_[];
};

BsanThread *CurrentThread();
void SetCurrentThread(BsanThread *t);
u32 GetCurrentTidOrInvalid();
BsanThread *CreateMainThread();
void EnsureMainThreadIDIsCorrect();

ThreadRegistry &GetThreadRegistry();
ThreadArgRetval &GetThreadArgRetval();

void LockThreads() SANITIZER_NO_THREAD_SAFETY_ANALYSIS;
void UnlockThreads() SANITIZER_NO_THREAD_SAFETY_ANALYSIS;

struct ScopedThreadLock {
  ScopedThreadLock() { LockThreads(); }
  ~ScopedThreadLock() { UnlockThreads(); }
  ScopedThreadLock &operator=(const ScopedThreadLock &) = delete;
  ScopedThreadLock(const ScopedThreadLock &) = delete;
};

// Ensures that the garbage collector is
// blocked from running while the current thread
// is within this scope. If the GC was already
// blocked, then this is a no-op.
struct BlockGC {
  BlockGC() : thread_(CurrentThread()) {
    entered_ = thread_ && thread_->EnterUnsafeMode();
  }
  ~BlockGC() {
    if (entered_)
      thread_->EnterSafeMode();
  }

private:
  BsanThread *thread_;
  bool entered_;
};

// Ensures that the garbage collector is allowed
// to run within this scope. If the GC is already
// allowed to run, then this is a no-op.
struct AllowGC {
  AllowGC() : thread_(CurrentThread()) {
    entered_ = thread_ && thread_->EnterSafeMode();
  }
  ~AllowGC() {
    if (entered_)
      thread_->EnterUnsafeMode();
  }

private:
  BsanThread *thread_;
  bool entered_;
};

template <typename Fn, typename... Args>
inline bool EveryThread(ScopedThreadLock &threads, Fn callback, Args... args) {
  auto invoke = [&](auto &&thread) -> bool {
    return callback(thread, args...);
  };
  using Invoke = decltype(invoke);
  ThreadContextBase *failed = GetThreadRegistry().FindThreadContextLocked(
      [](ThreadContextBase *tctx_base, void *arg) -> bool {
        if (tctx_base->status != ThreadStatusRunning)
          return false;
        BsanThreadContext *tctx = static_cast<BsanThreadContext *>(tctx_base);
        return !(*static_cast<Invoke *>(arg))(tctx->thread);
      },
      &invoke);
  return failed == nullptr;
}

template <typename Fn, typename... Args>
inline void ForEachThread(ScopedThreadLock &threads, Fn callback,
                          Args... args) {
  auto invoke = [&](auto &&thread) { callback(thread, args...); };
  using Invoke = decltype(invoke);
  GetThreadRegistry().RunCallbackForEachThreadLocked(
      [](ThreadContextBase *tctx_base, void *arg) {
        if (tctx_base->status == ThreadStatusRunning) {
          BsanThreadContext *tctx = static_cast<BsanThreadContext *>(tctx_base);
          (*static_cast<Invoke *>(arg))(tctx->thread);
        }
      },
      &invoke);
}
} // namespace __bsan
#endif // BSAN_THREAD_H
