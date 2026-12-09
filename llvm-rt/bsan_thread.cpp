//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "bsan_thread.h"
#include "bsan.h"
#include "bsan_global.h"
#include "bsan_interface_internal.h"
#include "sanitizer_common/sanitizer_atomic.h"
#include "sanitizer_common/sanitizer_linux.h"

using namespace __sanitizer;
using namespace __bsan;

namespace __bsan {

void BsanThreadContext::OnCreated(void *arg) {
  thread = static_cast<BsanThread *>(arg);
  thread->SetContext(this);
}

void BsanThreadContext::OnFinished() {
  // This callback is executed while the `ThreadRegistry`
  // is locked, so we can ensure that the GC will not be running.
  // Any thread-local state that involves the GC must be handled
  // within this function.
  if (thread) {
    GlobalCtx()->AcquireProvenance(thread->zct_);
  }
  thread = nullptr;
}

static ThreadRegistry *bsan_thread_registry;
static ThreadArgRetval *thread_data;
static Mutex mu_for_thread_context;

static LowLevelAllocator allocator_for_thread_context;

static ThreadContextBase *GetBsanThreadContext(u32 tid) {
  Lock lock(&mu_for_thread_context);
  return new (allocator_for_thread_context) BsanThreadContext(tid);
}

static void InitThreads() {
  static bool initialized;
  // This should be called when there is a single thread.
  if (LIKELY(initialized))
    return;
  // Never reuse BSan threads: we store pointer to BsanThreadContext
  // in TSD and can't reliably tell when no more TSD destructors will
  // be called. It would be wrong to reuse BsanThreadContext for another
  // thread before all TSD destructors will be called for it.

  // MIPS requires aligned address
  alignas(alignof(ThreadRegistry)) static char
      thread_registry_placeholder[sizeof(ThreadRegistry)];
  alignas(alignof(ThreadArgRetval)) static char
      thread_data_placeholder[sizeof(ThreadArgRetval)];

  bsan_thread_registry =
      new (thread_registry_placeholder) ThreadRegistry(GetBsanThreadContext);
  thread_data = new (thread_data_placeholder) ThreadArgRetval();
  initialized = true;
}

ThreadRegistry &GetThreadRegistry() {
  InitThreads();
  return *bsan_thread_registry;
}

ThreadArgRetval &GetThreadArgRetval() {
  InitThreads();
  return *thread_data;
}

BsanThread *CurrentThread() {
  BsanThreadContext *context = reinterpret_cast<BsanThreadContext *>(TSDGet());
  if (!context) {
    return nullptr;
  }
  return context->thread;
}

void SetCurrentThread(BsanThread *t) {
  CHECK(t->context());
  // Make sure we do not reset the current BsanThread.
  CHECK_EQ(0, TSDGet());
  TSDSet(t->context());
  CHECK_EQ(t->context(), TSDGet());
}

u32 GetCurrentTidOrInvalid() {
  BsanThread *t = CurrentThread();
  return t ? t->tid() : kInvalidTid;
}

void EnsureMainThreadIDIsCorrect() {
  if (GetCurrentTidOrInvalid() == kMainTid)
    CurrentThread()->os_id = GetTid();
}

BsanThread *BsanThread::Create(const void *start_data, uptr data_size,
                               u32 parent_tid, bool detached) {
  uptr page_size = GetPageSizeCached();
  uptr size = RoundUpTo(sizeof(BsanThread), page_size);
  BsanThread *thread = (BsanThread *)MmapOrDie(size, __func__);
  if (data_size) {
    uptr availible_size = (uptr)thread + size - (uptr)(thread->start_data_);
    CHECK_LE(data_size, availible_size);
    internal_memcpy(thread->start_data_, start_data, data_size);
  }
  GetThreadRegistry().CreateThread(0, detached, parent_tid, thread);
  return thread;
}

void BsanThread::ThreadStart(ThreadID os_id) {
  Init();
  GetThreadRegistry().StartThread(tid(), os_id, ThreadType::Regular, nullptr);
  if (common_flags()->use_sigaltstack)
    altstack_base_ = SetAlternateSignalStack();
}

void BsanThread::GetStartData(void *out, uptr out_size) const {
  internal_memcpy(out, start_data_, out_size);
}

BsanThread *CreateMainThread() {
  BsanThread *main_thread = BsanThread::Create(
      /* parent_tid */ kMainTid,
      /* detached */ true);
  SetCurrentThread(main_thread);
  main_thread->ThreadStart(internal_getpid());
  return main_thread;
}

void BsanThread::Init() {
  bool is_main_thread = this->tid() == kMainTid;
  GetThreadStackTopAndBottom(is_main_thread, &stack_top_, &stack_bottom_);
  shadow_stack_size_ = stack_top_ - stack_bottom_;
  shadow_stack_bottom_ = MmapOrDie(shadow_stack_size_, __func__);
  __bsan_shadow_stack =
      (Provenance *)((uptr)shadow_stack_bottom_ + shadow_stack_size_);
  atomic_store(&curr_stack_bottom_, (uptr)stack_top_, memory_order_relaxed);

  // The memory backing a thread's stack is reused once the thread exits, so
  // its shadow may still hold the provenance values of a previous thread.
  ReleaseShadow(stack_bottom_, stack_top_);

  // We record the address of the thread-local shadow stack pointer so
  // that the GC can accurately read the initialized contents of the
  // shadow stack when it stops the world.
  shadow_stack_ptr_ = &__bsan_shadow_stack;
  // Likewise, we record the address of the thread-local visit counter so that
  // the GC can zero it for every thread once any one of them has reached the
  // collection threshold.
  visits_ptr_ = &__bsan_visits_since_gc;
}

bool BsanThread::EnterSafeMode() {
  PublishStackPointer(memory_order_relaxed);
  auto prev_state = GetGCState(memory_order_relaxed);
  SetGCState(GCState::kSafe, memory_order_release);
  return prev_state == GCState::kUnsafe;
}

void BsanThread::poll() {
  // TODO: We need to block asynchronous signals during polling.
  // Otherwise, if the user's code has an instrumented asynchronous
  // signal handler, then we'll be kicked out of the waiting state
  // back into the unsafe state, which is an invalid transition.
  // Only the GC is allowed to move threads out of waiting.

  // As a precondition, we have observed that the GC trigger is
  // set. This value might be stale because we use cheap, monotonic
  // loads at safepoints.

  // We can use a relaxed store to update the stack pointer because
  // this will be ordered before the release store within the loop,
  // which is ordered before with the collector's acquire load
  // during "Step 2". Once the world is stopped, the collector
  // will see the current value of the stack pointer.
  PublishStackPointer(memory_order_relaxed);
  do {
    SetGCState(GCState::kWaiting, memory_order_release);
    // `FutexWait` will load the value of the trigger such that is
    // is equivalent to `GetGCTrigger(memory_order_seq_cst)`. This
    // prevents us from erroneously waiting if the value of the
    // trigger is stale. In that case, we will proceed and try to
    // break out of the loop.
    FutexWait(&__bsan_gc_trigger, 1);
  } while (!TryEnterUnsafeMode());
}

// Returns true if this thread successfully transitioned to unsafe
// mode, and can return to executing. If false, then this thread must
// poll again until the GC is finished.
bool BsanThread::TryEnterUnsafeMode() {
  // The membarrier issued by the collector in "Step 1"
  // allows us to use a relaxed ordering for this operation.
  SetGCState(kUnsafe, memory_order_relaxed);
  // This fence is a no-op at runtime, but it prevents the
  // store above from being ordered after the load below.
  atomic_signal_fence(memory_order_seq_cst);

  // We need to use an acquire load here to
  // return to unsafe mode. When we poll, `FutexWait` uses a
  // sequentially consistent load to read the GC trigger,
  // but glibc does not rely on this for ordering, and we do not
  // have any similar operation happening when we exit safe mode.
  // This acquire load is paired with the release store made by
  // the collector in "Step 3", and ensures that we will observe
  // any changes that the collector made to our thread-local state.
  return !GetGCTrigger(memory_order_acquire);
}

bool BsanThread::EnterUnsafeMode() {
  auto state = GetGCState(memory_order_relaxed);
  if (LIKELY(state == kUnsafe))
    return false;
  if (!TryEnterUnsafeMode())
    poll();
  return true;
};

BlockIndex BsanThread::AllocBlock() {
  return block_allocator.Alloc(&this->block_cache_);
}

void BsanThread::FreeBlock(BlockIndex idx) {
  block_allocator.Free(&this->block_cache_, idx);
}

void BsanThread::PublishStackPointer(memory_order order) {
  uptr addr = (uptr)__builtin_frame_address(0);
  atomic_store(&curr_stack_bottom_, addr, order);
}

uptr BsanThread::GetStackPointer(memory_order order) {
  return atomic_load(&curr_stack_bottom_, order);
}

bool BsanThread::OwnsAddress(void *addr) {
  return this->OwnsAddress((uptr)addr);
}

bool BsanThread::OwnsAddress(uptr addr) {
  return addr >= stack_bottom() && addr < stack_top();
}

GCState BsanThread::GetGCState(memory_order order) {
  return (GCState)atomic_load(&gc_state_, order);
}

void BsanThread::SetGCState(GCState state, memory_order order) {
  atomic_store(&gc_state_, state, order);
}

void BsanThread::TSDDtor(void *tsd) {
  BsanThreadContext *context = (BsanThreadContext *)tsd;
  if (context->thread)
    context->thread->Destroy();
}

void BsanThread::Destroy() {
  int tid = this->tid();
  bool was_running;
  {
    // We need to allow the GC to run before
    // we attempt to lock the thread registry.
    // If we did not do this, then the GC would be able
    // lock the registry while we are still in an unsafe state.
    // This is an extra precaution—we should typically be in
    // a safe state already when we reach this function.
    AllowGC allow;
    DCHECK(GetGCState(memory_order_relaxed) == kSafe);
    was_running =
        (GetThreadRegistry().FinishThread(tid) == ThreadStatusRunning);
  }
  if (was_running) {
    if (BsanThread *thread = CurrentThread())
      CHECK_EQ(this, thread);
    CommitBackShadowedCache(this->allocator_cache());
    CommitBackRustCache(this->rust_allocator_cache());
    block_allocator.FlushCache(&this->block_cache_);
    if (common_flags()->use_sigaltstack)
      UnsetAlternateSignalStack(altstack_base_);

    // The provenance within this set was drained into the
    // global table via `FinishThread` above, so this must be
    // empty at this point.

    zct_.~ProvenanceSet();
    ReleaseShadow(stack_bottom_, stack_top_);
    UnmapOrDie(shadow_stack_bottom_, shadow_stack_size_);
  } else {
    CHECK_NE(this, CurrentThread());
  }
  uptr size = RoundUpTo(sizeof(BsanThread), GetPageSizeCached());
  UnmapOrDie(this, size);
}

void LockThreads() {
  GetThreadRegistry().Lock();
  GetThreadArgRetval().Lock();
}

void UnlockThreads() {
  GetThreadArgRetval().Unlock();
  GetThreadRegistry().Unlock();
}

} // namespace __bsan
