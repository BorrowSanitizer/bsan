//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "bsan_global.h"
#include "bsan.h"
#include "bsan_flags.h"
#include "bsan_interceptors.h"
#include "bsan_interface_internal.h"
#include "bsan_signal.h"
#include "sanitizer_common/sanitizer_allocator_internal.h"
#include "sanitizer_common/sanitizer_common.h"
#include "sanitizer_common/sanitizer_placement_new.h"
#include "sanitizer_common/sanitizer_type_traits.h"

using namespace __bsan;
namespace __bsan {

static const uptr kNumIterationsBeforeCheck = 100;
static const uptr kNanoToMS = 1000000;

void GlobalContext::InitGC() { InitMembarrier(); }

struct ScopedStopTheWorldLock {
  ScopedThreadLock &threads;
  // Our handshake has multiple steps. Each step is labelled,
  // with corresponding documentation in the per-thread handshake
  // implementation (`bsan_thread.cpp`).
  ScopedStopTheWorldLock(ScopedThreadLock &threads) : threads(threads) {
    // Step 1: announce to the world that we would like every thread to stop.
    // We can use a relaxed ordering here, because we are about to
    // issue a membarrier, which ensures that this store will be visible
    // to every thread.
    SetGCTrigger(true, memory_order_relaxed);
    Membarrier();

    uptr visit_counter = 0;
    u64 start = MonotonicNanoTime();
    u64 threshold_ms = flags()->gc_hang_threshold_ms;
    for (;;) {
      if (threshold_ms && visit_counter &&
          visit_counter % kNumIterationsBeforeCheck == 0) {
        u64 elapsed_ms = (MonotonicNanoTime() - start) / kNanoToMS;
        if (elapsed_ms > threshold_ms) {
          Printf("ERROR: BorrowSanitizer: garbage collection has been waiting "
                 "%llu ms for threads to reach a safepoint "
                 "(gc_hang_threshold_ms=%zu).\n",
                 elapsed_ms, flags()->gc_hang_threshold_ms);
          ForEachThread(threads, [&](BsanThread *thread) {
            if (thread != CurrentThread() &&
                thread->GetGCState(memory_order_acquire) == GCState::kUnsafe) {
              Printf("  Thread T%u (os_id %zu) has not reached a safepoint.\n",
                     thread->tid(), thread->os_id);
            }
          });
          Die();
        }
      }
      visit_counter++;

      bool all_stopped = EveryThread(threads, [&](BsanThread *thread) {
        // Step 2: Visit each thread and read its state. This uses an
        // acquire load, which is paired with a release store executed
        // by each thread during polling.
        return thread == CurrentThread() ||
               thread->GetGCState(memory_order_acquire) != GCState::kUnsafe;
      });
      if (all_stopped)
        break;
      // Yield so that other threads can make progress before
      // we check their status again. Otherwise, we might loop
      // and get the same result as before.
      internal_sched_yield();
    }
  }

  ~ScopedStopTheWorldLock() {
    // Step 3: set the trigger to false and wake every thread.
    // Similar to Step 2, this release store is paired with an
    // acquire load during the polling loop, which ensures that
    // every thread waked here will immediately see that the GC
    // is over.
    SetGCTrigger(false, memory_order_release);
    FutexWake(&__bsan_gc_trigger, INT32_MAX);
  }
};

void GlobalContext::AcquireProvenance(Provenance prov) {
  Lock lock(&global_zct_lock_);
  global_zct_.Insert(prov);
}

void GlobalContext::AcquireProvenance(ProvenanceSet &source) {
  Lock lock(&global_zct_lock_);
  global_zct_.TakeFrom(source);
}

void GlobalContext::MergeZeroCounts(ProvenanceSet *snap, ProvenanceSet &zct) {
  // This over-reserves by the number of entries that stay in the ZCT,
  // but avoids compounding collisions.
  GlobalCtx()->pending_.Reserve(GlobalCtx()->pending_.NumBlocks() +
                                zct.NumBlocks());
  zct.RetainIf([&](Provenance prov) -> bool {
    if (snap->Contains(prov)) {
      return true;
    }
    GlobalCtx()->pending_.Insert(prov);
    return false;
  });
}

void GlobalContext::RunGarbageCollector(ProvenanceSet &snap,
                                        ScopedThreadLock &threads) {
  ForEachThread(
      threads,
      [](BsanThread *thread, ProvenanceSet *snap) {
        // Each thread has three different areas that
        // we need to scan to identify provenance values in
        // shadow memory. First, we look at the "shadow roots",
        // which store the provenance of values that may have been
        // loaded into registers at the time the world is stopped.
        for (auto prov : thread->ShadowRoots()) {
          snap->Insert(prov);
        }

        // We can use a relaxed load here. This value has been
        // synchronized by the acquire / release pair in "Step 2".
        uptr sp = thread->GetStackPointer(memory_order_relaxed);

        // Next, we scan the shadow of the thread's stack. There are
        // two different ranges of the stack that we need to consider:
        // The range [sp, top) includes all values within the shadow of
        // live stack allocations. These must be read and then left untouched.
        // A stack pointer outside of the thread's stack does not bound its
        // live frames, so we scan the whole stack and release none of it.
        if (sp < thread->stack_bottom() || sp > thread->stack_top())
          sp = thread->stack_bottom();
        for (auto granule : thread->ShadowStack(sp)) {
          snap->Insert(granule.Load());
        }

        // The next range is [bottom, sp). These values are below the
        // current stack pointer, and correspond to the shadow of stack
        // allocations that were live at one point in time since the last
        // GC pass. We need to clear these values so that they are not
        // "resurrected" within the shadow of uninitialized allocations in
        // future stack frames that get pushed. A thread only publishes its
        // stack pointer when it reaches a safepoint, so we cannot know how far
        // below the stack pointer it has been. Instead, we drop every page of
        // shadow memory beneath it.
        thread->ReleaseDeadShadowStack(sp);
      },
      &snap);

  ForEachThread(
      threads,
      [](BsanThread *thread, ProvenanceSet *snap) {
        // Drain the zero-count tables for each thread, as well
        // as the global zero count table. This happens in a separate
        // step from scanning the stacks, since we need to know if a
        // provenance value is reachable, globally, before we can remove
        // it from a ZCT.
        MergeZeroCounts(snap, thread->zct_);
      },
      &snap);

  MergeZeroCounts(&snap, GlobalCtx()->global_zct_);
  // Only one thread needs to reach `visits_per_gc` or `zct_inserts_per_gc`
  // so every thread's counters start over
  ForEachThread(
      threads,
      [](BsanThread *thread, ProvenanceSet *) { thread->ResetGCCounters(); },
      &snap);
  // Prune all unreachable nodes, destroying
  // allocations that have had their trees fully pruned.
  // At the moment, we wait until after restarting the
  // world to actually "eject" allocations that have had
  // all of their nodes pruned. This is because we
  // do not have a dedicated lock for the concurrent
  // bump allocator used to hand out allocation metadata,
  // so a thread might be in the middle of its critical
  // section during this point.
  GlobalCtx()->CollectGarbage(&snap);
}

void GlobalContext::CollectGarbage(ProvenanceSet *snap) {
  ProvenanceSet still_pending;
  still_pending.Reserve(pending_.NumBlocks());
  pending_.Drain([&](BlockIndex index, BorTagSet &tags) {
    Block *info = index.block();
    tags.ForEach([&](BorTag tag) {
      // None of the borrow tags in the pending set
      // are live on the stack at this point.
      // They might be live on the heap, with a nonzero
      // reference count, or their underlying allocation
      // could be live on the shadow stack under a different tag,
      DCHECK(!snap->Contains(Provenance(tag, index)));
    });
    auto status = __bsan_prune(info, tags.data(), tags.size());
    if (status == PruneResult::Remove)
      return;
    if (status == PruneResult::Eject) {
      // Every tag has been removed from the tree.
      // The reference count for this allocation is zero.
      if (!snap->Contains(index)) {
        // The root is no longer present on any
        // of the shadow stacks. We can retire it.
        {
          InterceptorBarrier barrier;
          __bsan_eject(info);
        }
        FreeBlock(index);
      } else {
        still_pending.Insert(index);
      }
      return;
    }
    if (status == PruneResult::Retain) {
      // It is possible for an allocation to have been
      // fully pruned but for it to still be alive
      // on the shadow stack. For example, this will
      // happen if an allocation is freed while one
      // of its aliases is within a ZCT. We need to
      // insert the allocation into the pending set,
      // without providing any tags for it.
      still_pending.Insert(index);
    }
  });
  pending_.Swap(still_pending);
  block_allocator.FlushCache(&block_cache_);
}

void GlobalContext::RequestGC() {
  // A handler that ran on this thread during a collection could not reach a
  // safepoint without waiting for the collection to finish.
  RuntimeScope scope;
  CurrentThread()->PublishStackPointer(memory_order_relaxed);
  // Get the current generation count
  uptr gen = atomic_load(&gc_gen_, memory_order_acquire);
  // Try and lock the garbage collector
  uptr expected = 0;
  if (atomic_compare_exchange_strong(&gc_lock_, &expected, 1,
                                     memory_order_acquire)) {
    // Check the generation count. If it is different from before,
    // then somebody else got here first and already ran the GC.
    uptr current_gen = atomic_load(&gc_gen_, memory_order_acquire);
    if (gen == current_gen) {
      {
        // No new threads are created
        ScopedThreadLock threads;
        // Every thread has reached a safepoint,
        // or is executing uninstrumented code,
        // and will reach a safepoint when it enters
        // back into instrumented code.
        ScopedStopTheWorldLock world(threads);
        // Nothing can add to the global
        // zero count table.
        Lock zct_lock(&GlobalCtx()->global_zct_lock_);
        {
          {
            ProvenanceSet snap;
            RunGarbageCollector(snap, threads);
          }
        }
      }
      atomic_fetch_add(&gc_gen_, 1, memory_order_relaxed);
    }
    // Release the lock, allowing the GC to run again.
    atomic_store(&gc_lock_, 0, memory_order_release);
  }
}

alignas(64) static char gctx[sizeof(GlobalContext)];
GlobalContext *GlobalCtx() {
  return reinterpret_cast<GlobalContext *>(&gctx[0]);
}

} // namespace __bsan
