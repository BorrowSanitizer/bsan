//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#define SANITIZER_COMMON_NO_REDEFINE_BUILTINS

#include "bsan_interceptors.h"
#include "bsan.h"
#include "bsan_global.h"
#include "bsan_interface_internal.h"
#include "bsan_shadow.h"
#include "bsan_signal.h"
#include "bsan_thread.h"
#include "interception/interception.h"
#include "sanitizer_common/sanitizer_allocator.h"
#include "sanitizer_common/sanitizer_allocator_dlsym.h"
#include "sanitizer_common/sanitizer_allocator_interface.h"
#include "sanitizer_common/sanitizer_atomic.h"
#include "sanitizer_common/sanitizer_common.h"
#include "sanitizer_common/sanitizer_errno.h"
#include "sanitizer_common/sanitizer_errno_codes.h"
#include "sanitizer_common/sanitizer_libc.h"
#include "sanitizer_common/sanitizer_placement_new.h"
#include "sanitizer_common/sanitizer_platform_interceptors.h"
#include "sanitizer_common/sanitizer_stacktrace.h"
#include "sanitizer_common/sanitizer_vector.h"

using namespace __sanitizer;
using namespace __bsan;

// Interception is particularly tricky for BorrowSanitizer,
// because we need to coordinate with the garbage collector.
// An intercepted function will begin in "gc-safe" mode,
// because it will be recognized by the instrumentation
// pass as an external, maybe-uninstrumented function.
// If an interceptor requires an operation that touches the
// state of our runtime or shadow memory, then we need to
// enter into "gc-unsafe" mode. This requires inserting a
// `BlockGC` scoped object. On creation, this object will
// check to see if the GC is already running, and park
// the thread. Then, it will switch the thread's state over
// into a "gc-unsafe" mode until it exits the scope. We cannot
// do this for every single interceptor, or else we risk
// introducing deadlocks.

namespace __bsan {
THREADLOCAL int block_interception;
bool BlockInterception() { return block_interception; }
int OnExit() { return 0; }
} // namespace __bsan

DECLARE_REAL_AND_INTERCEPTOR(void *, malloc, usize size)
DECLARE_REAL_AND_INTERCEPTOR(void, free, void *ptr)
DECLARE_REAL(void *, memcpy, void *dest, const void *src, SIZE_T n)
DECLARE_REAL(void *, memset, void *dest, int c, SIZE_T n)
DECLARE_REAL(void *, memmove, void *dest, const void *src, SIZE_T n)

extern "C" int pthread_attr_init(void *attr);
extern "C" int pthread_attr_destroy(void *attr);

struct DlsymAlloc : public DlSymAllocator<DlsymAlloc> {
  static bool UseImpl() { return !BsanInited(); }
};

struct LocalInterceptorContext {
  bool block_interception;
};

// This variant helps for realloc, where we have a dealloc followed by an alloc.
// We can use the same gc-blocking scope for both functions.
static void *BsanAllocateMetaIntoStack(BlockGC &gc, void *ptr, SIZE_T size,
                                       bool is_inst, uptr span, uptr slot_idx) {
  if (is_inst) {
    Provenance *slot = GetRetValSlot(slot_idx);
    Provenance prov = BsanAllocateMeta(ptr, size, span);
    *slot = prov;
    AcquireProvenance(prov);
  }
  return ptr;
}

static void *BsanAllocateMetaIntoStack(void *ptr, SIZE_T size, bool is_inst,
                                       uptr span, uptr slot_idx) {
  BlockGC gc;
  return BsanAllocateMetaIntoStack(gc, ptr, size, is_inst, span, slot_idx);
}

static void *BsanAllocateMetaIntoHeap(void *ptr, SIZE_T size, bool is_inst,
                                      uptr span, void *dest) {
  if (is_inst) {
    BlockGC blocked;
    Provenance prov = BsanAllocateMeta(ptr, size, span);
    WriteShadow(dest, prov);
    AcquireProvenance(prov);
  } else {
    ClearShadow(dest, sizeof(void *));
  }
  return ptr;
}

extern "C" void *__bsan_crt_malloc(SIZE_T size, uptr alignment) {
  return RustAlloc(size, alignment);
}

INTERCEPTOR(void *, malloc, SIZE_T size) {
  if (DlsymAlloc::Use())
    return DlsymAlloc::Allocate(size);
  GET_SPAN;
  bool already_in_scope = BlockInterception();
  RuntimeScope scope;
  InterceptorBarrier barrier;
  void *ptr = bsan_malloc(size);
  bool is_inst = !already_in_scope && INST_CALLER(malloc);
  BsanAllocateMetaIntoStack(ptr, size, is_inst, span, 0);
  return ptr;
}

extern "C" void __bsan_crt_free(void *ptr) {
  if (UNLIKELY(!ptr))
    return;
  RustDealloc(ptr);
}

INTERCEPTOR(void, free, void *ptr) {
  if (UNLIKELY(!ptr))
    return;
  if (DlsymAlloc::PointerIsMine(ptr))
    return DlsymAlloc::Free(ptr);
  GET_SPAN_PC_BP;
  bool already_in_scope = BlockInterception();
  RuntimeScope scope;
  InterceptorBarrier barrier;
  if (!already_in_scope && INST_CALLER(free)) {
    BlockGC blocked;
    Provenance slot = GetParamSlot(0);
    bool had_error = __bsan_dealloc(ptr, slot, span);
    HANDLE_ERROR_PC_BP(had_error, pc, bp);
  }
  return bsan_deallocate(ptr);
}

INTERCEPTOR(void *, calloc, SIZE_T nmemb, SIZE_T size) {
  if (DlsymAlloc::Use())
    return DlsymAlloc::Callocate(nmemb, size);
  GET_SPAN;
  bool already_in_scope = BlockInterception();
  RuntimeScope scope;
  InterceptorBarrier barrier;
  void *ptr = bsan_calloc(nmemb, size);
  bool is_inst = !already_in_scope && INST_CALLER(calloc);
  BsanAllocateMetaIntoStack(ptr, nmemb * size, is_inst, span, 0);
  return ptr;
}

INTERCEPTOR(void *, realloc, void *ptr, SIZE_T size) {
  if (DlsymAlloc::Use() || DlsymAlloc::PointerIsMine(ptr))
    return DlsymAlloc::Realloc(ptr, size);
  GET_SPAN_PC_BP;
  bool already_in_scope = BlockInterception();
  RuntimeScope scope;
  InterceptorBarrier barrier;
  bool is_inst = !already_in_scope && INST_CALLER(realloc);
  // If the pointer is null, then realloc behaves like malloc,
  // so we can skip instrumenting the deallocation.
  {
    BlockGC gc;
    if (is_inst && ptr != nullptr) {
      Provenance slot = GetParamSlot(0);
      bool had_error = __bsan_dealloc(ptr, slot, span);
      HANDLE_ERROR_PC_BP(had_error, pc, bp);
    }
    void *nptr = bsan_realloc(ptr, size);
    if (is_inst) {
      BsanAllocateMetaIntoStack(gc, nptr, size, is_inst, span, 0);
    }
    return nptr;
  }
}

INTERCEPTOR(void *, aligned_alloc, SIZE_T alignment, SIZE_T size) {
  GET_SPAN;
  if (DlsymAlloc::Use())
    return DlsymAlloc::Allocate(size, alignment);
  bool already_in_scope = BlockInterception();
  RuntimeScope scope;
  InterceptorBarrier barrier;
  void *ptr = bsan_aligned_alloc(alignment, size);
  bool is_inst = !already_in_scope && INST_CALLER(aligned_alloc);
  return BsanAllocateMetaIntoStack(ptr, size, is_inst, span, 0);
}

#if SANITIZER_LINUX
INTERCEPTOR(void *, memalign, SIZE_T alignment, SIZE_T size) {
  GET_SPAN;
  if (DlsymAlloc::Use())
    return DlsymAlloc::Allocate(size, alignment);
  bool already_in_scope = BlockInterception();
  RuntimeScope scope;
  InterceptorBarrier barrier;
  void *ptr = bsan_memalign(alignment, size);
  bool is_inst = !already_in_scope && INST_CALLER(memalign);
  return BsanAllocateMetaIntoStack(ptr, size, is_inst, span, 0);
}
#endif

#if SANITIZER_LINUX
INTERCEPTOR(void *, __libc_memalign, SIZE_T alignment, SIZE_T size) {
  GET_SPAN;
  if (DlsymAlloc::Use())
    return DlsymAlloc::Allocate(size, alignment);
  bool already_in_scope = BlockInterception();
  RuntimeScope scope;
  InterceptorBarrier barrier;
  void *ptr = bsan_memalign(alignment, size);
  bool is_inst = !already_in_scope && INST_CALLER(__libc_memalign);
  return BsanAllocateMetaIntoStack(ptr, size, is_inst, span, 0);
}
#endif

#if SANITIZER_LINUX
INTERCEPTOR(void *, pvalloc, SIZE_T size) {
  GET_SPAN;
  if (DlsymAlloc::Use())
    return DlsymAlloc::Allocate(RoundUpTo(size, GetPageSizeCached()),
                                GetPageSizeCached());
  bool already_in_scope = BlockInterception();
  RuntimeScope scope;
  InterceptorBarrier barrier;
  void *ptr = bsan_pvalloc(size);
  bool is_inst = !already_in_scope && INST_CALLER(pvalloc);
  return BsanAllocateMetaIntoStack(ptr, size, is_inst, span, 0);
}
#endif

INTERCEPTOR(uptr, malloc_usable_size, void *ptr) { return bsan_mz_size(ptr); }

INTERCEPTOR(void *, valloc, SIZE_T size) {
  GET_SPAN;
  if (DlsymAlloc::Use())
    return DlsymAlloc::Allocate(size, GetPageSizeCached());
  bool already_in_scope = BlockInterception();
  RuntimeScope scope;
  InterceptorBarrier barrier;
  void *ptr = bsan_valloc(size);
  bool is_inst = !already_in_scope && INST_CALLER(valloc);
  return BsanAllocateMetaIntoStack(ptr, size, is_inst, span, 0);
}

INTERCEPTOR(int, posix_memalign, void **memptr, SIZE_T alignment, SIZE_T size) {
  GET_SPAN;
  if (DlsymAlloc::Use()) {
    void *ptr = DlsymAlloc::Allocate(size, alignment);
    if (UNLIKELY(!ptr))
      return errno_ENOMEM;
    *memptr = ptr;
    return 0;
  }
  bool already_in_scope = BlockInterception();
  RuntimeScope scope;
  InterceptorBarrier barrier;
  bool is_inst = !already_in_scope && INST_CALLER(posix_memalign);
  int res = bsan_posix_memalign(memptr, alignment, size);
  if (!res && is_inst) {
    BsanAllocateMetaIntoHeap(*memptr, size, is_inst, span, memptr);
  }
  return res;
}

extern "C" {

SANITIZER_INTERFACE_ATTRIBUTE void __bsan_memset(void *dest, int c, uptr n) {
  if (!BsanInited()) {
    REAL(memset)(dest, c, n);
    return;
  }
  if (BlockInterception()) {
    REAL(memset)(dest, c, n);
    return;
  }
  REAL(memset)(dest, c, n);
  RuntimeScope scope;
  ClearShadow(dest, n);
}

SANITIZER_INTERFACE_ATTRIBUTE void __bsan_memmove(void *dest, const void *src,
                                                  uptr n) {
  if (!BsanInited()) {
    REAL(memmove)(dest, src, n);
    return;
  }
  if (BlockInterception()) {
    REAL(memmove)(dest, src, n);
    return;
  }
  REAL(memmove)(dest, src, n);
  RuntimeScope scope;
  TransferShadow(dest, src, n);
}

SANITIZER_INTERFACE_ATTRIBUTE void __bsan_memcpy(void *dest, const void *src,
                                                 uptr n) {
  if (!BsanInited()) {
    REAL(memcpy)(dest, src, n);
    return;
  }
  if (BlockInterception()) {
    REAL(memcpy)(dest, src, n);
    return;
  }
  REAL(memcpy)(dest, src, n);
  RuntimeScope scope;
  TransferShadow(dest, src, n);
}

} // extern "C"

void BSanAtExitWrapper() {
  AtExitRecord *r;
  {
    Lock l(&GlobalCtx()->at_exit_lock());

    Vector<AtExitRecord *> &stack = GlobalCtx()->at_exit_stack();
    uptr element = stack.Size() - 1;
    r = stack[element];
    stack.PopBack();
  }

  ClearParamSlot(0);
  ((void (*)())r->func)();
  InternalFree(r);
}

void BSanCxaAtExitWrapper(void *arg) {
  ClearParamSlot(0);
  AtExitRecord *r = (AtExitRecord *)arg;
  // libc before 2.27 had race which caused occasional double handler execution
  // https://sourceware.org/ml/libc-alpha/2017-08/msg01204.html
  if (!r->func)
    return;
  r->func(r->arg);
  r->func = nullptr;
}

static int setup_at_exit_wrapper(void (*f)(), void *arg, void *dso);

// Unpoison argument shadow for C++ module destructors.
INTERCEPTOR(int, __cxa_atexit, void (*func)(void *), void *arg,
            void *dso_handle) {
  if (!BsanInited())
    return REAL(__cxa_atexit)(func, arg, dso_handle);
  return setup_at_exit_wrapper((void (*)())func, arg, dso_handle);
}

// Unpoison argument shadow for C++ module destructors.
INTERCEPTOR(int, atexit, void (*func)()) {
  // Avoid calling real atexit as it is unreachable on at least on Linux.
  if (!BsanInited())
    return REAL(__cxa_atexit)((void (*)(void *a))func, 0, 0);
  return setup_at_exit_wrapper((void (*)())func, 0, 0);
}

static int setup_at_exit_wrapper(void (*f)(), void *arg, void *dso) {
  ENSURE_BSAN_INITED();
  auto *r = (AtExitRecord *)InternalAlloc(sizeof(AtExitRecord));
  r->func = (void (*)(void *a))f;
  r->arg = arg;
  int res;
  if (!dso) {
    // NetBSD does not preserve the 2nd argument if dso is equal to 0
    // Store ctx in a local stack-like structure
    Lock l(&GlobalCtx()->at_exit_lock());
    res = REAL(__cxa_atexit)((void (*)(void *a))BSanAtExitWrapper, 0, 0);
    if (!res) {
      GlobalCtx()->at_exit_stack().PushBack(r);
    }
  } else {
    res = REAL(__cxa_atexit)(BSanCxaAtExitWrapper, r, dso);
  }
  return res;
}

// Miri-specific interceptors

INTERCEPTOR(void, miri_promise_symbolic_alignment, void *ptr,
            SIZE_T promised_align) {
  uptr remainder = ((uptr)ptr % promised_align);
  if (UNLIKELY(remainder != 0)) {
    uptr pc = StackTrace::GetCurrentPc();
    uptr bp = GET_CURRENT_FRAME();
    ScopedErrorReportLock::Lock();
    UNINITIALIZED BufferedStackTrace stack;
    stack.Unwind(pc, bp, nullptr, true, __bsan::GetStackTraceLen());
    uptr actual_align = (promised_align + remainder) % sizeof(SIZE_T);
    Report("error: misaligned access. promised "
           "alignment %zd but actually had alignment %zd\n\n",
           promised_align, actual_align);
    PrintStackTrace(stack);
    Die();
  }
}

#define COMMON_INTERCEPT_FUNCTION(name) BSAN_INTERCEPT_FUNC(name)

#define COMMON_INTERCEPT_FUNCTION_VER(name, ver)                               \
  BSAN_INTERCEPT_FUNC_VER(name, ver)

#define COMMON_INTERCEPT_FUNCTION_VER_UNVERSIONED_FALLBACK(name, ver)          \
  BSAN_INTERCEPT_FUNC_VER_UNVERSIONED_FALLBACK(name, ver)

#define COMMON_INTERCEPTOR_UNPOISON_PARAM(count)                               \
  do {                                                                         \
  } while (false)

#define COMMON_INTERCEPTOR_WRITE_RANGE(ctx, ptr, size)                         \
  do {                                                                         \
    BlockGC blocked;                                                           \
    __bsan_shadow_clear(ptr, size);                                            \
  } while (false)

#define COMMON_INTERCEPTOR_READ_RANGE(ctx, ptr, size)                          \
  do {                                                                         \
  } while (false)

#define COMMON_INTERCEPTOR_INITIALIZE_RANGE(ptr, size)                         \
  do {                                                                         \
  } while (false)

#define COMMON_INTERCEPTOR_ENTER(ctx, func, ...)                               \
  do {                                                                         \
    if (!TryBsanInitFromRtl()) {                                               \
      return REAL(func)(__VA_ARGS__);                                          \
    }                                                                          \
  } while (false);                                                             \
  BSAN_INTERCEPTOR_ENTER(ctx, func);

#define COMMON_INTERCEPTOR_DIR_ACQUIRE(ctx, path)                              \
  do {                                                                         \
  } while (false)
#define COMMON_INTERCEPTOR_FD_ACQUIRE(ctx, fd)                                 \
  do {                                                                         \
  } while (false)
#define COMMON_INTERCEPTOR_FD_RELEASE(ctx, fd)                                 \
  do {                                                                         \
  } while (false)
#define COMMON_INTERCEPTOR_FD_SOCKET_ACCEPT(ctx, fd, newfd)                    \
  do {                                                                         \
  } while (false)
#define COMMON_INTERCEPTOR_SET_THREAD_NAME(ctx, name)                          \
  do {                                                                         \
  } while (false)
#define COMMON_INTERCEPTOR_SET_PTHREAD_NAME(ctx, thread, name)                 \
  do {                                                                         \
  } while (false)
#define COMMON_INTERCEPTOR_BLOCK_REAL(name) REAL(name)
#define COMMON_INTERCEPTOR_ON_EXIT(ctx) OnExit()

#define COMMON_INTERCEPTOR_LIBRARY_LOADED(filename, handle)                    \
  do {                                                                         \
  } while (false)
#define COMMON_INTERCEPTOR_NOTHING_IS_INITIALIZED (!BsanInited())

#define COMMON_INTERCEPTOR_GET_TLS_RANGE(begin, end) *begin = *end = 0;

#define COMMON_INTERCEPTOR_MEMSET_IMPL(ctx, block, c, size)                    \
  {                                                                            \
    (void)ctx;                                                                 \
    BlockGC gc;                                                                \
    __bsan_memset(block, c, size);                                             \
    return block;                                                              \
  }
#define COMMON_INTERCEPTOR_MEMMOVE_IMPL(ctx, to, from, size)                   \
  {                                                                            \
    (void)ctx;                                                                 \
    BlockGC gc;                                                                \
    __bsan_memmove(to, from, size);                                            \
    return to;                                                                 \
  }
#define COMMON_INTERCEPTOR_MEMCPY_IMPL(ctx, to, from, size)                    \
  {                                                                            \
    (void)ctx;                                                                 \
    BlockGC gc;                                                                \
    __bsan_memcpy(to, from, size);                                             \
    return to;                                                                 \
  }

#define COMMON_INTERCEPTOR_COPY_STRING(ctx, to, from, size)                    \
  do {                                                                         \
  } while (false)

#define COMMON_INTERCEPTOR_MMAP_IMPL(ctx, mmap, addr, length, prot, flags, fd, \
                                     offset)                                   \
  do {                                                                         \
    return REAL(mmap)(addr, length, prot, flags, fd, offset);                  \
  } while (false)

// clang-format off
#include "sanitizer_common/sanitizer_common_interceptors_memintrinsics.inc"
#include "sanitizer_common/sanitizer_common_interceptors.inc"
// clang-format on

#define SIGNAL_INTERCEPTOR_ENTER() ENSURE_BSAN_INITED()
#define SIGNAL_INTERCEPTOR_SIGACTION_IMPL(signum, act, oldact)                 \
  {                                                                            \
    return SigactionImpl(signum, act, oldact);                                 \
  }
#define SIGNAL_INTERCEPTOR_SIGNAL_IMPL(func, signum, handler)                  \
  {                                                                            \
    return SignalImpl(signum, handler);                                        \
  }

#include "sanitizer_common/sanitizer_signal_interceptors.inc"

#define COMMON_SYSCALL_PRE_READ_RANGE(p, s)                                    \
  do {                                                                         \
  } while (false)
#define COMMON_SYSCALL_PRE_WRITE_RANGE(p, s)                                   \
  do {                                                                         \
  } while (false)
#define COMMON_SYSCALL_POST_READ_RANGE(p, s)                                   \
  do {                                                                         \
  } while (false)
#define COMMON_SYSCALL_POST_WRITE_RANGE(p, s)                                  \
  do {                                                                         \
    BlockGC gc;                                                                \
    __bsan_shadow_clear(p, s);                                                 \
  } while (false)

// clang-format off
#include "sanitizer_common/sanitizer_common_syscalls.inc"
#include "sanitizer_common/sanitizer_syscalls_netbsd.inc"
// clang-format on

static thread_return_t THREAD_CALLING_CONV bsan_thread_start(void *arg) {
  BsanThread *t = (BsanThread *)arg;
  SetCurrentThread(t);
  auto self = GetThreadSelf();
  auto args = GetThreadArgRetval().GetArgs(self);
  t->ThreadStart(GetTid());

#if SANITIZER_FREEBSD || SANITIZER_LINUX || SANITIZER_NETBSD ||                \
    SANITIZER_SOLARIS
  __sanitizer_sigset_t sigset;
  t->GetStartData(sigset);
  SetSigProcMask(&sigset, nullptr);
#endif

  thread_return_t retval = (*args.routine)(args.arg_retval);
  GetThreadArgRetval().Finish(self, retval);
  return retval;
}

INTERCEPTOR(int, pthread_create, void *thread, void *attr,
            void *(*start_routine)(void *), void *arg) {
  ENSURE_BSAN_INITED();
  EnsureMainThreadIDIsCorrect();
  bool detached = [attr]() {
    int d = 0;
    return attr && !REAL(pthread_attr_getdetachstate)(attr, &d) &&
           IsStateDetached(d);
  }();
  u32 current_tid = GetCurrentTidOrInvalid();
  __sanitizer_sigset_t sigset = {};
#if SANITIZER_LINUX
  // We need to block signals here. Otherwise,
  // if the user has an intercepted asynchronous signal
  // handler, then we could end up within an instrumented
  // function without the current thread registered. This wouldn't
  // necessarily be a problem — we already need to account for the
  // current thread being null if a thread exits and an instrumented
  // TLS destructor fires afterward — but we want to avoid this situation
  // whenever possible.
  ScopedBlockSignals block(&sigset);
#endif
  BsanThread *t = BsanThread::Create(sigset, current_tid, detached);
  int result;
  {
    GetThreadArgRetval().Create(detached, {start_routine, arg}, [&]() -> uptr {
      result = REAL(pthread_create)(thread, attr, bsan_thread_start, t);
      return result ? 0 : *(uptr *)(thread);
    });
  }
  if (result != 0) {
    // If the thread didn't start delete the BsanThread to avoid leaking it.
    // Note BsanThreadContexts never get destroyed so the BsanThreadContext
    // that was just created for the BsanThread is wasted.
    t->Destroy();
  }
  return result;
}

INTERCEPTOR(int, pthread_join, void *thread, void **retval) {
  int result;
  GetThreadArgRetval().Join((uptr)thread, [&]() {
    result = REAL(pthread_join)(thread, retval);
    return !result;
  });
  return result;
}

INTERCEPTOR(int, pthread_detach, void *thread) {
  int result;
  GetThreadArgRetval().Detach((uptr)thread, [&]() {
    result = REAL(pthread_detach)(thread);
    return !result;
  });
  return result;
}

INTERCEPTOR(void, pthread_exit, void *retval) {
  GetThreadArgRetval().Finish(GetThreadSelf(), retval);
  REAL(pthread_exit)(retval);
}

namespace __bsan {

void InitializeInterceptors() {
  __interception::DoesNotSupportStaticLinking();

  InitializeCommonInterceptors();
  InitializeSignalInterceptors();

  BSAN_INTERCEPT_FUNC(pthread_create);
  BSAN_INTERCEPT_FUNC(pthread_join);
  BSAN_INTERCEPT_FUNC(pthread_detach);
  BSAN_INTERCEPT_FUNC(pthread_exit);
  BSAN_INTERCEPT_FUNC(free);
  BSAN_INTERCEPT_FUNC(malloc);
  BSAN_INTERCEPT_FUNC(calloc);
  BSAN_INTERCEPT_FUNC(realloc);
  BSAN_INTERCEPT_FUNC(aligned_alloc);
  BSAN_INTERCEPT_FUNC(memalign);
  BSAN_INTERCEPT_FUNC(__libc_memalign);
  BSAN_INTERCEPT_FUNC(valloc);
  BSAN_INTERCEPT_FUNC(pvalloc);
  BSAN_INTERCEPT_FUNC(posix_memalign);
  BSAN_INTERCEPT_FUNC(atexit);
  BSAN_INTERCEPT_FUNC(__cxa_atexit);
}

} // namespace __bsan

// DEFINE_INTERNAL_PTHREAD_FUNCTIONS.
namespace __sanitizer {
int internal_pthread_create(void *th, void *attr, void *(*callback)(void *),
                            void *param) {
  InterceptorBarrier barrier;
  return REAL(pthread_create)(th, attr, callback, param);
}
int internal_pthread_join(void *th, void **ret) {
  InterceptorBarrier barrier;
  return REAL(pthread_join)(th, ret);
}
} // namespace __sanitizer
