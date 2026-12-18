//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "bsan.h"
#include "bsan_allocator.h"
#include "bsan_flags.h"
#include "bsan_global.h"
#include "bsan_interface_internal.h"
#include "bsan_thread.h"
#include "sanitizer_common/sanitizer_addrhashmap.h"
#include "sanitizer_common/sanitizer_atomic.h"
#include "sanitizer_common/sanitizer_common.h"
#include "sanitizer_common/sanitizer_file.h"
#include "sanitizer_common/sanitizer_flags.h"
#include "sanitizer_common/sanitizer_libc.h"
#include "sanitizer_common/sanitizer_placement_new.h"
#include "sanitizer_common/sanitizer_stackdepot.h"
#include "sanitizer_common/sanitizer_stacktrace.h"
#include "sanitizer_common/sanitizer_stacktrace_printer.h"
#include "sanitizer_common/sanitizer_symbolizer.h"

using namespace __sanitizer;

// We link against the Rust component of our runtime
// via weak symbols. Unless we intervene, the linker
// will always discard the Rust component, because
// strong dependencies are necessary to "pull" a symbol
// from a static archive. To avoid this situation, we
// define a dedicated, unused "anchor" symbol on the Rust
// side to create a strong link between the two components.
// When we run BorrowSanitizer in no-op mode, we define
// this symbol manually by passing a flag to the linker.
#if SANITIZER_LINUX
extern "C" void __borsan_rust_runtime_anchor(void);
USED static void (*const kBsanRustRuntimeAnchor)(void) =
    &__borsan_rust_runtime_anchor;
#endif

// Interface globals.
// Stores the function pointer of a possibly
// uninstrumented callee. We can check this against
// the current function's pointer to determine if we
// have been called from an uninstrumented context.
SANITIZER_INTERFACE_ATTRIBUTE
THREADLOCAL void *__borsan_marker = nullptr;

// The trigger for the garbage collector. When this
// flag is set, threads that hit a safepoint or
// an instrumented boundary will poll, and wait
// for the garbage collector to complete.
SANITIZER_INTERFACE_ATTRIBUTE
atomic_uint32_t __borsan_gc_trigger{0};

// When we call one of Rust's allocator shims, we need to
// mark the underlying function as being trusted by our runtime,
// so that the return provenace does not get clobbered by boundary
// validation. In these situations, we set the boundary marker to
// dedicated "trusted" marker, indicating that we can unconditionally
// trust that our caller was instrumented, even if we do not have
// access to its function pointer.
static constexpr uptr kTrustedMarker = 1;

// The number of variadic arguments that a function
// expects to receive.
SANITIZER_INTERFACE_ATTRIBUTE
THREADLOCAL uptr __borsan_var_arg_overflow = 0;

// A thread-local array used to store the "tag"
// component of variadic arguments.
SANITIZER_INTERFACE_ATTRIBUTE
THREADLOCAL u8 __borsan_var_arg_tag_tls[kTLSSizeBytes];

// A thread-local array used to store the "info"
// component of variadic arguments.
SANITIZER_INTERFACE_ATTRIBUTE
THREADLOCAL u8 __borsan_var_arg_info_tls[kTLSSizeBytes];

// A thread-local array used to store the "tag" component
// of parameters' provenance values.
alignas(kMinProvAlignment) SANITIZER_INTERFACE_ATTRIBUTE THREADLOCAL u8
    __borsan_param_tag_tls[kTLSSizeBytes];

// A thread-local array used to store the "info" component
// of parameters' provenance values.
alignas(kMinProvAlignment) SANITIZER_INTERFACE_ATTRIBUTE THREADLOCAL u8
    __borsan_param_info_tls[kTLSSizeBytes];

// A counter used to create globally-unique borrow tags.
SANITIZER_INTERFACE_ATTRIBUTE
atomic_uintptr_t __borsan_bor_tag_ctr{__borsan::kFirstConcreteTag};

// Accumulates the number of tree-node visits performed by the Rust runtime
// on this thread since the last garbage collection.
SANITIZER_INTERFACE_ATTRIBUTE
THREADLOCAL uptr __borsan_visits_since_gc = 0;

// Path substrings that identify a file as belonging to a dependency/toolchain
static const char *const kLibraryPathMarkers[] = {".cargo/", ".rustup/",
                                                  "cargo/", "rustup/"};

// Pointer to the start of the current frame within the shadow
// stack, which stores the provenance of pointers that are on
// the stack or in registers. The shadow stack is always a fully
// initialized and contiguous from the top of the stack to the
// current value of the stack pointer.
SANITIZER_INTERFACE_ATTRIBUTE
THREADLOCAL Provenance *__borsan_shadow_stack = nullptr;

namespace __borsan {
BlockAllocator block_allocator(LINKER_INITIALIZED, "blocks");

static StaticSpinMutex bsan_inited_mutex;
static atomic_uint8_t bsan_inited = {0};

static void SetBsanInited() {
  atomic_store(&bsan_inited, 1, memory_order_release);
}

bool BsanInited() {
  return atomic_load(&bsan_inited, memory_order_acquire) == 1;
}

bool GetGCTrigger(memory_order order) {
  return atomic_load(&__borsan_gc_trigger, order) != 0;
}

void SetGCTrigger(bool state, memory_order order) {
  atomic_store(&__borsan_gc_trigger, state, order);
}

extern "C" SANITIZER_WEAK_ATTRIBUTE void
__borsan_alloc_impl(void *base_addr, uptr size, Provenance prov, Span pc);

Provenance BsanAllocateMeta(void *ptr, uptr size, uptr span) {
  if (LIKELY(__borsan_alloc_impl)) {
    BorTag tag = atomic_fetch_add(&__borsan_bor_tag_ctr, kBorTagStride,
                                  memory_order_relaxed);
    BlockIndex block = CurrentThread()->AllocBlock();
    auto prov = Provenance(tag, block);
    __borsan_alloc_impl(ptr, size, prov, span);
    return prov;
  }
  return Provenance::omnivalid();
}

void AcquireProvenance(Provenance prov) {
  BsanThread *thread = CurrentThread();
  if (LIKELY(thread != nullptr)) {
    thread->AcquireProvenance(prov);
  } else {
    GlobalCtx()->AcquireProvenance(prov);
  }
}

// Asks the global context to run the garbage collector once this thread has
// either reported at least `visits_per_gc` tree-node visits, or grown its
// ZCT by at least `zct_inserts_per_gc` entries, since the last
// collection. The visit count tracks the cost of tree traversals and ZCT
// size acts as a fallback to absolute memory growth. The first thread to
// reach either threshold restarts both intervals for all of them. Concurrent
// requests across threads are coalesced by `RequestGC`.
static void MaybeRequestGC() {
  uptr interval = flags()->visits_per_gc;
  if (interval == 0)
    return;
  if (__borsan_visits_since_gc < interval) {
    uptr zct_interval = flags()->zct_inserts_per_gc;
    if (zct_interval == 0)
      return;
    BsanThread *thread = CurrentThread();
    if (thread == nullptr || thread->ZctGrowthSinceGC() < zct_interval)
      return;
  }
  // Clear our own counter up front. `RequestGC` does nothing if another
  // thread is already collecting or has just finished, and only a collection
  // that succeeds resets our counter.
  __borsan_visits_since_gc = 0;
  GlobalCtx()->RequestGC();
}

// Returns the desired length for the current stack trace.
// We add '1' to skip printing our runtime symbols in traces.
u32 GetStackTraceLen() {
  uptr stacktrace_max_len = flags()->stacktrace_max_len;
  return static_cast<u32>(stacktrace_max_len) + 1;
}

// Returns the provenance of the parameter at the given index. Each
// component is stored in its own TLS array, in slots of
// `kMinProvAlignment` bytes.
Provenance GetParamSlot(uptr idx) {
  DCHECK_LT(idx, kTLSSizeBytes / kMinProvAlignment);
  BorTag tag = reinterpret_cast<BorTag *>(__borsan_param_tag_tls)[idx];
  Block *block = reinterpret_cast<Block **>(__borsan_param_info_tls)[idx];
  return Provenance(tag, block);
}

// Returns a pointer to the slot on the shadow stack at the given index.
// The shadow stack grows downward, so we subtract by the given index
// plus one to adjust the for the zero-th slot.
Provenance *GetRetValSlot(uptr idx) {
  Provenance *slot = __borsan_shadow_stack - (idx + 1);
  __borsan_shadow_stack = slot;
  return slot;
}

// Clears the provenance from the given stack slot.
void ClearParamSlot(uptr idx) {
  DCHECK_LT(idx, kTLSSizeBytes / kMinProvAlignment);
  reinterpret_cast<BorTag *>(__borsan_param_tag_tls)[idx] = kOmnivalidTag;
}
void ClearRetValSlot(uptr idx) {
  *GetRetValSlot(idx) = Provenance::omnivalid();
}

// Prints a note suggesting users raise stacktrace_max_len when the trace was
// truncated. The unwind in HANDLE_ERROR is bounded by GetStackTraceLen(), so a
// trace that fills that buffer was (almost certainly) cut short.
static void MaybeWarnTruncated(StackTrace &stack) {
  if (stack.size >= GetStackTraceLen())
    Printf("\nnote: stack trace was truncated after %zu frames; set "
           "stacktrace_max_len (e.g. BSAN_OPTIONS=stacktrace_max_len=32) "
           "to capture more.\n",
           (uptr)(stack.size - 1));
}

// Prints a stack trace, using Rust's formatting.
void PrintStackTrace(StackTrace &stack) {
  Printf("stack backtrace:\n");
  if (GetEnv("BSAN_SYMBOLIZER") == nullptr) {
    for (uptr i = 1; i < stack.size; ++i) {
      Printf("%ld: %p\n", (i - 1), (void *)stack.trace[i]);
    }
    Printf("\nwarning: Symbolizer not found. Please add llvm-symbolizer"
           " to your PATH or set BSAN_SYMBOLIZER for source code info "
           "(recommended).\n");
    MaybeWarnTruncated(stack);
    return;
  }
  InternalScopedString frame_desc;
  for (uptr i = 1; i < stack.size; ++i) {
    uptr pc = StackTrace::GetPreviousInstructionPc(stack.trace[i]);
    SymbolizedStackHolder symbolized_stack(
        Symbolizer::GetOrInit()->SymbolizePC(pc));
    const SymbolizedStack *frame = symbolized_stack.get();
    if (frame) {
      StackTracePrinter::GetOrInit()->RenderFrame(
          &frame_desc, "%f\n      at %S", i, frame->info.address, &frame->info,
          common_flags()->symbolize_vs_style,
          common_flags()->strip_path_prefix);
      Printf("%ld: %s\n", (i - 1), frame_desc.data());
      frame_desc.clear();
    }
  }
  MaybeWarnTruncated(stack);
}

// Returns true if the file path belongs to a dependency or toolchain library.
static bool IsLibraryFile(const char *file) {
  if (!file || *file == '\0')
    return true;
  for (const char *marker : kLibraryPathMarkers) {
    if (internal_strstr(file, marker))
      return true;
  }
  return false;
}

// Returns true if any frame at this PC resolves to a user code file.
static bool HasUserInlineFrame(const SymbolizedStack *frame) {
  for (const SymbolizedStack *cur = frame; cur; cur = cur->next) {
    if (!IsLibraryFile(cur->info.file))
      return true;
  }
  return false;
}

// Locates the first user-code frame for the primary error location.
// Bounded above by __rust_begin_short_backtrace.
// Returns 0 when the symbolizer is unavailable or no user frame is found.
uptr FindUserFramePc(uptr pc, uptr bp) {
  if (GetEnv("BSAN_SYMBOLIZER") == nullptr)
    return 0;
  UNINITIALIZED BufferedStackTrace stack;
  stack.Unwind(pc, bp, nullptr, true, kStackTraceMax);
  for (uptr i = 1; i < stack.size; ++i) {
    SymbolizedStackHolder sym(Symbolizer::GetOrInit()->SymbolizePC(
        StackTrace::GetPreviousInstructionPc(stack.trace[i])));
    const SymbolizedStack *frame = sym.get();
    if (!frame)
      continue;
    if (frame->info.function &&
        internal_strstr(frame->info.function, "__rust_begin_short_backtrace"))
      break;
    if (HasUserInlineFrame(frame))
      return stack.trace[i];
  }
  return 0;
}

bool CallerIsInstrumented(void *sym) {
  if (__borsan_shadow_stack == nullptr) {
    return false;
  }
  bool matches = (__borsan_marker && ((uptr)__borsan_marker == kTrustedMarker ||
                                      __borsan_marker == sym));
  if (matches) {
    __borsan_marker = 0;
  } else {
    __borsan_var_arg_overflow = 0;
  }
  return matches;
}

static void OnStackUnwind(const SignalContext &sig, const void *,
                          BufferedStackTrace *stack) {
  stack->Unwind(StackTrace::GetNextInstructionPc(sig.pc), sig.bp, sig.context,
                /*request_fast=*/true, GetStackTraceLen());
}

static void BsanOnDeadlySignal(int signo, void *siginfo, void *context) {
  HandleDeadlySignal(siginfo, context, GetTid(), &OnStackUnwind, nullptr);
}

extern "C" SANITIZER_WEAK_ATTRIBUTE void
__borsan_internal_init(SharedSanitizerFlags *_flags) {}

static bool BsanInitInternal() {
  if (LIKELY(BsanInited()))
    return true;

  SanitizerToolName = "BorrowSanitizer";

  AvoidCVE_2016_2143();
  SharedSanitizerFlags flags;
  InitializeFlags(flags);
  new (GlobalCtx()) GlobalContext();

  InitializePlatformEarly();

  if (!InitShadowWithReExec()) {
    Printf("FATAL: BorrowSanitizer can not mmap the shadow memory.\n");
    DumpProcessMap();
    Die();
  }

  InitializeRustAllocator();
  {
    InterceptorBarrier barrier;
    __borsan_internal_init(&flags);
  }

  InitializeShadowedAllocator();
  InitializeInterceptors();
  InstallDeadlySignalHandlers(BsanOnDeadlySignal);
  InitializeTSD(PlatformTSDDtor);

  CreateMainThread();

  SetBsanInited();
  return true;
}

// Initialize as requested from some part of the runtime library
// (interceptors, allocator, etc).
void BsanInitFromRtl() {
  if (LIKELY(BsanInited()))
    return;
  SpinMutexLock lock(&bsan_inited_mutex);
  BsanInitInternal();
}

bool TryBsanInitFromRtl() {
  if (LIKELY(BsanInited()))
    return true;
  if (!bsan_inited_mutex.TryLock())
    return false;
  bool result = BsanInitInternal();
  bsan_inited_mutex.Unlock();
  return result;
}

} // namespace __borsan

SANITIZER_WEAK_ATTRIBUTE
void __borsan_format_pending_ub(uptr) {}
void __sanitizer::BufferedStackTrace::UnwindImpl(uptr pc, uptr bp,
                                                 void *context,
                                                 bool request_fast,
                                                 u32 max_depth) {
  using namespace __borsan;
  BsanThread *t = CurrentThread();
  if (!t || !StackTrace::WillUseFastUnwind(request_fast)) {
    // Block reports from our interceptors during _Unwind_Backtrace.
    InterceptorBarrier barrier;
    return Unwind(max_depth, pc, bp, context, t ? t->stack_top() : 0,
                  t ? t->stack_bottom() : 0, false);
  }
  if (StackTrace::WillUseFastUnwind(request_fast)) {
    Unwind(max_depth, pc, bp, nullptr, t->stack_top(), t->stack_bottom(), true);
  } else {
    Unwind(max_depth, pc, 0, context, 0, 0, false);
  }
}

using namespace __borsan;
extern "C" {

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_init() { BsanInitFromRtl(); }

// The name of `__borsan_init` from before the rename to BorSan. User programs
// may still call it, e.g. from their own `.preinit_array` entry, through a weak
// reference that would otherwise silently resolve to null.
SANITIZER_INTERFACE_ATTRIBUTE
void __bsan_init() __attribute__((alias("__borsan_init")));

/// When we call a possibly uninstrumented function, we store our frame
/// pointer in a thread-local variable, marking the "boundary" between
/// instrumented and uninstrumented code. Once we enter a function that
/// may have been called from uninstrumented code, we check to see if our
/// caller's frame pointer matches this boundary marker to determine if
/// we can trust our thread-local provenance arrays.
SANITIZER_INTERFACE_ATTRIBUTE
void *__borsan_mark(void *callee) {
  void *prev_marker = __borsan_marker;
  __borsan_marker = callee;
  if (BsanThread *thread = CurrentThread()) {
    thread->EnterSafeMode();
  }
  return prev_marker;
}

/// A general-purpose utility for copying shadow memory.
/// Receives precomputed shadow addresses for the source and
/// destination. Adjusts the reference counts of the destination.
/// Used to support variadic functions. All pointers must be aligned
/// to the size of a provenance value, by construction of the instrumentation
/// pass.
SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_shadow_join(void *dest, void *src_tag, void *src_info,
                          uptr size) {
  JoinShadow(dest, src_tag, src_info, size);
}

/// Clears the parameter provenance array if the frame pointer of the
/// caller of the current function does not match the boundary marker,
/// indicating that we crossed into uninstrumented code. If it does match the
/// boundary marker, then we reset the boundary marker to null, signaling that
/// when we are back within the caller, we can trust the provenance array for
/// the return value.
SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_validate_params(void *current_fn, uptr len, uptr var_arg_bytes) {
  bool trusted = CallerIsInstrumented(current_fn);
  if (!trusted) {
    internal_memset(&__borsan_param_tag_tls, 0, len * kMinProvAlignment);
    internal_memset(&__borsan_var_arg_tag_tls, 0, var_arg_bytes);
    __borsan_var_arg_overflow = 0;
  }
}

/// Ensures that the provenance array for the return value is valid.
/// If the boundary marker is null, then we called an instrumented function, so
/// we can trust that the contents of the array is valid. Otherwise, we need to
/// fill it with omnivalid provenance values for each pointer being returned. We
/// also need to restore the boundary marker to the value it had before the
/// function that was called.
SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_validate_retval(void *prev_marker, Provenance *frame, uptr len) {
  if (__borsan_marker) {
    for (uptr i = 0; i < len; ++i) {
      frame[i] = Provenance::omnivalid();
    }
  }
  __borsan_marker = prev_marker;
}

// Enters a "gc-unsafe" mode, meaning that the GC needs to wait
// until this thread hits a safepoint before we can collect its garbage.
// Returns a boolean indicating whether this thread was previously within
// a safe mode. If so, we need to return it to a safe mode on exit. This is
// not always the case. For example, an instrumented signal handler will be
// called while a thread is still within an unsafe mode. We do not want to
// return back into safe mode when the signal handler exits.
SANITIZER_INTERFACE_ATTRIBUTE
bool __borsan_enter_gc_unsafe() {
  BsanThread *thread = CurrentThread();
  if (UNLIKELY(!thread))
    return false;
  return thread->EnterUnsafeMode();
}

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_safepoint_poll() {
  BsanThread *thread = CurrentThread();
  if (UNLIKELY(!thread))
    return;
  // The "monotonic" load that we emit in LLVM
  // at safepoints may read a stale value. That is,
  // it may read "true" from the trigger for a collection
  // that has already finished. We emit an additional
  // "acquire" load here, which is ordered with the release
  // store in "Step 3" (see `bsan_global.cpp`) to avoid
  // unnecessarily polling.
  if (!GetGCTrigger(memory_order_acquire))
    return;
  // Polling ensures that this relaxed store will be
  // visible to the collector.
  thread->PublishStackPointer(memory_order_relaxed);
  thread->poll();
}

// Exits a GC unsafe context, setting the thread to a "gc-safe" mode
// if that's the mode that it was in before. This, paired with
// `__borsan_enter_gc_unsafe`, marks an "unsafe" scope within which
// the GC needs to wait until a thread reaches its safe point to
// be able to stop the world.
SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_exit_gc_unsafe(bool was_in_safe_mode_before) {
  if (!was_in_safe_mode_before)
    return;
  BsanThread *thread = CurrentThread();
  if (UNLIKELY(!thread))
    return;
  thread->EnterSafeMode();
}

// Symbolize a single PC into file:line:column, writing the file path into
// the provided buffer. Returns 0 on failure, 1 when the frame resolves to
// user code, and 2 when every candidate frame is internal library code
SANITIZER_INTERFACE_ATTRIBUTE
u32 __borsan_symbolize_pc(uptr pc, char *file_buf, uptr file_buf_len, u32 *line,
                          u32 *column) {
  __sanitizer::Symbolizer *sym = __sanitizer::Symbolizer::GetOrInit();
  if (!sym) {
    return 0;
  }
  __sanitizer::SymbolizedStack *res =
      sym->SymbolizePC(StackTrace::GetPreviousInstructionPc(pc));
  if (!res) {
    return 0;
  }
  // The chain lists inline frames innermost first.
  // Prefer the first frame that is not library code
  const __sanitizer::SymbolizedStack *best = nullptr;
  for (const __sanitizer::SymbolizedStack *cur = res; cur; cur = cur->next) {
    if (!cur->info.file)
      continue;
    if (!best)
      best = cur;
    if (!IsLibraryFile(cur->info.file)) {
      best = cur;
      break;
    }
  }
  if (!best) {
    res->ClearAll();
    return 0;
  }

  __sanitizer::internal_strlcpy(file_buf, best->info.file, file_buf_len);
  if (line)
    *line = best->info.line;
  if (column)
    *column = best->info.column;
  u32 result = IsLibraryFile(best->info.file) ? 2 : 1;
  res->ClearAll();
  return result;
}

// Read the entire file at path into the buffer.
// Returns the number of bytes read on success, 0 otherwise.
SANITIZER_INTERFACE_ATTRIBUTE
uptr __borsan_read_file(const char *path, char **file_buf, uptr *file_buf_len) {
  char *file = nullptr;
  uptr file_len = 0;
  uptr bytes_read = 0;
  error_t err;

  if (!ReadFileToBuffer(path, &file, &file_len, &bytes_read, (uptr)-1, &err)) {
    return 0;
  }
  if (bytes_read == 0) {
    UnmapOrDie(file, file_len);
    return 0;
  }

  *file_buf = file;
  *file_buf_len = file_len;
  return bytes_read;
}

// Free the buffer allocated by __borsan_read_file
SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_free_buffer(char *buf, uptr size) {
  if (buf && size > 0) {
    UnmapOrDie(buf, size);
  }
}

SANITIZER_WEAK_ATTRIBUTE
bool __borsan_retag_impl(void *object_addr, uptr access_size, u8 flags,
                         const uptr im_data[2], uptr im_len,
                         const uptr pin_data[2], uptr pin_len, Provenance prov,
                         Provenance *dest, Span pc);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_retag(void *object_addr, uptr access_size, u8 flags,
                    const uptr im_data[2], uptr im_len, const uptr pin_data[2],
                    uptr pin_len, BorTag bor_tag, Block *alloc_info,
                    void *dest) {
  if (__borsan_retag_impl) {
    GET_SPAN;
    InterceptorBarrier barrier;
    Provenance prov;
    bool had_error = __borsan_retag_impl(
        object_addr, access_size, flags, im_data, im_len, pin_data, pin_len,
        Provenance(bor_tag, alloc_info), &prov, span);
    HANDLE_ERROR(had_error);
    *(Provenance *)(dest) = prov;
    // We can only acquire provenance *after* we have rooted it to the
    // shadow stack. Otherwise, the GC could clean it up before we have
    // even started using it!
    AcquireProvenance(prov);
    MaybeRequestGC();
  }
}

SANITIZER_WEAK_ATTRIBUTE
bool __borsan_read_impl(void *ptr, uptr access_size, Provenance prov, Span pc);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_read(void *ptr, uptr access_size, BorTag bor_tag,
                   Block *alloc_info) {
  if (__borsan_read_impl) {
    GET_SPAN;
    InterceptorBarrier barrier;
    bool had_error = __borsan_read_impl(ptr, access_size,
                                        Provenance(bor_tag, alloc_info), span);
    HANDLE_ERROR(had_error);
  }
}

SANITIZER_WEAK_ATTRIBUTE
bool __borsan_write_impl(void *ptr, uptr access_size, Provenance prov, Span pc);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_write(void *ptr, uptr access_size, BorTag bor_tag,
                    Block *alloc_info) {
  if (__borsan_write_impl) {
    GET_SPAN;
    InterceptorBarrier barrier;
    bool had_error = __borsan_write_impl(ptr, access_size,
                                         Provenance(bor_tag, alloc_info), span);
    HANDLE_ERROR(had_error);
  }
}

SANITIZER_WEAK_ATTRIBUTE
bool __borsan_rc_inc_impl(Provenance prov);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_rc_inc(BorTag tag, Block *info, void *dest_shadow) {
  // Tags read from shadow memory may carry a slot offset.
  tag = RM_SHIFT(tag);
  if (!IsConcrete(tag))
    return;
  uptr dest = SHADOW_TO_MEM(dest_shadow);
  if (!dest)
    return;
  BsanThread *t = CurrentThread();
  bool is_thread = t && t->OwnsAddress(dest);
  if (is_thread) {
    return;
  }
  bool is_heap = IsHeapAddr(dest);
  if (is_heap) {
    if (ShadowedMetadata *meta = GetAllocMetaData((void *)dest))
      meta->SetContainsProvenance(true);
  }
  if (LIKELY(__borsan_rc_inc_impl)) {
    InterceptorBarrier barrier;
    __borsan_rc_inc_impl(Provenance(tag, info));
  }
}

SANITIZER_WEAK_ATTRIBUTE
bool __borsan_rc_dec_impl(Provenance prov);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_rc_dec(BorTag tag, Block *info, void *dest_shadow) {
  // Tags read from shadow memory may carry a slot offset.
  tag = RM_SHIFT(tag);
  if (!IsConcrete(tag))
    return;
  uptr dest = SHADOW_TO_MEM(dest_shadow);
  if (!dest)
    return;
  if (!IsHeapAddr(dest))
    return;
  if (LIKELY(__borsan_rc_dec_impl)) {
    InterceptorBarrier barrier;
    Provenance prov(tag, info);
    if (__borsan_rc_dec_impl(prov)) {
      AcquireProvenance(prov);
    }
  }
}

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_shadow_clear(void *dest, uptr size) { ClearShadow(dest, size); }

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_shadow_clear_aligned(void *dest_shadow, void *dest_origin,
                                   uptr size) {
  if (!MEM_IS_SHADOW(dest_shadow))
    return;
  // The instrumentation pass only calls this for whole slots, so clearing
  // the overlapping slots clears every slot in the range. The origin is
  // recomputed from the application address, so `dest_origin` is unused.
  ClearShadow((void *)SHADOW_TO_MEM(dest_shadow), size);
}

SANITIZER_INTERFACE_ATTRIBUTE
Block *__borsan_reserve_stack_slot() {
  Block *block = CurrentThread()->AllocBlock().block();
  internal_memset(block, 0, sizeof(atomic_uint64_t));
  return block;
}

SANITIZER_INTERFACE_ATTRIBUTE SANITIZER_WEAK_ATTRIBUTE bool
__borsan_dealloc(void *ptr, Provenance prov, Span pc) {
  return false;
}

SANITIZER_WEAK_ATTRIBUTE
void __borsan_alloc_stack_impl(void *base_addr, uptr size, Provenance prov,
                               Span pc);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_alloc_stack(void *base_addr, uptr size, BorTag bor_tag,
                          Block *alloc_info) {
  if (__borsan_alloc_stack_impl) {
    GET_SPAN;
    InterceptorBarrier barrier;
    __borsan_alloc_stack_impl(base_addr, size, Provenance(bor_tag, alloc_info),
                              span);
  }
}

SANITIZER_WEAK_ATTRIBUTE
void __borsan_dealloc_stack_impl(Provenance prov, Span pc);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_dealloc_stack(void *ptr, BorTag bor_tag, Block *alloc_info) {
  if (__borsan_dealloc_stack_impl) {
    GET_SPAN;
    InterceptorBarrier barrier;
    __borsan_dealloc_stack_impl(Provenance(bor_tag, alloc_info), span);
  }
}

SANITIZER_WEAK_ATTRIBUTE
void __borsan_expose_prov_impl(Provenance prov);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_expose_prov(BorTag bor_tag, Block *alloc_info) {
  if (__borsan_expose_prov_impl) {
    InterceptorBarrier barrier;
    __borsan_expose_prov_impl(Provenance(bor_tag, alloc_info));
  }
}

SANITIZER_WEAK_ATTRIBUTE
void __borsan_protector_end_impl(Provenance prov, Span pc);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_pop_frame(const Provenance *frame_start, uptr prot,
                        uptr alloca_vec_size) {
  if (__borsan_protector_end_impl && __borsan_dealloc_stack_impl) {
    GET_SPAN;
    InterceptorBarrier barrier;
    for (uptr i = 0; i < prot + alloca_vec_size; i++) {
      const Provenance prov = frame_start[i];
      if (i < prot) {
        __borsan_protector_end_impl(prov, span);
      } else if (UNLIKELY(prov.tag() == kInvalidTag)) {
        // We eagerly allocate blocks for `allocas`, but we assign
        // them a dedicated invalid tag until their first lifetime.
        // If an alloca never reaches its first lifetime, then
        // its tag will still be invalid, so we can free it
        // immediately.
        CurrentThread()->FreeBlock(prov.idx());
      } else {
        __borsan_dealloc_stack_impl(prov, span);
        AcquireProvenance(prov);
      }
    }
  }
}

SANITIZER_WEAK_ATTRIBUTE
void __borsan_print(Provenance prov) {}

SANITIZER_INTERFACE_ATTRIBUTE void __borsan_debug_print(void *ptr) {
  Provenance slot = GetParamSlot(0);
  InterceptorBarrier barrier;
  __borsan_print(slot);
}

SANITIZER_WEAK_ATTRIBUTE
void __borsan_print_borrow_state(Provenance prov) {}

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_debug_print_borrow_state(void *ptr) {
  Provenance slot = GetParamSlot(0);
  InterceptorBarrier barrier;
  __borsan_print_borrow_state(slot);
}

SANITIZER_WEAK_ATTRIBUTE
void __borsan_tree_size(Provenance prov) {}

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_debug_tree_size(void *ptr) {
  Provenance slot = GetParamSlot(0);
  InterceptorBarrier barrier;
  __borsan_tree_size(slot);
}

SANITIZER_WEAK_ATTRIBUTE
void __borsan_snapshot(Provenance prov) {}

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_debug_snapshot(void *ptr) {
  Provenance slot = GetParamSlot(0);
  InterceptorBarrier barrier;
  __borsan_snapshot(slot);
}

SANITIZER_WEAK_ATTRIBUTE void __borsan_print_diff(Provenance prov) {}

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_debug_print_diff(void *ptr) {
  Provenance slot = GetParamSlot(0);
  InterceptorBarrier barrier;
  __borsan_print_diff(slot);
}

// The names of the debugging functions above from before the rename to BorSan,
// which user programs may still call. Each is an alias of its function, rather
// than a wrapper around it, so that it reads the provenance of `ptr` from the
// same parameter slot.
#define BSAN_DEBUG_ALIAS(name)                                                 \
  SANITIZER_INTERFACE_ATTRIBUTE void __bsan_##name(void *ptr)                  \
      __attribute__((alias("__borsan_" #name)));
BSAN_DEBUG_ALIAS(debug_print)
BSAN_DEBUG_ALIAS(debug_print_borrow_state)
BSAN_DEBUG_ALIAS(debug_tree_size)
BSAN_DEBUG_ALIAS(debug_snapshot)
BSAN_DEBUG_ALIAS(debug_print_diff)
#undef BSAN_DEBUG_ALIAS

// Asks the global state to run the garbage collector. Any thread may call this;
// concurrent requests are coalesced into a single collection.
SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_request_gc() { GlobalCtx()->RequestGC(); }

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_abort() { Die(); }

} // extern "C"
