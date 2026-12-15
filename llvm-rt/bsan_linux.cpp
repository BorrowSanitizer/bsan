//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "sanitizer_common/sanitizer_platform.h"
#if SANITIZER_LINUX

#include "bsan.h"
#include "bsan_thread.h"
#include <linux/membarrier.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace __borsan {

static pthread_key_t tsd_key;
static bool tsd_key_inited = false;
THREADLOCAL void *tsd_cache = nullptr;

void TSDSet(void *t) {
  // Make sure that `Destroy` gets called at the end.
  CHECK(tsd_key_inited);
  pthread_setspecific(tsd_key, t);
  tsd_cache = t;
}

void *TSDGet() {
  if (tsd_cache)
    return tsd_cache;
  // Make sure that `Destroy` gets called at the end.
  CHECK(tsd_key_inited);
  return pthread_getspecific(tsd_key);
}

void PlatformTSDDtor(void *tsd) {
  BsanThreadContext *context = (BsanThreadContext *)tsd;
  if (context->destructor_iterations > 1) {
    context->destructor_iterations--;
    CHECK_EQ(0, pthread_setspecific(tsd_key, tsd));
    return;
  }
  BlockSignals();
  BsanThread::TSDDtor(tsd);
  tsd_cache = nullptr;
}

void InitializeTSD(void (*destructor)(void *tsd)) {
  CHECK(!tsd_key_inited);
  tsd_key_inited = true;
  CHECK_EQ(0, pthread_key_create(&tsd_key, destructor));
}

void InitMembarrier() {
  // We're using the "private expedited" variant here, which effects
  // only the threads spawned by this process. This needs to be
  // preregistered: "A process must register its intent to use the private
  // expedited command prior to using it."
  CHECK_EQ(
      0, syscall(SYS_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0));
}

void Membarrier() {
  // Within a given thread, every read or write that
  // happens before this barrier will become globally visible.
  CHECK_EQ(0, syscall(SYS_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0));
}

} // namespace __borsan
#endif // SANITIZER_LINUX