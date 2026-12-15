//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef BSAN_INTERFACE_INTERNAL_H
#define BSAN_INTERFACE_INTERNAL_H

#include "bsan.h"
#include "sanitizer_common/sanitizer_internal_defs.h"

using namespace __sanitizer;
using __borsan::Provenance;
using __borsan::Span;

// Private BorrowSanitizer interface
extern "C" {
SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_init();

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_abort();

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_memmove(void *dest, const void *src, uptr n);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_memcpy(void *dest, const void *src, uptr n);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_memset(void *s, int c, uptr n);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_shadow_clear(void *dest, uptr size);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_rc_dec(BorTag tag, Block *info, void *dest_shadow);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_expose_prov(BorTag bor_tag, Block *alloc_info);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_rc_inc(BorTag tag, Block *info, void *dest_shadow);

SANITIZER_INTERFACE_ATTRIBUTE
u32 __borsan_symbolize_pc(uptr pc, char *file_buf, uptr file_buf_len, u32 *line,
                          u32 *column);

SANITIZER_INTERFACE_ATTRIBUTE
uptr __borsan_read_file(const char *path, char **file_buf, uptr *file_buf_len);

SANITIZER_WEAK_ATTRIBUTE
bool __borsan_dealloc(void *ptr, Provenance prov, Span pc);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_read(void *ptr, uptr access_size, BorTag bor_tag,
                   Block *alloc_info);

SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_write(void *ptr, uptr access_size, BorTag bor_tag,
                    Block *alloc_info);

// Requests a garbage collection. Any thread may call this.
SANITIZER_INTERFACE_ATTRIBUTE
void __borsan_request_gc();

// The result of attempting to "prune" dead nodes from a tree.
enum class PruneResult : int {
  /// The allocation can be "ejected" from the GC,
  /// as long as it is no longer alive on any of the
  /// shadow stacks. All of its nodes are gone.
  Eject = 0,
  // All of the nodes in this allocation have been
  // removed by deallocation, but the allocation
  // itself is still somewhere in shadow memory
  // with a nonzero reference count. We can remove
  // it from the pending set. It'll be re-queued
  // when its reference count hits zero again.
  Remove = 1,
  // One or more nodes in this allocation are
  // still alive.
  Retain = 2,
};

// Prunes a list of nodes from a tree that correspond to the tags in the
// list. Returns an `EjectStatus`, indicating if the allocation metadata
// object can be reclaimed.
SANITIZER_WEAK_ATTRIBUTE
PruneResult __borsan_prune(Block *info, BorTag *tags, uptr len);

// Clears the contents of a block, so that it can be freed by the allocator;
SANITIZER_WEAK_ATTRIBUTE
void __borsan_eject(Block *info);

} // extern "C"

#endif
