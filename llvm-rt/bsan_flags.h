//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef BSAN_FLAGS_H
#define BSAN_FLAGS_H

#include "sanitizer_common/sanitizer_flag_parser.h"
#include "sanitizer_common/sanitizer_internal_defs.h"

// BSan flag values can be defined in four ways:
// 1) initialized with default values at startup.
// 2) overridden during compilation of BSan runtime by providing
// compile definition BSAN_DEFAULT_OPTIONS.
// 3) overridden from string returned by user-specified function
// __borsan_default_options() (or __bsan_default_options(), its name from
// before the rename to BorSan).
// 4) overridden from env variable BORSAN_OPTIONS (or BSAN_OPTIONS, its
// shorthand).

namespace __borsan {

using __sanitizer::uptr;

struct Flags {
#define BSAN_FLAG(Type, Name, DefaultValue, Description) Type Name;
#include "bsan_flags.inc"
#undef BSAN_FLAG
  void SetDefaults();
};

extern "C" struct SharedSanitizerFlags {
  bool wildcard;
  bool node_debug_info;
  uptr max_compacted_children;
  uptr tree_gc_min_nodes;
};

extern Flags bsan_flags_dont_use_directly;
inline Flags *flags() { return &bsan_flags_dont_use_directly; }

void InitializeFlags(SharedSanitizerFlags &shared);

} // namespace __borsan

#endif // BSAN_FLAGS_H