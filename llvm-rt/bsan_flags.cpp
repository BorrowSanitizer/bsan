//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "bsan_flags.h"
#include "bsan.h"
#include "sanitizer_common/sanitizer_common.h"
#include "sanitizer_common/sanitizer_flag_parser.h"
#include "sanitizer_common/sanitizer_flags.h"
#include "sanitizer_common/sanitizer_win_interception.h"

using namespace __sanitizer;

extern "C" SANITIZER_INTERFACE_ATTRIBUTE SANITIZER_WEAK_ATTRIBUTE const char *
__borsan_default_options();

// The name of `__borsan_default_options` from before the rename to BorSan,
// which user programs may still define.
extern "C" SANITIZER_INTERFACE_ATTRIBUTE SANITIZER_WEAK_ATTRIBUTE const char *
__bsan_default_options();

namespace __borsan {

Flags bsan_flags_dont_use_directly; // use via flags().

static const char *MaybeUseBsanDefaultOptionsCompileDefinition() {
#ifdef BSAN_DEFAULT_OPTIONS
  return SANITIZER_STRINGIFY(BSAN_DEFAULT_OPTIONS);
#else
  return "";
#endif
}

void Flags::SetDefaults() {
#define BSAN_FLAG(Type, Name, DefaultValue, Description) Name = DefaultValue;
#include "bsan_flags.inc"
#undef BSAN_FLAG
}

static void RegisterBsanFlags(FlagParser *parser, Flags *f) {
#define BSAN_FLAG(Type, Name, DefaultValue, Description)                       \
  RegisterFlag(parser, #Name, Description, &f->Name);
#include "bsan_flags.inc"
#undef BSAN_FLAG
}

static void DisplayHelpMessages(FlagParser *parser) {
  if (Verbosity()) {
    ReportUnrecognizedFlags();
  }

  if (common_flags()->help) {
    parser->PrintFlagDescriptions();
  }
}

static void InitializeDefaultFlags() {
  Flags *f = flags();
  FlagParser bsan_parser;

  // Set the default values and prepare for parsing BSan and common flags.
  SetCommonFlagsDefaults();
  {
    CommonFlags cf;
    cf.CopyFrom(*common_flags());
    if (const char *symbolizer_path = GetEnv("BSAN_SYMBOLIZER")) {
      cf.external_symbolizer_path = symbolizer_path;
    } else {
      cf.external_symbolizer_path = GetEnv("BSAN_SYMBOLIZER_PATH");
    }
    cf.allocator_may_return_null = 0;
    cf.allocator_release_to_os_interval_ms = 500;
    cf.exitcode = 1;
    OverrideCommonFlags(cf);
  }
  f->SetDefaults();

  RegisterBsanFlags(&bsan_parser, f);
  RegisterCommonFlags(&bsan_parser);

  // Override from BSan compile definition.
  const char *bsan_compile_def = MaybeUseBsanDefaultOptionsCompileDefinition();
  bsan_parser.ParseString(bsan_compile_def);

  // Override from user-specified string.
  bsan_parser.ParseString(__bsan_default_options());
  bsan_parser.ParseString(__borsan_default_options());

  // Override from command line. `BSAN_OPTIONS` is a shorthand for
  // `BORSAN_OPTIONS`; where both set a flag, `BORSAN_OPTIONS` wins.
  bsan_parser.ParseStringFromEnv("BSAN_OPTIONS");
  bsan_parser.ParseStringFromEnv("BORSAN_OPTIONS");

  InitializeCommonFlags();

  DisplayHelpMessages(&bsan_parser);
}

// Validate flags and report incompatible configurations
static void ProcessFlags() {
  // Flags *f = flags();
  // Flag validation goes here.
}

void InitializeFlags(SharedSanitizerFlags &shared) {
  InitializeDefaultFlags();
  ProcessFlags();

#if SANITIZER_WINDOWS
  // On Windows, weak symbols (such as the `__borsan_default_options` function)
  // are emulated by having the user program register which weak functions are
  // defined. The BSAN DLL will initialize flags prior to user module
  // initialization, so __borsan_default_options will not point to the user
  // definition yet. We still want to ensure we capture when options are passed
  // via
  // __borsan_default_options, so we add a callback to be run
  // when it is registered with the runtime.

  AddRegisterWeakFunctionCallback(
      reinterpret_cast<uptr>(__borsan_default_options), []() {
        // We call `InitializeDefaultFlags` again, instead of just parsing
        // `__borsan_default_options` directly, to ensure that flags set through
        // `BORSAN_OPTIONS` take precedence over those set through
        // `__borsan_default_options`.
        InitializeDefaultFlags();
        ProcessFlags();
        ApplyFlags();
      });
#endif

#define COPY_FLAG(name) (shared.name = __borsan::flags()->name)
  COPY_FLAG(node_debug_info);
  COPY_FLAG(tree_gc_min_nodes);
  COPY_FLAG(max_compacted_children);
  COPY_FLAG(wildcard);
}

} // namespace __borsan

SANITIZER_INTERFACE_WEAK_DEF(const char *, __borsan_default_options, void) {
  return "";
}

SANITIZER_INTERFACE_WEAK_DEF(const char *, __bsan_default_options, void) {
  return "";
}