//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef BSAN_PASS_H
#define BSAN_PASS_H

#include "llvm/IR/PassManager.h"
#include "llvm/Support/CommandLine.h"

namespace llvm {

struct BorrowSanitizerOptions {
  BorrowSanitizerOptions() {};
};

struct BorrowSanitizerPass : public PassInfoMixin<BorrowSanitizerPass> {
  BorrowSanitizerPass(BorrowSanitizerOptions Options) : Options(Options) {}

  PreservedAnalyses run(Module &M, ModuleAnalysisManager &AM);
  static bool isRequired() { return true; }

private:
  BorrowSanitizerOptions Options;
};

// Marks BorrowSanitizer's retag intrinsics as `nomerge`. This needs to run at
// the start of the pipeline, before SimplifyCFG has a chance to merge retags
// that have different permissions.
//
// This is a temporary fix until `nomerge` semantics are upstreamed to rustc.
struct BorrowSanitizerNoMergeRetagsPass
    : public PassInfoMixin<BorrowSanitizerNoMergeRetagsPass> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &AM);
  static bool isRequired() { return true; }
};

} // namespace llvm

#endif // BSAN_PASS_H
