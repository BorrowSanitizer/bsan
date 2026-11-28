//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "Retag.h"
#include "BorrowSanitizerPass.h"
#include "llvm/IR/Module.h"
namespace llvm {
// Indicates that this is a call to one of
// BorrowSanitizer's retag intrinsic functions.
bool IsRetag(const CallBase *CB) {
  Function *Callee = CB->getCalledFunction();
  return CB->arg_size() == 5 && Callee &&
         Callee->getName().starts_with(RUST_FN("retag"));
}

PreservedAnalyses
BorrowSanitizerNoMergeRetagsPass::run(Module &M, ModuleAnalysisManager &AM) {
  for (Function &F : M) {
    if (F.getName().starts_with(RUST_FN("retag")))
      F.addFnAttr(Attribute::NoMerge);
  }
  return PreservedAnalyses::all();
}

} // namespace llvm