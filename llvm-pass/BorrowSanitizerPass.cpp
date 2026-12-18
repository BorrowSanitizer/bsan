//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "BorrowSanitizerPass.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Plugins/PassPlugin.h"

using namespace llvm;

static llvm::PassPluginLibraryInfo getBorrowSanitizerPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "BorrowSanitizer", LLVM_VERSION_STRING,
          [](PassBuilder &PB) {
            PB.registerPipelineStartEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel Level) {
                  MPM.addPass(BorrowSanitizerNoMergeRetagsPass());
                });
            PB.registerOptimizerLastEPCallback([](ModulePassManager &MPM,
                                                  OptimizationLevel Level,
                                                  ThinOrFullLTOPhase Phase) {
              switch (Phase) {
              case ThinOrFullLTOPhase::FullLTOPreLink:
              case ThinOrFullLTOPhase::ThinLTOPreLink:
              case ThinOrFullLTOPhase::None: {
                MPM.addPass(BorrowSanitizerPass(BorrowSanitizerOptions()));
              } break;
              default:
                break;
              }
            });
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>) {
                  if (Name == "borsan-nomerge-retags") {
                    MPM.addPass(BorrowSanitizerNoMergeRetagsPass());
                    return true;
                  }
                  if (Name == "borsan") {
                    MPM.addPass(BorrowSanitizerPass(BorrowSanitizerOptions()));
                    return true;
                  }
                  return false;
                });
          }};
}

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo
llvmGetPassPluginInfo() {
  return getBorrowSanitizerPluginInfo();
}
