//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "BorrowSanitizerPass.h"
#include "InstrumentationPlan.h"
#include "Retag.h"
#include "llvm/Analysis/DomTreeUpdater.h"
#include "llvm/Analysis/GlobalsModRef.h"
#include "llvm/Analysis/MemoryBuiltins.h"
#include "llvm/Analysis/StackLifetime.h"
#include "llvm/Analysis/StackSafetyAnalysis.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/AttributeMask.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/CycleInfo.h"
#include "llvm/IR/DIBuilder.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/EHPersonalities.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/InstVisitor.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/MDBuilder.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PatternMatch.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/AtomicOrdering.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/Transforms/Scalar/PlaceSafepoints.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/EscapeEnumerator.h"
#include "llvm/Transforms/Utils/Instrumentation.h"
#include "llvm/Transforms/Utils/Local.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include "llvm/Transforms/Utils/PromoteMemToReg.h"

#define BSAN_PREFIX "__bsan_"
#define BSAN(name) BSAN_PREFIX name

using namespace llvm;
using namespace llvm::PatternMatch;

// Provenance is two words: a borrow tag and
// a pointer to an allocation metadata object.
static const unsigned kProvenanceSize = 16;
static const Align kMinProvAlignment = Align(8);

// Borrow tags are assigned in multiples of `kBorTagStride`.
// The low 3 bits of a tag stored in shadow memory hold the byte offset [0, 7]
// of the pointer within its 8-byte provenance slot.
static const uint64_t kBorTagStride = uint64_t(1) << 3;
static const uint64_t kBorTagOffsetMask = kBorTagStride - 1;
static const uint64_t kOmnivalidTag = 0 * kBorTagStride;
static const uint64_t kInvalidTag = 1 * kBorTagStride;
static const uint64_t kWildcardTag = 2 * kBorTagStride;

// The number of bytes that can be
// stored within a TLS array for
// variadic arguments.
static const unsigned kVarArgTLSSizeBytes = 800;
static const uint64_t kParamTLSSlots = kVarArgTLSSizeBytes / 8;

// BorrowSanitizer's garbage collector requires a set of
// "safepoints", where threads can be interrupted while the
// runtime is in a consistent state. We reuse LLVM's existing
// GC infrastructure to insert these, with the "statepoint-example"
// safepoint mode. This inserts calls to "gc.safepoint_poll" at
// function entry, exit, and in the backedges of loops. These
// functions are replaced by our custom behavior.
static const char *const kSafepointGCName = "statepoint-example";
static const char *const kSafepointPollName = "gc.safepoint_poll";

static cl::opt<bool> ClHandleAsmConservative(
    "bsan-asm-conservative",
    cl::desc("Conservatively handle inline assembly by setting all pointer "
             "outputs to wildcard Provenance"),
    cl::Hidden, cl::init(true));

static cl::opt<bool>
    ClAvoidBlockingDuringAsm("bsan-asm-avoid-blocking",
                             cl::desc("Enter \"GC-safe\" mode during inline "
                                      "assembly operations with side-effects."),
                             cl::Hidden, cl::init(true));

static cl::opt<bool> ClInstrumentVariadics(
    "bsan-variadics", cl::desc("Instrument functions with variadic arguments."),
    cl::Hidden, cl::init(true));

static cl::opt<bool> ClTrustAlignHints(
    "bsan-trust-align",
    cl::desc("Trust alignment hints when loading and storing provenance. "
             " If this setting is disabled, then BorrowSanitizer will be "
             "slightly slower, but it will"
             " be more robust against programs that have alignment-related "
             "undefined behavior."),
    cl::Hidden, cl::init(true));

static AtomicOrdering addReleaseOrdering(AtomicOrdering A) {
  switch (A) {
  case AtomicOrdering::NotAtomic:
    return AtomicOrdering::NotAtomic;
  case AtomicOrdering::Unordered:
  case AtomicOrdering::Monotonic:
  case AtomicOrdering::Release:
    return AtomicOrdering::Release;
  case AtomicOrdering::Acquire:
  case AtomicOrdering::AcquireRelease:
    return AtomicOrdering::AcquireRelease;
  case AtomicOrdering::SequentiallyConsistent:
    return AtomicOrdering::SequentiallyConsistent;
  }
  llvm_unreachable("Unknown ordering");
}

static Value *ptradd(IRBuilder<> &IRB, Value *Pointer, Value *Offset) {
  if (match(Offset, m_Zero()))
    return Pointer;
  return IRB.CreateGEP(IRB.getInt8Ty(), Pointer, Offset);
}

static Value *ptrsub(IRBuilder<> &IRB, Value *Pointer, Value *Offset) {
  return ptradd(IRB, Pointer, IRB.CreateNeg(Offset));
}

static Constant *getOrInsertTLSGlobal(Module &M, StringRef Name, Type *Ty) {
  return M.getOrInsertGlobal(Name, Ty, [&] {
    return new GlobalVariable(
        M, Ty, false, GlobalVariable::ExternalLinkage, nullptr, Name, nullptr,
        GlobalVariable::InitialExecTLSModel, std::nullopt, true);
  });
}

static Constant *getOrInsertGlobal(Module &M, StringRef Name, Type *Ty) {
  return M.getOrInsertGlobal(Name, Ty, [&] {
    return new GlobalVariable(
        M, Ty, false, GlobalVariable::ExternalLinkage, nullptr, Name, nullptr,
        GlobalVariable::NotThreadLocal, std::nullopt, true);
  });
}

/// Indicates if the given function requires boundary validation (e.g.),
/// it may be called from an uninstrumented context, or from an instrumented
/// context that uses a different ABI lowering for parameter types.
static bool needsBoundaryValidation(const Function *Callee) {
  if (!Callee)
    return true;
  return !Callee->hasLocalLinkage() || Callee->hasAddressTaken();
}

namespace {
// Memory map parameters used in application-to-shadow address calculation.
// Offset = (Addr & ~AndMask) ^ XorMask
// Shadow = ShadowBase + Offset
// Origin = OriginBase + Offset
struct MemoryMapParams {
  uint64_t AndMask;
  uint64_t XorMask;
  uint64_t ShadowBase;
  uint64_t OriginBase;
};

// A static or dynamic offset as a number
// of provenance slots.
struct ProvenanceOffset {
  Value *Val;
  ProvenanceOffset() {}
  ProvenanceOffset(Value *Val) : Val(Val) {
    if (auto *CI = dyn_cast<ConstantInt>(Val)) {
      assert(CI->getZExtValue() % kMinProvAlignment.value() == 0);
    }
  }
  ProvenanceOffset(Type *Ty, uint64_t Bytes) {
    assert(alignTo(Bytes, kMinProvAlignment) == Bytes);
    Val = ConstantInt::get(Ty, Bytes);
  }

  // Returns a provenance offset by rounding the given offset
  // down to the nearest multiple of the alignment.
  static ProvenanceOffset alignDown(IRBuilder<> &IRB, Value *Offset) {
    const uint64_t Align = kMinProvAlignment.value();
    if (auto *CI = dyn_cast<ConstantInt>(Offset)) {
      if (CI->getZExtValue() % Align == 0) {
        return ProvenanceOffset(Offset);
      }
    }
    Type *OffsetTy = Offset->getType();
    Value *Mask = ConstantInt::get(OffsetTy, ~(Align - 1));
    return ProvenanceOffset(IRB.CreateAnd(Offset, Mask));
  }

  // Returns a provenance offset by aligning the given offset.
  // Offsets that are already aligned will remain unadjusted.
  static ProvenanceOffset alignUp(IRBuilder<> &IRB, Value *Offset) {
    // Computes: `(size + (align-1)) & ~(align - 1)`
    const uint64_t Align = kMinProvAlignment.value();
    Type *OffsetTy = Offset->getType();
    Value *Addr = IRB.CreateAdd(Offset, ConstantInt::get(OffsetTy, Align - 1));
    return alignDown(IRB, Addr);
  }
};

} // end anonymous namespace

// x86_64 Linux
static const MemoryMapParams kLinuxX8664MemoryMapParams = {
    0,              // AndMask (not used)
    0x500000000000, // XorMask
    0,              // ShadowBase (not used)
    0x100000000000, // OriginBase
};

// aarch64 Linux
static const MemoryMapParams kLinuxAArch64MemoryMapParams = {
    0,               // AndMask (not used)
    0x0B00000000000, // XorMask
    0,               // ShadowBase (not used)
    0x0200000000000, // OriginBase
};

namespace {

// A component of a type that carries provenance information.
struct ProvenanceField {
  // The byte offset of this field within its outermost type.
  uint64_t ByteOffset;
  // The number of provenance values in this field.
  ElementCount Elems;

public:
  ProvenanceField(uint64_t ByteOffset, ElementCount Elems)
      : ByteOffset(ByteOffset), Elems(Elems) {}

  // The index of the provenance slot containing the start of this field.
  uint64_t getSlotIdx() const { return ByteOffset / kMinProvAlignment.value(); }

  // The alignment of this field, given the alignment of its outermost type.
  Align getAlign(Align OuterAlign) const {
    return commonAlignment(OuterAlign, ByteOffset);
  }

  Value *getByteOffset(Type *IntptrTy) const {
    return ConstantInt::get(IntptrTy, ByteOffset);
  }

  bool isSlotAligned() const {
    return ByteOffset % kMinProvAlignment.value() == 0;
  }

  // The byte width of this field. Each provenance value covers
  // a single pointer-sized slot.
  Value *getByteWidth(IRBuilder<> &IRB, Type *IntptrTy) const {
    Value *NumProv = IRB.CreateElementCount(IntptrTy, Elems);
    return IRB.CreateMul(NumProv,
                         ConstantInt::get(IntptrTy, kMinProvAlignment.value()));
  }
};

// Instrument functions of a module to detect violations of Rust's aliasing
// model.
//
// Instantiating BorrowSanitizer inserts the bsan runtime library API function
// declarations into the module if they don't exist already. Instantiating
// ensures the __bsan_init function is in the list of global constructors for
// the module.
struct BorrowSanitizer {
public:
  BorrowSanitizer(Module &M, ModuleAnalysisManager &MAM) {
    C = &(M.getContext());
    DL = &M.getDataLayout();
    TargetTriple = Triple(M.getTargetTriple());

    switch (TargetTriple.getOS()) {
    case Triple::Linux:
      switch (TargetTriple.getArch()) {
      case Triple::x86_64:
        MapParams = &kLinuxX8664MemoryMapParams;
        break;
      case Triple::aarch64:
        MapParams = &kLinuxAArch64MemoryMapParams;
        break;
      default:
        report_fatal_error("unsupported architecture");
      }
      break;
    default:
      report_fatal_error("unsupported operating system");
    }

    PtrTy = PointerType::getUnqual(*C);
    IntptrTy = DL->getIntPtrType(*C);
    ProvenanceTy = StructType::get(IntptrTy, PtrTy);
    ProvenanceSize = ConstantInt::get(IntptrTy, kProvenanceSize);
  }
  bool instrumentModule(Module &M);
  bool instrumentFunction(Function &F, FunctionAnalysisManager &FAM,
                          const StackSafetyGlobalInfo &SSGI);
  void enableSafepoints(Module &M);
  void disableSafepoints(Module &M);

private:
  friend struct VarArgHelperBase;
  friend struct VarArgAMD64Helper;
  friend struct VarArgAArch64Helper;
  friend struct Provenance;
  friend struct ProvenancePtr;
  friend struct ProvenanceMap;
  friend class BorrowSanitizerVisitor;

  void placeSafepoints(Function &F, FunctionAnalysisManager &FAM);

  void initializeCallbacks(Module &M, const TargetLibraryInfo &TLI);
  struct GlobalDescription {
    bool ShouldInstrument;
    std::optional<Function *> AssocFn;
  };
  GlobalDescription getGlobalDescription(GlobalVariable *G) const;
  void instrumentGlobals(IRBuilder<> &IRB, Module &M, bool CtorComdat);
  void createUserspaceApi(Module &M, const TargetLibraryInfo &TLI);

  LLVMContext *C;
  const DataLayout *DL;
  Triple TargetTriple;

  PointerType *PtrTy;
  Type *IntptrTy;

  /// Memory map parameters used in application-to-shadow calculation.
  const MemoryMapParams *MapParams;

  Type *ProvenanceTy = nullptr;
  Value *ProvenanceSize = nullptr;

  /// Thread-local array used to pass the "tag" component of parameters'
  /// provenance.
  Value *ParamTagTLS = nullptr;

  /// Thread-local array used to pass the "info" component of parameters'
  /// provenance.
  Value *ParamInfoTLS = nullptr;

  /// Global flag that is set to activate safepoints.
  Value *GCTrigger = nullptr;

  /// Thread-local variable containing the number of provenance values
  /// for variable arguments.
  Value *VAArgOverflowSizeTLS = nullptr;

  /// Thread-local array containing the tag of variadic arguments.
  Value *VAArgTagTLS = nullptr;

  /// Thread-local array containing the info of variadic arguments.
  Value *VAArgInfoTLS = nullptr;

  /// Thread-local variable containing the shadow stack pointer.
  Value *ProvStackTLS = nullptr;

  // If we should conservatively guard against blocking the GC
  // from running during inline assembly, which may invoke
  // a system call.
  bool AsmAllowGC;

  /// Thread local variable containing the boundary marker.
  Value *MarkerTLS = nullptr;

  /// Thread local atomic counter used to generate borrow tags.
  Value *BorTagCounter = nullptr;

  /// Are the instrumentation callbacks set up?
  bool CallbacksInitialized = false;

  /// The default GC safepoint function (`gc.safepoint_poll`),
  /// which is replaced by our instrumentation.
  Function *SafepointPollFn = nullptr;

  // Runtime function to pause this thread until the GC is finished running.
  FunctionCallee BsanFuncSafepointPoll;

  /// Runtime function to mark the current thread as "gc-safe"
  /// before returning into uninstrumented code.
  FunctionCallee BsanFuncExitGCUnsafe;

  /// Runtime function to mark the current thread as "gc-unsafe"
  /// entering the current, instrumented function.
  FunctionCallee BsanFuncEnterGCUnsafe;

  /// Runtime function for performing a retag
  FunctionCallee BsanFuncRetag;

  /// Runtime function for exposing a pointer's provenance.
  FunctionCallee BsanFuncExposeProv;

  /// Runtime function for validating a read access
  FunctionCallee BsanFuncRead;

  /// Runtime function for validating a write access
  FunctionCallee BsanFuncWrite;

  /// Runtime function for creating stack-allocation metadata
  FunctionCallee BsanFuncAllocStack;

  /// Runtime function for destroying stack-allocation metadata
  FunctionCallee BsanFuncDeallocStack;

  /// Runtime function for deinitializing local metadata before function exit.
  FunctionCallee BsanFuncPopFrame;

  /// Runtime function for setting the boundary marker.
  FunctionCallee BsanFuncMark;

  /// Runtime function for validating the section of the shadow stack containing
  /// the return value from a function call.
  FunctionCallee BsanFuncValidateRetval;

  /// Runtime function for validating the parameter provenance array
  /// on entry to a function that may be called from uninstrumented code.
  FunctionCallee BsanFuncValidateParams;

  /// Runtime replacement for `memset` that also clears shadow memory.
  FunctionCallee BsanFuncMemSet;

  /// Runtime replacement for `memmove` that also clears shadow memory.
  FunctionCallee BsanFuncMemMove;

  /// Runtime replacement for `memcpy` that also clears shadow memory.
  FunctionCallee BsanFuncMemCpy;

  /// Runtime function for clearing a range within shadow memory.
  FunctionCallee BsanFuncShadowClearAligned;

  /// Runtime function for copying provenance, split across
  /// two disjoint regions of memory, into the shadow for a given address.
  /// Used to support variadic functions.
  FunctionCallee BsanFuncShadowJoin;

  /// Runtime function for incrementing the reference count associated
  /// with a provenance value.
  FunctionCallee BsanFuncRcInc;

  /// Runtime function for decrementing the reference count associated
  /// with a provenance value.
  FunctionCallee BsanFuncRcDec;

  /// Runtime function for reserving alloca metadata.
  FunctionCallee BsanFuncReserveStackSlot;

  /// A default personality function used for exception-handling.
  FunctionCallee DefaultPersonalityFn;

  /// Indicates that the given function is instrumented, intercepted,
  /// or otherwise has semantics that we can trust without boundary validation.
  bool shouldTrustFunction(const TargetLibraryInfo *TLI, const Value *V);

  /// Computes the size of an `alloca` in bytes.
  Value *getAllocaSizeBytes(IRBuilder<> &IRB, AllocaInst *AI);

  /// Returns a list of the fields within a type that carry provenance
  SmallVector<ProvenanceField> getProvenanceLayout(Type *Ty);

private:
  void getProvenanceLayout(SmallVector<ProvenanceField> &ProvDesc,
                           Type *CurrentTy, uint64_t ByteOffset);
};
} // end anonymous namespace

// Provides a list of the locations of provenance values inside a type.
SmallVector<ProvenanceField> BorrowSanitizer::getProvenanceLayout(Type *Ty) {
  SmallVector<ProvenanceField> Desc;
  // Scalable types can only contain scalable vectors, which do not
  // carry provenance yet.
  if (Ty->isSized() && !DL->getTypeAllocSize(Ty).isScalable())
    getProvenanceLayout(Desc, Ty, 0);
  return Desc;
}

Value *BorrowSanitizer::getAllocaSizeBytes(IRBuilder<> &IRB, AllocaInst *AI) {
  TypeSize TS = AI->getAllocationSize(*DL).value();
  return IRB.CreateTypeSize(IntptrTy, TS);
}

// Populates a vector with the list of locations of provenance
// values within a type.
void BorrowSanitizer::getProvenanceLayout(
    SmallVector<ProvenanceField> &ProvDesc, Type *CurrentTy,
    uint64_t ByteOffset) {
  assert(CurrentTy->isSized() && "expected a sized type");

  switch (CurrentTy->getTypeID()) {
  case Type::PointerTyID: {
    ProvDesc.push_back(ProvenanceField(ByteOffset, ElementCount::getFixed(1)));
  } break;
  case Type::IntegerTyID: {
    IntegerType *IT = cast<IntegerType>(CurrentTy);
    unsigned IntBitWidth = IT->getBitWidth();
    unsigned PtrBitWidth = DL->getPointerSizeInBits();
    // Each full, pointer-sized chunk of an integer
    // is treated as possibly carrying provenance. This
    // is necessary to handle type-punning.
    // We round down to the nearest number of slots,
    // which is equivalent to returning zero for integers
    // that are less than the size of a pointer.
    unsigned NumSlots = IntBitWidth / PtrBitWidth;
    uint64_t PtrBytes = PtrBitWidth / 8;
    for (unsigned I = 0; I < NumSlots; ++I) {
      ProvDesc.push_back(ProvenanceField(ByteOffset + I * PtrBytes,
                                         ElementCount::getFixed(1)));
    }
  } break;
  case Type::StructTyID: {
    StructType *ST = cast<StructType>(CurrentTy);
    const StructLayout *SL = DL->getStructLayout(ST);
    for (auto [Idx, ElemTy] : llvm::enumerate(ST->elements())) {
      uint64_t ElemOffset = SL->getElementOffset(Idx).getFixedValue();
      getProvenanceLayout(ProvDesc, ElemTy, ByteOffset + ElemOffset);
    }
  } break;
  case Type::ArrayTyID: {
    ArrayType *AT = cast<ArrayType>(CurrentTy);
    uint64_t ElemTySize =
        DL->getTypeAllocSize(AT->getElementType()).getFixedValue();
    for (unsigned Idx = 0; Idx < AT->getNumElements(); ++Idx) {
      getProvenanceLayout(ProvDesc, AT->getElementType(),
                          ByteOffset + ElemTySize * Idx);
    }
  } break;
  default:
    break;
  }
}

bool BorrowSanitizer::shouldTrustFunction(const TargetLibraryInfo *TLI,
                                          const Value *V) {
  if (isAllocationFn(V, TLI)) {
    return true;
  }

  if (const CallBase *CB = dyn_cast<CallBase>(V)) {
    return getFreedOperand(CB, TLI);
  }

  if (const Function *F = dyn_cast<Function>(V)) {
    LibFunc LibFn;
    TLI->getLibFunc(*F, LibFn);
    return isLibFreeFunction(F, LibFn);
  }

  return false;
}

bool BorrowSanitizer::instrumentModule(Module &M) {
  Function *BsanCtorFunction;
  // TODO: add version check.
  std::tie(BsanCtorFunction, std::ignore) = createSanitizerCtorAndInitFunctions(
      M, "bsan.module_ctor", BSAN("init"), /*InitArgTypes=*/{},
      /*InitArgs=*/{}, "");
  assert(BsanCtorFunction);

  bool CtorComdat = false;
  IRBuilder<> IRB(BsanCtorFunction->getEntryBlock().getTerminator());
  instrumentGlobals(IRB, M, CtorComdat);

  const int Priority = 1;

  // Put the constructor and destructor in comdat if both
  // (1) global instrumentation is not TU-specific
  // (2) target is ELF.
  if (CtorComdat && TargetTriple.isOSBinFormatELF()) {
    BsanCtorFunction->setComdat(M.getOrInsertComdat("bsan.module_ctor"));
    appendToGlobalCtors(M, BsanCtorFunction, Priority, BsanCtorFunction);
  } else {
    appendToGlobalCtors(M, BsanCtorFunction, Priority);
  }
  return true;
}

BorrowSanitizer::GlobalDescription
BorrowSanitizer::getGlobalDescription(GlobalVariable *G) const {
  GlobalDescription Skip = {true, std::nullopt};
  Type *Ty = G->getValueType();

  if (G->hasSection()) {
    StringRef Section = G->getSection();
    if (Section.starts_with(".preinit_array") ||
        Section.starts_with(".init_array") ||
        Section.starts_with(".fini_array")) {
      Constant *Init = G->getInitializer()->stripPointerCasts();
      if (Function *F = dyn_cast<Function>(Init)) {
        return {true, F};
      }
    }
  }

  if (!G->hasInitializer())
    return Skip;

  if (auto *Init = G->getInitializer()) {
    Value *Func = Init->stripPointerCasts();
    if (auto *F = dyn_cast<Function>(Func)) {
      Skip.AssocFn = F;
    }
  }
  if (!Ty->isSized())
    return Skip;
  if (G->isThreadLocal())
    return Skip;
  return {true, Skip.AssocFn};
}

void BorrowSanitizer::instrumentGlobals(IRBuilder<> &IRB, Module &M,
                                        bool CtorComdat) {}

void BorrowSanitizer::initializeCallbacks(Module &M,
                                          const TargetLibraryInfo &TLI) {
  if (CallbacksInitialized) {
    return;
  }

  IRBuilder<> IRB(*C);

  AttributeList AL;

  Type *Int32Ty = Type::getInt32Ty(*C);
  Type *Int8Ty = Type::getInt8Ty(*C);
  Type *BoolTy = Type::getInt1Ty(*C);

  AL = AL.addFnAttribute(*C, Attribute::NoUnwind);

  BsanFuncRetag = M.getOrInsertFunction(
      BSAN("retag"), AL, IRB.getVoidTy(), PtrTy, IntptrTy, Int8Ty, PtrTy,
      IntptrTy, PtrTy, IntptrTy, IntptrTy, PtrTy, PtrTy);

  BsanFuncPopFrame = M.getOrInsertFunction(
      BSAN("pop_frame"), AL, IRB.getVoidTy(), PtrTy, IntptrTy, IntptrTy);

  BsanFuncRead = M.getOrInsertFunction(BSAN("read"), AL, IRB.getVoidTy(), PtrTy,
                                       IntptrTy, IntptrTy, PtrTy);

  BsanFuncWrite = M.getOrInsertFunction(BSAN("write"), AL, IRB.getVoidTy(),
                                        PtrTy, IntptrTy, IntptrTy, PtrTy);

  BsanFuncAllocStack =
      M.getOrInsertFunction(BSAN("alloc_stack"), AL, IRB.getVoidTy(), PtrTy,
                            IntptrTy, IntptrTy, PtrTy);
  BsanFuncDeallocStack = M.getOrInsertFunction(
      BSAN("dealloc_stack"), AL, IRB.getVoidTy(), PtrTy, IntptrTy, PtrTy);

  BsanFuncMark = M.getOrInsertFunction(BSAN("mark"), AL, PtrTy, PtrTy);

  BsanFuncValidateParams = M.getOrInsertFunction(
      BSAN("validate_params"), AL, IRB.getVoidTy(), PtrTy, IntptrTy, IntptrTy);

  BsanFuncValidateRetval = M.getOrInsertFunction(
      BSAN("validate_retval"), AL, IRB.getVoidTy(), PtrTy, PtrTy, IntptrTy);

  BsanFuncRcInc = M.getOrInsertFunction(BSAN("rc_inc"), AL, IRB.getVoidTy(),
                                        IntptrTy, PtrTy, PtrTy);

  BsanFuncRcDec = M.getOrInsertFunction(BSAN("rc_dec"), AL, IRB.getVoidTy(),
                                        IntptrTy, PtrTy, PtrTy);

  BsanFuncMemCpy = M.getOrInsertFunction(BSAN("memcpy"), AL, IRB.getVoidTy(),
                                         PtrTy, PtrTy, IntptrTy);

  BsanFuncMemMove = M.getOrInsertFunction(BSAN("memmove"), AL, IRB.getVoidTy(),
                                          PtrTy, PtrTy, IntptrTy);

  BsanFuncMemSet = M.getOrInsertFunction(BSAN("memset"), AL, IRB.getVoidTy(),
                                         PtrTy, Int32Ty, IntptrTy);

  BsanFuncShadowClearAligned =
      M.getOrInsertFunction(BSAN("shadow_clear_aligned"), AL, IRB.getVoidTy(),
                            PtrTy, PtrTy, IntptrTy);

  BsanFuncShadowJoin = M.getOrInsertFunction(
      BSAN("shadow_join"), AL, IRB.getVoidTy(), PtrTy, PtrTy, PtrTy, IntptrTy);

  BsanFuncReserveStackSlot =
      M.getOrInsertFunction(BSAN("reserve_stack_slot"),
                            FunctionType::get(PtrTy, /*isVarArg=*/false), AL);

  BsanFuncExposeProv = M.getOrInsertFunction(BSAN("expose_prov"), AL,
                                             IRB.getVoidTy(), IntptrTy, PtrTy);

  BsanFuncEnterGCUnsafe =
      M.getOrInsertFunction(BSAN("enter_gc_unsafe"), AL, BoolTy);

  BsanFuncExitGCUnsafe = M.getOrInsertFunction(BSAN("exit_gc_unsafe"), AL,
                                               IRB.getVoidTy(), BoolTy);

  BsanFuncSafepointPoll = M.getOrInsertFunction(
      BSAN("safepoint_poll"),
      FunctionType::get(IRB.getVoidTy(), /*isVarArg=*/false), AL);

  EHPersonality Pers = getDefaultEHPersonality(TargetTriple);
  DefaultPersonalityFn =
      M.getOrInsertFunction(getEHPersonalityName(Pers),
                            FunctionType::get(Type::getInt32Ty(*C), true));

  createUserspaceApi(M, TLI);
  // This depends on `BsanFuncSafepointPoll` and `GCTrigger`,
  // so it must come after they have been initialized.
  enableSafepoints(M);
  CallbacksInitialized = true;
}

void BorrowSanitizer::createUserspaceApi(Module &M,
                                         const TargetLibraryInfo &TLI) {
  IRBuilder<> IRB(*C);
  MarkerTLS = getOrInsertTLSGlobal(M, BSAN("marker"), PtrTy);

  VAArgOverflowSizeTLS =
      getOrInsertTLSGlobal(M, BSAN("var_arg_overflow"), IntptrTy);

  VAArgTagTLS = getOrInsertTLSGlobal(M, BSAN("var_arg_tag_tls"), PtrTy);
  VAArgInfoTLS = getOrInsertTLSGlobal(M, BSAN("var_arg_info_tls"), PtrTy);
  ParamTagTLS = getOrInsertTLSGlobal(M, BSAN("param_tag_tls"), PtrTy);
  ParamInfoTLS = getOrInsertTLSGlobal(M, BSAN("param_info_tls"), PtrTy);

  ProvStackTLS = getOrInsertTLSGlobal(M, BSAN("shadow_stack"), PtrTy);
  BorTagCounter = getOrInsertGlobal(M, BSAN("bor_tag_ctr"), IntptrTy);
  GCTrigger = getOrInsertGlobal(M, BSAN("gc_trigger"), IRB.getInt32Ty());
}

namespace {

/// A helper class that handles instrumentation of VarArg
/// functions on a particular platform (borrowed from MSAN).
///
/// Implementations are expected to insert the instrumentation
/// necessary to propagate argument shadow through VarArg function
/// calls. Visit* methods are called during an InstVisitor pass over
/// the function, and should avoid creating new basic blocks. A new
/// instance of this class is created for each instrumented function.
struct VarArgHelper {
  virtual ~VarArgHelper() = default;

  /// Visit a CallBase.
  virtual void visitCallBase(CallBase &CB, IRBuilder<> &IRB) = 0;

  /// Visit a va_start call.
  virtual void visitVAStartInst(VAStartInst &I) = 0;

  /// Visit a va_copy call.
  virtual void visitVACopyInst(VACopyInst &I) = 0;

  /// Finalize function instrumentation.
  ///
  /// This method is called after visiting all interesting (see above)
  /// instructions in a function.
  virtual void finalizeInstrumentation() = 0;

  virtual uint64_t getFixedRegionSize() = 0;
};

struct BorrowSanitizerVisitor;

} // namespace

static VarArgHelper *createVarArgHelper(Function &Func, BorrowSanitizer &BS,
                                        BorrowSanitizerVisitor &BSV);

namespace {
// A pointer's provenance value.
//
// Each pointer has provenance, indicating its permission to access
// a memory location.
class Provenance {
public:
  Value *Tag = nullptr;
  Value *Info = nullptr;
  ElementCount Elems = ElementCount::getFixed(1);
  Provenance() {}
  Provenance(Value *Tag, Value *Info) : Tag(Tag), Info(Info) {}
  Provenance(Value *Tag, Value *Info, ElementCount Elems)
      : Tag(Tag), Info(Info), Elems(Elems) {}
  bool operator==(const Provenance &Other) const {
    return this->Tag == Other.Tag && this->Info == Other.Info &&
           this->Elems == Other.Elems;
  }
  bool operator!=(const Provenance &Other) const { return !(*this == Other); }

  void addIncoming(BasicBlock *IncomingBlock, Provenance &IncomingProv);
  static Provenance omnivalid(BorrowSanitizer &BS,
                              ElementCount Elems = ElementCount::getFixed(1));
  static Provenance invalid(BorrowSanitizer &BS,
                            ElementCount Elems = ElementCount::getFixed(1));
  static Provenance wildcard(BorrowSanitizer &BS,
                             ElementCount Elems = ElementCount::getFixed(1));
};

// A pointer to a location where a provenance value can be stored.
// This location must be aligned to the size of a provenance value.
struct ProvenancePtr {
  // Pointers to where each component of a provenance value is stored.
  Value *ShadowPtr = nullptr;
  Value *OriginPtr = nullptr;

  // If we store a provenance value into shadow memory, then we need
  // to update the reference counts of the provenance being stored, and
  // the provenance being clobbered by the store. However, we also use
  // main memory to store provenance values, when we pass them as
  // parameters to functions and as variadic arguments. In these cases
  // we can guarantee that the provenance values are "rooted" elsewhere
  // on the shadow stack, so we do not need to update reference counts.
  // We can use this struct for each situation, setting the following
  // flag to control the desired behavior.
  bool UpdateRefCt = false;

  // For destinations within shadow memory, the byte offset [0, 7] of the
  // application address within its provenance slot. This offset is stored
  // in the low bits of the borrow tag. It is null for destinations in main
  // memory, which the instrumentation pass ensures are always aligned. We
  // refer to this as the "shift".
  Value *Shift = nullptr;

  ProvenancePtr() {}
  ProvenancePtr(Value *Shadow, Value *Origin, bool UpdateRefCt,
                Value *Shift = nullptr)
      : ShadowPtr(Shadow), OriginPtr(Origin), UpdateRefCt(UpdateRefCt),
        Shift(Shift) {}

  // Offsets this pointer by a number of provenance slots,
  // preserving the in-slot shift.
  ProvenancePtr ptradd(IRBuilder<> &IRB, ProvenanceOffset Offset) {
    Value *Shadow = ::ptradd(IRB, ShadowPtr, Offset.Val);
    Value *Origin = ::ptradd(IRB, OriginPtr, Offset.Val);
    return ProvenancePtr(Shadow, Origin, UpdateRefCt, Shift);
  }

  // Offsets this pointer by a number of provenance slots.
  std::pair<ProvenancePtr, ProvenanceOffset>
  field(IRBuilder<> &IRB, ProvenanceField Field, Type *OffsetTy) {
    Value *ByteOffset = Field.getByteOffset(OffsetTy);
    if (Shift)
      ByteOffset = IRB.CreateAdd(ByteOffset, Shift);
    auto AlignedOffset = ProvenanceOffset::alignDown(IRB, ByteOffset);
    ProvenancePtr Dest = ptradd(IRB, AlignedOffset);
    if ((Shift && !match(Shift, m_Zero())) || !Field.isSlotAligned()) {
      // This pointer is unaligned. We need to record the shift
      // so that we can use it to "tag" the lower bits of the
      // borrow tag.
      Value *Mask = ConstantInt::get(OffsetTy, kBorTagOffsetMask);
      Value *NextShift = IRB.CreateAnd(ByteOffset, Mask);
      Dest.Shift = NextShift;
    }
    return {Dest, AlignedOffset};
  }

  // Returns a pointer to an address within "application" memory.
  // Reference counts will no be updated by stores to this destination.
  static ProvenancePtr getPtr(BorrowSanitizer &BS, IRBuilder<> &IRB,
                              Value *Base) {
    Value *InfoPtr = IRB.CreateStructGEP(BS.ProvenanceTy, Base, 1);
    return ProvenancePtr(Base, InfoPtr, false);
  }

  static ProvenancePtr getParamSlot(BorrowSanitizer &BS, IRBuilder<> &IRB,
                                    uint64_t Idx) {
    Value *ByteOffset =
        ConstantInt::get(BS.IntptrTy, Idx * kMinProvAlignment.value());
    Value *TagPtr = ::ptradd(IRB, BS.ParamTagTLS, ByteOffset);
    Value *InfoPtr = ::ptradd(IRB, BS.ParamInfoTLS, ByteOffset);
    return ProvenancePtr(TagPtr, InfoPtr, false);
  }

  // Returns a pointer to an address within "shadow" memory.
  // Storing provenance to shadow memory requires updating the
  // reference counts of the value being stored and the value
  // being overwritten.
  static ProvenancePtr
  getPtrToShadow(BorrowSanitizer &BS, IRBuilder<> &IRB, Value *Addr,
                 MaybeAlign Alignment = kMinProvAlignment) {
    assert(Addr->getType()->isPtrOrPtrVectorTy());

    Type *IntptrTy = ptrToIntPtrType(BS, Addr->getType());
    Value *ShadowOffset = getShadowPtrOffset(BS, Addr, IRB, Alignment);
    Value *ShadowLong = ShadowOffset;
    if (uint64_t ShadowBase = BS.MapParams->ShadowBase) {
      ShadowLong =
          IRB.CreateAdd(ShadowLong, constToIntPtr(BS, IntptrTy, ShadowBase));
    }
    Value *ShadowPtr = IRB.CreateIntToPtr(
        ShadowLong, getPtrToShadowPtrType(BS, IntptrTy, BS.IntptrTy));

    Value *OriginLong = ShadowOffset;
    uint64_t OriginBase = BS.MapParams->OriginBase;
    if (OriginBase != 0)
      OriginLong =
          IRB.CreateAdd(OriginLong, constToIntPtr(BS, IntptrTy, OriginBase));
    Value *OriginPtr = IRB.CreateIntToPtr(
        OriginLong, getPtrToShadowPtrType(BS, IntptrTy, BS.PtrTy));

    // We scan the stack, instead of using reference counting.
    bool UpdateRefCt = !isa<AllocaInst>(getUnderlyingObject(Addr));

    Value *Shift = getShift(BS, IRB, Addr, Alignment);
    return ProvenancePtr(ShadowPtr, OriginPtr, UpdateRefCt, Shift);
  }

  // Write a provenance value to this destination.
  void store(BorrowSanitizer &BS, IRBuilder<> &IRB, Provenance Prov,
             AtomicOrdering Ordering = AtomicOrdering::NotAtomic) {
    if (Prov.Elems.isVector()) {
      report_fatal_error("Vector provenance is not supported yet");
    }
    if (UpdateRefCt) {
      // We always need to increment first, in case both the source and
      // destination are the same provenance value. If we decrement the
      // provenance in the destination first, then the garbage collector
      // may see a zero reference count and deinitialize the provenance
      // that we are about to store.
      if (Prov != Provenance::omnivalid(BS)) {
        IRB.CreateCall(BS.BsanFuncRcInc, {Prov.Tag, Prov.Info, ShadowPtr});
      }
      // We only decrement on nonatomic stores. This leaks provenance
      // values that are exposed to atomic operations, which is necessary
      // to support atomics without locking.
      if (Ordering == AtomicOrdering::NotAtomic) {
        Provenance Old = this->load(BS, IRB, Prov.Elems, Ordering);
        IRB.CreateCall(BS.BsanFuncRcDec, {Old.Tag, Old.Info, ShadowPtr});
      }
    }

    Value *Tag = Prov.Tag;
    if (Prov != Provenance::omnivalid(BS)) {
      // Record the shift within the lower bits of
      // the borrow tag, if it's nonzero.
      Tag = Prov.Tag;
      if (this->Shift && !match(this->Shift, m_Zero()))
        Tag = IRB.CreateOr(Tag, this->Shift);
    }

    IRB.CreateAlignedStore(Tag, ShadowPtr, kMinProvAlignment);
    IRB.CreateAlignedStore(Prov.Info, OriginPtr, kMinProvAlignment);
  }

  // Loads a provenance value from shadow memory.
  Provenance load(BorrowSanitizer &BS, IRBuilder<> &IRB,
                  ElementCount Elems = ElementCount::getFixed(1),
                  AtomicOrdering Ordering = AtomicOrdering::NotAtomic) {
    if (Elems.isVector()) {
      report_fatal_error("Vector provenance is not supported yet");
    }
    LoadInst *Tag =
        IRB.CreateAlignedLoad(BS.IntptrTy, ShadowPtr, kMinProvAlignment);
    Tag->setAtomic(Ordering);
    LoadInst *Info =
        IRB.CreateAlignedLoad(BS.PtrTy, OriginPtr, kMinProvAlignment);
    Info->setAtomic(Ordering);
    return Provenance(Tag, Info);
  }

private:
  static Type *ptrToIntPtrType(BorrowSanitizer &BS, Type *PtrTy) {
    if (VectorType *VectTy = dyn_cast<VectorType>(PtrTy)) {
      return VectorType::get(ptrToIntPtrType(BS, VectTy->getElementType()),
                             VectTy->getElementCount());
    }
    assert(PtrTy->isIntOrPtrTy());
    return BS.IntptrTy;
  }

  static Type *getPtrToShadowPtrType(BorrowSanitizer &BS, Type *IntPtrTy,
                                     Type *ShadowTy) {
    if (VectorType *VectTy = dyn_cast<VectorType>(IntPtrTy)) {
      return VectorType::get(
          getPtrToShadowPtrType(BS, VectTy->getElementType(), ShadowTy),
          VectTy->getElementCount());
    }
    assert(IntPtrTy == BS.IntptrTy);
    return BS.PtrTy;
  }

  static Constant *constToIntPtr(BorrowSanitizer &BS, Type *IntPtrTy,
                                 uint64_t C) {
    if (VectorType *VectTy = dyn_cast<VectorType>(IntPtrTy)) {
      return ConstantVector::getSplat(
          VectTy->getElementCount(),
          constToIntPtr(BS, VectTy->getElementType(), C));
    }
    assert(IntPtrTy == BS.IntptrTy);
    // TODO: Avoid implicit trunc?
    // See https://github.com/llvm/llvm-project/issues/112510.
    return ConstantInt::get(BS.IntptrTy, C, /*IsSigned=*/false,
                            /*ImplicitTrunc=*/true);
  }

  /// Returns the integer shadow offset that corresponds to a given application
  /// address
  static Value *getShadowPtrOffset(BorrowSanitizer &BS, Value *Addr,
                                   IRBuilder<> &IRB, MaybeAlign Alignment) {
    Type *IntptrTy = ptrToIntPtrType(BS, Addr->getType());
    Value *OffsetLong = IRB.CreatePointerCast(Addr, IntptrTy);

    Align AddrAlign = Alignment.valueOrOne();
    Align CommonAlign = commonAlignment(AddrAlign, kMinProvAlignment.value());

    if (CommonAlign != kMinProvAlignment) {
      uint64_t Mask = kMinProvAlignment.value() - 1;
      OffsetLong =
          IRB.CreateAnd(OffsetLong, constToIntPtr(BS, IntptrTy, ~Mask));
    }

    if (uint64_t AndMask = BS.MapParams->AndMask)
      OffsetLong =
          IRB.CreateAnd(OffsetLong, constToIntPtr(BS, IntptrTy, ~AndMask));

    if (uint64_t XorMask = BS.MapParams->XorMask)
      OffsetLong =
          IRB.CreateXor(OffsetLong, constToIntPtr(BS, IntptrTy, XorMask));

    return OffsetLong;
  }

  /// Returns the byte offset [0, 7] of an application address within its
  /// provenance slot. We trust the alignment hint: if it is a multiple of
  /// the slot size, then the offset is zero.
  static Value *getShift(BorrowSanitizer &BS, IRBuilder<> &IRB, Value *Addr,
                         MaybeAlign Alignment) {
    Type *IntptrTy = ptrToIntPtrType(BS, Addr->getType());

    Align CommonAlign =
        commonAlignment(Alignment.valueOrOne(), kMinProvAlignment.value());

    if (ClTrustAlignHints && CommonAlign == kMinProvAlignment) {
      // The pointer's alignment is a multiple of the provenance alignment,
      // so there's no need to issue a link to its address.
      return constToIntPtr(BS, IntptrTy, 0);
    }

    // Extract the [0, 7] offset from the lower bits of the pointer.
    Value *AddrLong = IRB.CreatePointerCast(Addr, IntptrTy);
    return IRB.CreateAnd(AddrLong,
                         constToIntPtr(BS, IntptrTy, kBorTagOffsetMask));
  }
};

// Tracks the provenance associated with each value.
struct ProvenanceMap {
  BorrowSanitizer &BS;
  // A map associating values with one or more provenance values,
  // corresponding to each field that carries provenance.  The index
  // in the inner map identifies the field. This map is used for SSA
  // values that have the same provenance everywhere that they are used.
  DenseMap<Value *, SmallDenseMap<unsigned, Provenance>> Mapping;

  // If an alloca has more than one `lifetime.start`, then its provenance
  // will vary, because each lifetime has a new root borrow tag. We create
  // an additional alloca to contain the tag for each of these allocas.
  DenseMap<AllocaInst *, AllocaInst *> TagAllocas;

  // When we need to resolve the tag for an alloca's provenance, we load it from
  // the dedicated tag alloca. We can cache loaded values during a given
  // lifetime to avoid unnecessary loads.
  DenseMap<BasicBlock *, DenseMap<AllocaInst *, Value *>> CachedTags;

  // After instrumenting the function, we promote all of the tag allocas into
  // registers.
  SmallVector<AllocaInst *> AllocasToPromote;

  // Only the tag of an alloca's provenance will change. The info stays the
  // same.
  DenseMap<AllocaInst *, Value *> AllocaInfo;

  // Certain operations (GEPs) might be emitted prior to any `lifetime.start`.
  // Instead of assigning them provenance, we track that they correspond to a
  // particular alloca, and lazily initialize provenance when we need it to
  // validate an access. As specified in langref: "operations that don’t
  // dereference [an alloca ...return a valid result."
  DenseMap<Value *, Value *> Forwards;

public:
  ProvenanceMap(BorrowSanitizer &BS) : BS(BS) {}

  // A key for the primary provenance mapping. Identifies the provenance
  // of a field.
  struct Key {
    Value *V;
    unsigned long Offset;
    Key(Value *V) : V(V), Offset(0) {}
    Key(Value *V, unsigned long Offset) : V(V), Offset(Offset) {}
  };

  void setProvenance(ProvenanceMap::Key K, Provenance Prov) {
    Mapping[K.V][K.Offset] = Prov;
  }

  void forwardProvenance(Value *Dest, Value *Src) { Forwards[Dest] = Src; }

  Value *getAllocaTagRecurse(BasicBlock *BB, AllocaInst *AI) {
    auto TagsIt = CachedTags.find(BB);
    if (TagsIt == CachedTags.end()) {
      if (auto *PredBB = BB->getSinglePredecessor()) {
        return getAllocaTagRecurse(PredBB, AI);
      }
    } else {
      auto &AllocaMap = TagsIt->second;
      auto AllocProvIt = AllocaMap.find(AI);
      if (AllocProvIt != AllocaMap.end())
        return AllocProvIt->second;
    }
    if (!TagAllocas.contains(AI)) {
      report_fatal_error("Unable to resolve cached tag alloca.");
    }

    IRBuilder<> FrontIRB(BB, BB->getFirstInsertionPt());
    AllocaInst *TagAlloca = TagAllocas[AI];
    Value *Tag = FrontIRB.CreateLoad(BS.IntptrTy, TagAlloca);
    CachedTags[BB][AI] = Tag;
    return Tag;
  }

  std::optional<Provenance> getProvenance(BasicBlock *BB, Key K) {
    // We return invalid provenance for null pointers.
    if (isa<ConstantPointerNull>(K.V)) {
      return Provenance::invalid(BS);
    }

    if (auto *Prov = find(K)) {
      return *Prov;
    }

    auto FwdIt = Forwards.find(K.V);
    if (FwdIt != Forwards.end()) {
      return getProvenance(BB, Key(FwdIt->second, K.Offset));
    }

    if (auto *AI = dyn_cast<AllocaInst>(K.V)) {
      auto InfoIT = AllocaInfo.find(AI);
      if (InfoIT != AllocaInfo.end()) {
        Value *Info = InfoIT->second;
        Value *Tag = getAllocaTagRecurse(BB, AI);
        return Provenance(Tag, Info);
      }
    }
    return std::nullopt;
  }

  void cacheAllocaProvenance(IRBuilder<> &IRB, AllocaInst *AI,
                             Provenance Prov) {
    AllocaInst *TagAlloca = IRB.CreateAlloca(BS.IntptrTy);
    IRB.CreateStore(Prov.Tag, TagAlloca);
    AllocasToPromote.push_back(TagAlloca);
    TagAllocas[AI] = TagAlloca;
    AllocaInfo[AI] = Prov.Info;
    CachedTags[IRB.GetInsertBlock()][AI] = Prov.Tag;
  }

  Provenance updateTag(IRBuilder<> &IRB, AllocaInst *AI, Value *Tag) {
    if (TagAllocas.contains(AI)) {
      AllocaInst *TagAlloca = TagAllocas[AI];
      IRB.CreateStore(Tag, TagAlloca);
      CachedTags[IRB.GetInsertBlock()][AI] = Tag;

      auto InfoIT = AllocaInfo.find(AI);
      if (InfoIT != AllocaInfo.end()) {
        Value *Info = InfoIT->second;
        return Provenance(Tag, Info);
      }
    }
    report_fatal_error("Unable to resolve cached tag alloca.");
  }

  Provenance *find(Key K) {
    auto InnerIt = Mapping.find(K.V);
    if (InnerIt == Mapping.end())
      return nullptr;

    auto &SubMap = InnerIt->second;
    auto SubIt = SubMap.find(K.Offset);
    if (SubIt == SubMap.end())
      return nullptr;

    return &SubIt->second;
  }

  void transfer(Value *Src, Value *Dest) {
    auto It = Mapping.find(Src);
    if (It == Mapping.end())
      return;

    SmallDenseMap<unsigned, Provenance> SrcMap = It->second;
    auto &DestMap = Mapping[Dest];
    for (const auto &[Idx, Prov] : SrcMap) {
      DestMap[Idx] = Prov;
    }
  }

  void patch(DominatorTree &DT) { PromoteMemToReg(AllocasToPromote, DT); }
};

} // end anonymous namespace

void Provenance::addIncoming(BasicBlock *IncomingBlock,
                             Provenance &IncomingProv) {
  PHINode *TagNode = cast<PHINode>(this->Tag);
  PHINode *InfoNode = cast<PHINode>(this->Info);
  TagNode->setIncomingValueForBlock(IncomingBlock, IncomingProv.Tag);
  InfoNode->setIncomingValueForBlock(IncomingBlock, IncomingProv.Info);
}

Provenance Provenance::omnivalid(BorrowSanitizer &BS, ElementCount Elems) {
  if (Elems.isScalar()) {
    Value *Zero = ConstantInt::get(BS.IntptrTy, kOmnivalidTag);
    Value *InvalidPtr = ConstantPointerNull::get(BS.PtrTy);
    return Provenance(Zero, InvalidPtr, Elems);
  }
  report_fatal_error("Vector provenance is not supported yet");
}

Provenance Provenance::invalid(BorrowSanitizer &BS, ElementCount Elems) {
  if (Elems.isScalar()) {
    Value *Tag = ConstantInt::get(BS.IntptrTy, kInvalidTag);
    Value *InvalidPtr = ConstantPointerNull::get(BS.PtrTy);
    return Provenance(Tag, InvalidPtr, Elems);
  }
  report_fatal_error("Vector provenance is not supported yet");
}

Provenance Provenance::wildcard(BorrowSanitizer &BS, ElementCount Elems) {
  if (Elems.isScalar()) {
    Value *Tag = ConstantInt::get(BS.IntptrTy, kWildcardTag);
    Value *InvalidPtr = ConstantPointerNull::get(BS.PtrTy);
    return Provenance(Tag, InvalidPtr, Elems);
  }
  report_fatal_error("Vector provenance is not supported yet");
}

PreservedAnalyses BorrowSanitizerPass::run(Module &M,
                                           ModuleAnalysisManager &MAM) {
  if (checkIfAlreadyInstrumented(M, "nosanitize_borrow"))
    return PreservedAnalyses::all();

  BorrowSanitizer ModuleSanitizer(M, MAM);

  bool Modified = false;

  auto &FAM = MAM.getResult<FunctionAnalysisManagerModuleProxy>(M).getManager();
  const StackSafetyGlobalInfo &SSGI =
      MAM.getResult<StackSafetyGlobalAnalysis>(M);

  for (Function &F : M) {
    Modified |= ModuleSanitizer.instrumentFunction(F, FAM, SSGI);
  }
  ModuleSanitizer.disableSafepoints(M);

  if (!Modified)
    return PreservedAnalyses::all();

  Modified |= ModuleSanitizer.instrumentModule(M);

  PreservedAnalyses PA = PreservedAnalyses::none();
  // We incrementally update the dominator tree throughout
  // these analysis passes.
  PA.preserve<DominatorTreeAnalysis>();
  // GlobalsAA is considered stateless and does not get invalidated unless
  // explicitly invalidated; PreservedAnalyses::none() is not enough. Sanitizers
  // make changes that require GlobalsAA to be invalidated.
  PA.abandon<GlobalsAA>();
  return PA;
}

namespace {

// A pointer to a value on the shadow stack.
// represented as a dynamic base with a static
// negative offset.
struct StackPtr {
  StackPtr() {}
  StackPtr(Value *Base) : Base(Base) {}

  // Moves the pointer down by `Elems` elements of the given `ElemSize`.
  void sub(IRBuilder<> &IRB, ElementCount Elems, uint64_t ElemSize,
           Type *IntptrTy) {
    ElementCount Bytes = Elems.multiplyCoefficientBy(ElemSize);
    if (Bytes.isZero())
      return;
    if (Bytes.isScalable()) {
      Value *Count = IRB.CreateElementCount(IntptrTy, Bytes);
      Base = ptrsub(IRB, getPtr(IRB, IntptrTy), Count);
      // We have merged the static offset into the base,
      // so we need to reset it here.
      Offset = 0;
    } else {
      Offset += Bytes.getFixedValue();
    }
    Cached = nullptr;
  }

  // Subtracts the static offset from the base.
  // This value is cached to avoid inserting redundant
  // instrumentation
  Value *getPtr(IRBuilder<> &IRB, Type *IntptrTy) {
    if (!Cached)
      Cached = ptrsub(IRB, Base, ConstantInt::get(IntptrTy, Offset));
    return Cached;
  }

private:
  Value *Base = nullptr;
  uint64_t Offset = 0;
  Value *Cached = nullptr;
};

class SlotAllocator {
  SlotAllocator(Type *IntptrTy, uint64_t SlotSize,
                SmallVector<AllocaInst *> &Promoteable)
      : IntptrTy(IntptrTy), SlotSize(SlotSize), Promoteable(Promoteable) {}

private:
  friend class ShadowStackAllocator;
  // The integer type used for byte offsets.
  Type *IntptrTy = nullptr;
  // The width of a single slot, in bytes.
  uint64_t SlotSize;
  // We track the bottom of this section of the shadow stack with a single
  // alloca that gets promoted to a register.
  AllocaInst *GlobalShadowStackAlloc = nullptr;
  // When we need to root an instruction to the shadow stack,
  // we load the incoming shadow stack pointer at the beginning
  // fo the block, and then offset it for each new slot that gets
  // allocated in this block. At the end of the block, the value is
  // stored back into the alloca.
  DenseMap<BasicBlock *, StackPtr> Cursors;

  // All of the allocas that we insert can be promoted
  // to registers.
  SmallVector<AllocaInst *> &Promoteable;

  // Creates an alloca in the entry block of the function, initialized to
  // `Init`. The store is placed after `Init` if it is an instruction.
  AllocaInst *createEntryAlloca(BasicBlock *BB, Value *Init) {
    BasicBlock *EntryBB = &BB->getParent()->getEntryBlock();
    IRBuilder<> EntryIRB(&EntryBB->front());
    AllocaInst *EntryAlloc = EntryIRB.CreateAlloca(Init->getType());
    Promoteable.push_back(EntryAlloc);
    if (auto *InitInst = dyn_cast<Instruction>(Init))
      EntryIRB.SetInsertPoint(InitInst->getNextNode());
    EntryIRB.CreateStore(Init, EntryAlloc);
    return EntryAlloc;
  }

  // Returns the shadow stack offset for the current block.
  StackPtr &getCurrentOffset(CycleInfo &CI, IRBuilder<> &IRB, Value *Top) {
    BasicBlock *InsertBB = IRB.GetInsertBlock();
    // Return the offset if we have already generated it.
    auto It = Cursors.find(InsertBB);
    if (It != Cursors.end()) {
      return It->second;
    }
    // Otherwise, this could be the first time we allocate a slot. We need to
    // ensure that the global stack offset is initialized to the top of the
    // frame.
    if (!GlobalShadowStackAlloc)
      GlobalShadowStackAlloc = createEntryAlloca(InsertBB, Top);

    // If this block has a single predecessor, then we can use its
    // outgoing cursor as our incoming one.
    if (BasicBlock *PredBB = InsertBB->getSinglePredecessor()) {
      auto CursorIt = Cursors.find(PredBB);
      if (CursorIt != Cursors.end()) {
        StackPtr Cursor = CursorIt->getSecond();
        Cursors[InsertBB] = Cursor;
        if (PredBB->getSingleSuccessor()) {
          Cursors.erase(PredBB);
        }
        return Cursors[InsertBB];
      }
    }

    // We have multiple incoming blocks. We need to load the current
    // value of the stack pointer from the temporary "global" alloca,
    // because the stack offsets of each incoming block could be different.
    Value *Cursor;
    Value *GlobalCursor =
        IRB.CreateLoad(IRB.getPtrTy(), GlobalShadowStackAlloc);
    if (CI.getCycle(InsertBB)) {
      // We can enter this block more than once, so we need to cache the cursor
      // that we assigned on the first visit. Otherwise, a loop will continue
      // to push the shadow stack pointer downward.
      Value *InitVal = ConstantPointerNull::get(IRB.getPtrTy());
      AllocaInst *CachedCursorAlloc = createEntryAlloca(InsertBB, InitVal);
      Value *CachedCursor = IRB.CreateLoad(IRB.getPtrTy(), CachedCursorAlloc);
      Value *Flag = IRB.CreateICmpEQ(CachedCursor, InitVal);
      Cursor = IRB.CreateSelect(Flag, GlobalCursor, CachedCursor);
      IRB.CreateStore(Cursor, CachedCursorAlloc);
    } else {
      Cursor = GlobalCursor;
    }
    Cursors[InsertBB] = Cursor;
    return Cursors[InsertBB];
  }

  // Allocates the requested number of slots below `Top`, returning a pointer
  // to the new bottom of the section.
  Value *alloc(CycleInfo &CI, IRBuilder<> &IRB, ElementCount Elems,
               Value *Top) {
    StackPtr &Cursor = getCurrentOffset(CI, IRB, Top);
    Cursor.sub(IRB, Elems, SlotSize, IntptrTy);
    return Cursor.getPtr(IRB, IntptrTy);
  }

  Value *getStackPtr(CycleInfo &CI, IRBuilder<> &IRB, Value *Top) {
    return getCurrentOffset(CI, IRB, Top).getPtr(IRB, IntptrTy);
  }

  void patch(DominatorTree &DT) {
    if (!GlobalShadowStackAlloc)
      return;
    for (auto &[BB, Cursor] : Cursors) {
      IRBuilder<> ExitIRB(BB->getTerminator());
      ExitIRB.CreateStore(Cursor.getPtr(ExitIRB, IntptrTy),
                          GlobalShadowStackAlloc);
    }
  }
};

// BorrowSanitizer uses a shadow stack to track the provenance values
// that are accessible in memory and to pass provenance between functions.
// The shadow stack has multiple regions, and each has a different purpose.
//
// |-----------------------|  <-- FrameHeaderTop
// | static/byval allocas  |
// |_______________________|
// |                       |  <-- FnEntryTop
// | function entry retags |
// |_______________________|  <-- FrameHeaderBottom
// |                       |
// | all other slots       |
// |_______________________|
//
// When we enter a function, we load the value of the shadow frame
// pointer from a TLS variable (`__bsan_shadow_stack`). It points immediately
// above the first provenance value associated with a parameter. We bump this
// pointer down for each provenance value that we expect to receive, based on
// the type signature of the function. Then, we bump it further to create slots
// for each static allocation that we need to instrument. Function entry retags
// receive a dedicated, fixed region on the stack, because the number of
// protected tags is variable depending on the function (retagging can branch).
// The end of this region is the end of the "frame header". All other kind of
// shadow stack slots lie below this region.
class ShadowStackAllocator {
  // The integer type used for slot counts and byte offsets.
  Type *IntptrTy;

  // The size of a slot within the shadow stack.
  Value *SlotSize;

  // The number of stack slots allocated to store the provenance
  // of allocations that live for the duration of the stack frame,
  // and will be deallocated before the function returns.
  unsigned NumStackAllocSlots = 0;

  // A pointer to where the frame pointer is stored.
  Value *FramePtrSrc;

  // The top of the frame header.
  Value *FrameHeaderTop = nullptr;

  // Within the frame header, the start of the section containing
  // the permissions associated with function-entry retags.
  Value *FnEntryTop = nullptr;

  // The bottom of the frame header (after params,
  // static allocas, and function-entry retags).
  Value *FrameHeaderBottom = nullptr;

  // A helper struct, tracking the number of "regular" shadow
  // stack slots that have been allocated.
  SlotAllocator RegularSlots;

  // A helper struct, tracking the number of "protected" shadow
  // stack slots that have been allocated.
  SlotAllocator FnEntrySlots;

  static uint64_t getSlotWidth(Value *SlotSize) {
    return cast<ConstantInt>(SlotSize)->getZExtValue();
  }

  Value *getSectionTop(IRBuilder<> &IRB, bool IsFnEntry) {
    if (IsFnEntry) {
      assert(FnEntryTop && "No function-entry slots available");
      return FnEntryTop;
    }
    return getOrInitFrameHeaderBottom(IRB);
  }

  // Returns the specified slot allocator.
  SlotAllocator &slotsFor(bool IsFnEntry) {
    return IsFnEntry ? FnEntrySlots : RegularSlots;
  }

public:
  ShadowStackAllocator(Value *SlotSize, Value *FramePtrSrc,
                       SmallVector<AllocaInst *> &Promoteable)
      : IntptrTy(SlotSize->getType()), SlotSize(SlotSize),
        FramePtrSrc(FramePtrSrc),
        RegularSlots(IntptrTy, getSlotWidth(SlotSize), Promoteable),
        FnEntrySlots(IntptrTy, getSlotWidth(SlotSize), Promoteable) {}

  bool wasUsed() {
    return FrameHeaderBottom && (FrameHeaderBottom != FrameHeaderTop);
  }

  void allocateFnEntryRegion(IRBuilder<> &IRB, unsigned NumFnEntryRetags) {
    FnEntryTop = getOrInitFrameHeaderBottom(IRB);
    Value *Bytes =
        ConstantInt::get(IntptrTy, NumFnEntryRetags * kProvenanceSize);
    FrameHeaderBottom = ptrsub(IRB, FnEntryTop, Bytes);
  }

  void initFrameHeader(IRBuilder<> &IRB) {
    BasicBlock *EntryBlock =
        &IRB.GetInsertBlock()->getParent()->getEntryBlock();
    IRBuilder<> EntryIRB(EntryBlock, EntryBlock->getFirstNonPHIIt());
    FrameHeaderTop = EntryIRB.CreateLoad(EntryIRB.getPtrTy(), FramePtrSrc);
    FrameHeaderBottom = FrameHeaderTop;
  }

  std::optional<Value *> getFrameHeaderTop() {
    if (FrameHeaderTop) {
      return FrameHeaderTop;
    }
    return std::nullopt;
  }

  Value *getOrInitFrameHeaderTop(IRBuilder<> &IRB) {
    if (!FrameHeaderTop) {
      initFrameHeader(IRB);
    }
    return FrameHeaderTop;
  }

  std::optional<Value *> getFrameHeaderBottom() {
    if (FrameHeaderBottom) {
      return FrameHeaderBottom;
    }
    return std::nullopt;
  }

  Value *getOrInitFrameHeaderBottom(IRBuilder<> &IRB) {
    if (!FrameHeaderBottom) {
      initFrameHeader(IRB);
    }
    return FrameHeaderBottom;
  }

  // Extends the frame header down by one provenance slot to store the
  // provenance associated with a stack allocation. This includes allocas and
  // byval arguments.
  Value *getStackAllocSlot(IRBuilder<> &IRB) {
    Value *Header = getOrInitFrameHeaderBottom(IRB);
    FrameHeaderBottom = ptrsub(IRB, Header, SlotSize);
    NumStackAllocSlots += 1;
    return FrameHeaderBottom;
  }

  Value *getNumStackAllocSlots() {
    return ConstantInt::get(IntptrTy, NumStackAllocSlots);
  }

  // Allocates one or more shadow stack slots from the requested section.
  Value *bumpStackSlot(CycleInfo &CI, IRBuilder<> &IRB, bool IsFnEntry,
                       ElementCount Elems = ElementCount::getFixed(1)) {
    return slotsFor(IsFnEntry).alloc(CI, IRB, Elems,
                                     getSectionTop(IRB, IsFnEntry));
  }

  // Allocates one or more shadow stack slots from the requested section.
  Value *allocStackSlot(CycleInfo &CI, IRBuilder<> &IRB, bool IsFnEntry,
                        ElementCount Elems = ElementCount::getFixed(1)) {

    Value *Slot = bumpStackSlot(CI, IRB, IsFnEntry, Elems);
    if (!IsFnEntry) {
      // We need to update the bottom of the frame every time we allocate a
      // slot, because arbitrary instructions can be lowered into calls to
      // instrumented compiler-rt runtimes (e.g. __multi3, __udivti3,
      // __floatuntidf) that will use the shadow stack. We do not do this for
      // function-entry retags because they are a part of the frame header,
      // which is eagerly initialized on function entry.
      IRB.CreateStore(Slot, FramePtrSrc);
    }
    return Slot;
  }

  // Returns a pointer to the bottom of the specified section of the
  // shadow frame.
  Value *getStackPtr(CycleInfo &CI, IRBuilder<> &IRB, bool IsFnEntry) {
    return slotsFor(IsFnEntry).getStackPtr(CI, IRB,
                                           getSectionTop(IRB, IsFnEntry));
  }

  Value *countFnEntrySlots(IRBuilder<> &IRB, Value *Bottom) {
    Type *SlotTy = ArrayType::get(IRB.getInt8Ty(), getSlotWidth(SlotSize));
    return IRB.CreatePtrDiff(SlotTy, FnEntryTop, Bottom);
  }

  void patch(DominatorTree &DT) {
    RegularSlots.patch(DT);
    FnEntrySlots.patch(DT);
  }
};
} // end anonymous namespace

namespace {
/// Helper class to attach debug information of the given instruction onto new
/// instructions inserted after.
class NextNodeIRBuilder : public IRBuilder<> {
public:
  explicit NextNodeIRBuilder(Instruction *IP) : IRBuilder<>(IP->getNextNode()) {
    SetCurrentDebugLocation(IP->getDebugLoc());
  }
};

class BorrowSanitizerVisitor : public InstVisitor<BorrowSanitizerVisitor> {
  friend class InstVisitor<BorrowSanitizerVisitor>;
  friend struct VarArgHelperBase;
  friend struct VarArgAMD64Helper;
  friend struct VarArgAArch64Helper;

  BorrowSanitizer &BS;
  Function &F;

  // Cached analysis results
  const TargetLibraryInfo *TLI;
  DominatorTree &DT;
  CycleInfo Cycles;
  InstrumentationPlan Plan;

  // The end of the prologue of the function, where we initialize our
  // instrumentation. This is a call to llvm.donothing.
  Instruction *FnPrologueEnd;

  // The instance of `VarArgHelper` for the target architecture.
  std::unique_ptr<VarArgHelper> VAHelper;

  // A map from Arguments to (slot index, provenance count) pairs, indicating
  // the slot in the parameter TLS arrays where the argument's provenane is
  // stored, and how many provenance values are stored there.
  SmallDenseMap<Argument *, SmallVector<std::pair<uint64_t, ElementCount>>>
      ArgProv;

  // A map from values to their provenance.
  ProvenanceMap ProvMap;

  // Every alloca has a shadow stack slot where we "root" its provenance,
  // so that it can be found by the GC. We update the contents of this
  // slot every time we start a new lifetime for an alloca.
  DenseMap<AllocaInst *, ProvenancePtr> AllocaFrameSlots;

  // Information needed to reconstruct the shadow memory of a `byval` argument
  // once the frame header has been initialized and validated.
  struct ByValArgInfo {
    Argument *Arg;
    // The provenance of the implicit allocation backing the byval copy, if
    // the instrumentation plan requires us to track it.
    std::optional<Provenance> AllocProv;
    Value *Size;
    Align Alignment;
    // The parameter slot where the caller stored the provenance
    // of each field within the `byval` pointee type.
    SmallVector<std::pair<uint64_t, ProvenanceField>> Fields;
  };

  // A vector containing yet-to-be resolved provenance values for PHI nodes.
  // The first element in the pair, the provenance "key", consists of a
  // pointer to the PHINode and the index into its provenance.
  SmallVector<std::pair<ProvenanceMap::Key, Provenance>> ProvPHINodes;

  ShadowStackAllocator ShadowStack;

  // An allocation used to store the boundary marker for
  // invoke instructions involving uninstrumented functions.
  AllocaInst *MarkerAlloca = nullptr;

  // Memory intrinsics that have been replaced by a call to the runtime. Their
  // removal is deferred until after checks have been inserted, because each one
  // is the insertion point for the checks guarding its own access.
  SmallVector<MemIntrinsic *, 4> ReplacedMemIntrinsics;
  // Write checks for compare-exchange instructions, with a flag indicating
  // whether or not the exchange succeeded.
  SmallVector<std::pair<Value *, CallInst *>, 4> CmpXchgWriteChecks;
  // When we enter a function that may be called while the thread is
  // "gc-safe", we need to tell the GC that we are now "gc-unsafe". We do this
  // by calling `__bsan_enter_gc_unsafe` in the prologue, which returns a flag
  // indicating whether the thread was "gc-safe". We pass this flag to
  // `__bsan_exit_gc_unsafe` on every exit from the function, to restore the
  // previous state.
  Value *GCEnterUninstFlag = nullptr;
  // PHI nodes must be clustered at the beginning of a block. If a PHI Node
  // can be re-entered, and it carries provenance, then we need to add a
  // shadow stack slot for its contents so that they remain rooted during
  // the backedge of a loop. We cache the location of the first non-PHI
  // instruction at the beginning of the basic block. Each new shadow slot for
  // a PHI node must be allocated starting at this location to ensure that
  // earlier slots are allocated before later ones. If we dynamically computed
  // the first non-PHI insertion point every time, then it would be
  // different for each call, and we would allocate the slots for the last PHI
  // node before the slots for the first one, leading to an SSA dominance
  // violation.
  DenseMap<BasicBlock *, Instruction *> PHISlotInsertPtrs;

  // We create temporary allocas to store the shadow stack offset
  // for each basic block. This lets us avoid implementing our own
  // worklist algorithm for this purpose.
  SmallVector<AllocaInst *> Promoteable;

public:
  BorrowSanitizerVisitor(Function &F, BorrowSanitizer &BS,
                         const TargetLibraryInfo &TLI, DominatorTree &DT,
                         const StackSafetyGlobalInfo &SSGI)
      : F(F), BS(BS), TLI(&TLI), DT(DT), Plan(F, BS.DL, DT, SSGI), ProvMap(BS),
        VAHelper(createVarArgHelper(F, BS, *this)),
        ShadowStack(BS.ProvenanceSize, BS.ProvStackTLS, Promoteable) {}
  void run() {
    DomTreeUpdater DTU(DT, DomTreeUpdater::UpdateStrategy::Lazy);
    EscapeEnumerator EE(F, "bsan_cleanup", true, &DTU);
    while (EE.Next()) { /* We want every exit block to pop the shadow frame. */
    }
    DTU.flush();
    Cycles.compute(F);

    Plan.build(Cycles);

    BasicBlock *EntryBlock = &F.getEntryBlock();
    IRBuilder<> EntryIRB(EntryBlock, EntryBlock->getFirstNonPHIIt());
    initStack(EntryIRB);

    for (Instruction *I : Plan.instructions()) {
      if (auto Checks = Plan.hasChecks(I)) {
        IRBuilder<> IRB(I);
        for (const CheckInfo &CI : *Checks) {
          Value *AccessSize = CI.getAccessSize(IRB, BS.IntptrTy);
          if (CI.AccessKind == CheckInfo::Read) {
            insertReadCheck(IRB, CI.Target, AccessSize);
          } else {
            insertWriteCheck(IRB, CI.Target, AccessSize);
          }
        }
      }
      InstVisitor<BorrowSanitizerVisitor>::visit(*I);
    }

    VAHelper->finalizeInstrumentation();

    for (MemIntrinsic *MI : ReplacedMemIntrinsics)
      MI->eraseFromParent();
    ReplacedMemIntrinsics.clear();

    patchShadowPHINodes();
    ProvMap.patch(DT);
    ShadowStack.patch(DT);
    PromoteMemToReg(Promoteable, DT);

    // Add branches to the checks guarding compare-exchange instructions.
    DomTreeUpdater CmpXchgDTU(DT, DomTreeUpdater::UpdateStrategy::Lazy);
    for (auto &[Success, Check] : CmpXchgWriteChecks) {
      Instruction *Then = SplitBlockAndInsertIfThen(Success, Check, false,
                                                    nullptr, &CmpXchgDTU);
      Check->moveBefore(Then->getIterator());
    }
    CmpXchgDTU.flush();
    CmpXchgWriteChecks.clear();

    FnPrologueEnd->eraseFromParent();
    FnPrologueEnd = nullptr;
  }

private:
  Value *newBorrowTag(IRBuilder<> &IRB) {
    return IRB.CreateAtomicRMW(AtomicRMWInst::Add, BS.BorTagCounter,
                               ConstantInt::get(BS.IntptrTy, kBorTagStride),
                               std::nullopt, AtomicOrdering::Monotonic);
  }

  // Loads a provenance value from shadow memory, storing it into a
  // new slot on the shadow stack.
  Provenance loadProvenanceFromShadow(
      IRBuilder<> &IRB, Value *Base, Align Alignment,
      ElementCount Elems = ElementCount::getFixed(1),
      AtomicOrdering Ordering = AtomicOrdering::NotAtomic) {
    if (Elems.isScalar()) {
      auto ShadowPtr = ProvenancePtr::getPtrToShadow(BS, IRB, Base, Alignment);
      Provenance Stored = ShadowPtr.load(BS, IRB, Elems, Ordering);
      Provenance Prov = checkSlotOffset(IRB, Stored, ShadowPtr.Shift);
      Value *Slot = allocStackSlot(IRB, false);
      ProvenancePtr SlotPtr = ProvenancePtr::getPtr(BS, IRB, Slot);
      SlotPtr.store(BS, IRB, Prov);
      return Prov;
    }
    report_fatal_error("Vectors are not supported.");
  }

  // Validates a provenance value loaded from shadow memory against the
  // offset of the address it was loaded from. If the offset stored in the
  // tag does not match, then the pointer was stored at a different address
  // within this slot, so its provenance does not correspond to the bytes
  // being loaded. In that case, we optimistically return omnivalid
  // provenance. Otherwise, we strip the offset from the tag.
  Provenance checkSlotOffset(IRBuilder<> &IRB, Provenance Stored,
                             Value *SlotOffset) {
    Value *Mask = ConstantInt::get(BS.IntptrTy, kBorTagOffsetMask);
    Value *StoredOffset = IRB.CreateAnd(Stored.Tag, Mask);
    Value *Matches = IRB.CreateICmpEQ(StoredOffset, SlotOffset);
    Value *Tag = IRB.CreateAnd(Stored.Tag, IRB.CreateNot(Mask));
    Provenance Omnivalid = Provenance::omnivalid(BS);
    return Provenance(IRB.CreateSelect(Matches, Tag, Omnivalid.Tag),
                      IRB.CreateSelect(Matches, Stored.Info, Omnivalid.Info));
  }

  // Will fail with an error if anything other than a scalar provenance value is
  // present. If no provenance has been assigned yet, then return a wildcard
  // provenance value.
  Provenance assertProvenanceScalar(BasicBlock *BB, ProvenanceMap::Key Key) {
    std::optional<Provenance> OptProv = getProvenance(BB, Key);
    if (OptProv.has_value()) {
      Provenance Prov = OptProv.value();
      if (Prov.Elems.isVector()) {
        report_fatal_error(
            "Expected scalar provenance, but found vector provenance!");
      }
      return Prov;
    }
    return Provenance::omnivalid(BS);
  }

  // Asserts that there is either a provenance value at the given index, or that
  // no provenance values have been loaded for the given value, in which case we
  // return the null provenance value. Used whenever we need a provenance value
  // but do not care whether it's a vector or scalar. Checks for consistency
  // against a given provenance component.
  Provenance assertProvenance(BasicBlock *BB, ElementCount Elems,
                              ProvenanceMap::Key Key) {
    std::optional<Provenance> OptProv = getProvenance(BB, Key);
    if (OptProv.has_value()) {
      Provenance Prov = OptProv.value();
      if (Prov.Elems != Elems) {
        report_fatal_error("Provenance type mismatch.");
      }
      return Prov;
    }
    return Provenance::omnivalid(BS, Elems);
  }

  // Asserts that there is either a provenance value at the given index, or that
  // no provenance values have been loaded for the given value. Does not return
  // the null provenance value. This should never be used directly, since it
  // does not check that the provenance value being returned is consistent with
  // the caller's assumption about whether or not a scalar or vector provenance
  // value is required.
  std::optional<Provenance> getProvenance(BasicBlock *BB,
                                          ProvenanceMap::Key Key) {
    if (auto Prov = ProvMap.getProvenance(BB, Key)) {
      return *Prov;
    }

    if (Argument *Arg = dyn_cast<Argument>(Key.V)) {
      // We always need to load the provenance for arguments right at the
      // beginning of the function. Otherwise, subsequent function calls could
      // overwrite them before they can be read from the shadow stack.
      IRBuilder<> EntryIRB(FnPrologueEnd);
      auto It = ArgProv.find(Arg);
      if (It != ArgProv.end()) {
        auto &ProvVec = It->second;
        if (Key.Offset >= ProvVec.size()) {
          report_fatal_error("Invalid argument provenance!");
        }
        auto [SlotIdx, Elems] = ProvVec[Key.Offset];
        Provenance ArgProvenance =
            loadParamProvenance(EntryIRB, SlotIdx, Elems);
        ProvMap.setProvenance(Key, ArgProvenance);
        return ArgProvenance;
      }
    }
    return std::nullopt;
  }

  // Populates the array of argument provenance pointers and initializes the
  // start and end of the function prologue.
  void initStack(IRBuilder<> &TopIRB) {
    // We use a `donothing` marker to separate the "prologue" of the function
    // from the rest of its body. This creates a dedicated insertion point for
    // instructions that require the shadow stack to be initialized and
    // need to create values that dominate the body of the function.
    FnPrologueEnd =
        cast<Instruction>(TopIRB.CreateIntrinsic(Intrinsic::donothing, {}));
    IRBuilder<> EntryIRB(FnPrologueEnd);

    bool MaybeCalledFromUninst = needsBoundaryValidation(&F);

    if (MaybeCalledFromUninst) {
      GCEnterUninstFlag = EntryIRB.CreateCall(BS.BsanFuncEnterGCUnsafe, {});
    }

    // We need to compute the total number of provenance values that
    // we receive from the caller before we can load them, which is
    // necessary for boundary validation. We can only load a provenance
    // value once we have ensured that its stack slot is omnivalid
    // if we had an uninstrumented caller.
    uint64_t CurrParamSlot = 0;

    // Iterate over each argument to compute how many provenance slots
    // we need.
    SmallVector<ByValArgInfo> ByValArgs;
    for (auto &Arg : F.args()) {
      if (Arg.hasAttribute(Attribute::ByVal)) {
        // byval arguments create a new allocation to store
        // the value received from the caller. We treat this
        // implicit allocation the same as an explicit alloca.
        Type *Ty = Arg.getParamByValType();
        TypeSize TS = BS.DL->getTypeAllocSize(Ty);
        Value *Size = EntryIRB.CreateTypeSize(BS.IntptrTy, TS);

        ByValArgInfo Info;
        Info.Arg = &Arg;
        Info.Size = Size;

        // Field provenance is always copied below, so that pointers passed
        // by value keep their provenance, but we only track the callee's
        // private copy as an allocation when the plan requires it.
        if (Plan.shouldInstrumentByVal(Arg)) {
          Provenance Prov = createAllocaMetadata(EntryIRB);
          initAllocaMetadata(EntryIRB, &Arg, Size, Prov);
          ProvMap.setProvenance(&Arg, Prov);
          Info.AllocProv = Prov;
        }

        // If a `byval` parameter does not have an explicit alignment, then
        // we use the alignment of the type. As specified in the LLVM guide:
        // "the byval type argument is only used for its allocation size
        // and alignment (if there is no explicit align attribute)"
        MaybeAlign ParamAlign = Arg.getParamAlign();
        Info.Alignment = ParamAlign.value_or(BS.DL->getABITypeAlign(Ty));

        std::optional<uint64_t> FirstSlot = allocParamSlots(Ty, &CurrParamSlot);
        if (!FirstSlot)
          break;

        for (auto &Desc : BS.getProvenanceLayout(Ty)) {
          Info.Fields.push_back({*FirstSlot + Desc.getSlotIdx(), Desc});
        }
        ByValArgs.push_back(Info);
      } else {
        std::optional<uint64_t> FirstSlot =
            allocParamSlots(Arg.getType(), &CurrParamSlot);
        if (!FirstSlot)
          break;

        SmallVector<ProvenanceField> ProvDesc =
            BS.getProvenanceLayout(Arg.getType());
        for (auto &Desc : ProvDesc) {
          ArgProv[&Arg].push_back({*FirstSlot + Desc.getSlotIdx(), Desc.Elems});
        }
      }
    }

    Value *HeaderBottom = ShadowStack.getOrInitFrameHeaderBottom(EntryIRB);

    // Move the shadow stack pointer below the frame header before we fill it
    // in. Otherwise, its slots would lie below the shadow stack pointer while
    // we store to them and call into the runtime, so a signal handler that
    // runs in between could overwrite them, and the GC would not see them.
    unsigned NumHeaderAllocSlots =
        llvm::count_if(ByValArgs,
                       [](const ByValArgInfo &Info) {
                         return Info.AllocProv.has_value();
                       }) +
        Plan.allocas().size();
    unsigned NumHeaderSlots = NumHeaderAllocSlots + Plan.getNumFnEntryRetags();
    Value *FrameBottom =
        ptrsub(EntryIRB, HeaderBottom,
               ConstantInt::get(BS.IntptrTy, NumHeaderSlots * kProvenanceSize));
    EntryIRB.CreateStore(FrameBottom, BS.ProvStackTLS);

    // We have computed the total number of shadow stack slots that
    // are associated with parameters. Now, if this function could be
    // called from an uninstrumented context, we need to check to see if
    // our boundary marker matches the current function's address. If not,
    // we zero-out all of the parameter shadow stack slots, giving them
    // omnivalid provenance.
    if (MaybeCalledFromUninst && !BS.shouldTrustFunction(TLI, &F)) {
      uint64_t VarArgBytes = 0;
      if (F.isVarArg()) {
        uint64_t RegionSize = VAHelper->getFixedRegionSize();
        VarArgBytes = alignTo(RegionSize, kMinProvAlignment);
      }
      Value *VarArgBytesVal = ConstantInt::get(BS.IntptrTy, VarArgBytes);
      EntryIRB.CreateCall(
          BS.BsanFuncValidateParams,
          {&F, ConstantInt::get(BS.IntptrTy, CurrParamSlot), VarArgBytesVal});
    }

    // Afterward, we can load the provenance of the byval type,
    // and store it to the shadow memory of the byval pointer.
    for (auto &Info : ByValArgs) {
      SmallVector<std::pair<ProvenanceField, Provenance>> Fields;
      for (auto &[SlotIdx, Desc] : Info.Fields) {
        Provenance Prov = loadParamProvenance(EntryIRB, SlotIdx, Desc.Elems);
        Fields.push_back({Desc, Prov});
      }

      ProvenancePtr ShadowPtr =
          ProvenancePtr::getPtrToShadow(BS, EntryIRB, Info.Arg, Info.Alignment);
      copyProvenance(EntryIRB, ShadowPtr, Fields, Info.Size,
                     AtomicOrdering::NotAtomic);

      if (Info.AllocProv) {
        Value *Slot = ShadowStack.getStackAllocSlot(EntryIRB);
        auto SlotPtr = ProvenancePtr::getPtr(BS, EntryIRB, Slot);
        SlotPtr.store(BS, EntryIRB, *Info.AllocProv);
      }
    }

    // We push additional slots into the frame header for
    // static allocas.
    for (auto *AI : Plan.allocas()) {
      NextNodeIRBuilder IRB(AI);
      Value *Slot = ShadowStack.getStackAllocSlot(EntryIRB);
      Provenance Prov;
      // If an `alloca` does not have a `lifetime.start`, then
      // its provenance is initialized at the beginning of the
      // body of the function.
      if (!Plan.hasLifetimeStart(AI)) {
        Prov = createAllocaMetadata(EntryIRB);
        initAllocaMetadata(IRB, AI, Prov);
        ProvMap.setProvenance(AI, Prov);
      } else {
        Value *Info = EntryIRB.CreateCall(BS.BsanFuncReserveStackSlot, {});
        Value *InitialTag = ConstantInt::get(BS.IntptrTy, kInvalidTag);
        Prov = Provenance(InitialTag, Info);
        ProvMap.cacheAllocaProvenance(EntryIRB, AI, Prov);
      }
      auto SlotPtr = ProvenancePtr::getPtr(BS, EntryIRB, Slot);
      SlotPtr.store(BS, EntryIRB, Prov);
      if (Plan.hasLifetimeStart(AI)) {
        AllocaFrameSlots[AI] = SlotPtr;
      }
    }

    // We also need a dedicated region of the shadow stack
    // for function-entry retags. The total number of function
    // entry retags is variable, because they can happen across
    // different branches. This is Rust-specific behavior.
    ShadowStack.allocateFnEntryRegion(EntryIRB, Plan.getNumFnEntryRetags());

    // The frame header must end where we moved the shadow stack pointer.
    assert(cast<ConstantInt>(ShadowStack.getNumStackAllocSlots())
                   ->getZExtValue() == NumHeaderAllocSlots &&
           "the frame header does not match the shadow stack pointer");
  }

  void patchShadowPHINodes() {
    for (auto &[Key, Prov] : ProvPHINodes) {
      auto *PN = cast<PHINode>(Key.V);
      for (auto [V, IncomingBlock] :
           llvm::zip(PN->incoming_values(), PN->blocks())) {
        Provenance IncomingProv =
            assertProvenance(IncomingBlock, Prov.Elems, {V, Key.Offset});
        Prov.addIncoming(IncomingBlock, IncomingProv);
      }
    }
  }

  Value *getLayoutArrayLength(Value *Start) {
    if (GlobalVariable *GV = dyn_cast<GlobalVariable>(Start)) {
      if (ConstantDataArray *CA =
              dyn_cast<ConstantDataArray>(GV->getInitializer())) {
        unsigned NumPointerSizedPairs =
            CA->getNumElements() / (BS.DL->getTypeAllocSize(BS.IntptrTy) * 2);
        return ConstantInt::get(BS.IntptrTy, NumPointerSizedPairs);
      }
    }
    return ConstantInt::get(BS.IntptrTy, 0);
  }

  void instrumentRetagMem(CallBase &CB) {
    IRBuilder<> IRB(&CB);
    Value *Operand = CB.getOperand(0);
    Align OperandAlign = Operand->getPointerAlignment(*BS.DL);
    Value *SrcAddr = IRB.CreateAlignedLoad(BS.PtrTy, Operand, OperandAlign);
    Provenance SrcProv = loadProvenanceFromShadow(IRB, Operand, OperandAlign);

    RetagInfo RI(&CB);
    Value *ImArrayLen = getLayoutArrayLength(RI.ImArray);
    Value *PinArrayLen = getLayoutArrayLength(RI.PinArray);
    Value *Slot = allocStackSlot(IRB, RI.isProtected());
    IRB.CreateCall(BS.BsanFuncRetag,
                   {SrcAddr, RI.Size, RI.Perms, RI.ImArray, ImArrayLen,
                    RI.PinArray, PinArrayLen, SrcProv.Tag, SrcProv.Info, Slot});
    ProvenancePtr SlotPtr = ProvenancePtr::getPtr(BS, IRB, Slot);
    Provenance RetaggedProv = SlotPtr.load(BS, IRB);

    auto ShadowPtr =
        ProvenancePtr::getPtrToShadow(BS, IRB, Operand, OperandAlign);
    ShadowPtr.store(BS, IRB, RetaggedProv);
  }

  void instrumentRetagReg(CallBase &CB) {
    IRBuilder<> IRB(&CB);
    Value *Ptr = CB.getOperand(0);
    if (auto Prov = getProvenance(CB.getParent(), Ptr)) {
      RetagInfo RI(&CB);
      Value *ImArrayLen = getLayoutArrayLength(RI.ImArray);
      Value *PinArrayLen = getLayoutArrayLength(RI.PinArray);
      Value *Dest = allocStackSlot(IRB, RI.isProtected());
      IRB.CreateCall(BS.BsanFuncRetag,
                     {Ptr, RI.Size, RI.Perms, RI.ImArray, ImArrayLen,
                      RI.PinArray, PinArrayLen, Prov->Tag, Prov->Info, Dest});
      ProvenancePtr DestPtr = ProvenancePtr::getPtr(BS, IRB, Dest);
      ProvMap.setProvenance(&CB, DestPtr.load(BS, IRB));
    }
  }

  Value *bumpStackSlot(IRBuilder<> &IRB, bool IsFnEntry,
                       ElementCount Elems = ElementCount::getFixed(1)) {
    return ShadowStack.bumpStackSlot(Cycles, IRB, IsFnEntry, Elems);
  }

  Value *allocStackSlot(IRBuilder<> &IRB, bool IsFnEntry,
                        ElementCount Elems = ElementCount::getFixed(1)) {
    return ShadowStack.allocStackSlot(Cycles, IRB, IsFnEntry, Elems);
  }

  std::optional<uint64_t> allocParamSlots(Type *Ty, uint64_t *SlotCounter) {
    TypeSize Size = BS.DL->getTypeAllocSize(Ty);
    uint64_t AlignedSize = alignTo(Size.getKnownMinValue(), kMinProvAlignment);
    uint64_t NumSlots = AlignedSize / kMinProvAlignment.value();
    uint64_t FirstSlot = *SlotCounter;
    if (FirstSlot + NumSlots > kParamTLSSlots)
      return std::nullopt;
    *SlotCounter += NumSlots;
    return FirstSlot;
  }

  Provenance loadParamProvenance(IRBuilder<> &IRB, uint64_t SlotIdx,
                                 ElementCount Elems) {
    if (SlotIdx >= kParamTLSSlots)
      return Provenance::omnivalid(BS);
    return ProvenancePtr::getParamSlot(BS, IRB, SlotIdx).load(BS, IRB, Elems);
  }

  Value *getProvBytes(IRBuilder<> &IRB, ElementCount Elems) {
    return IRB.CreateElementCount(BS.IntptrTy,
                                  Elems.multiplyCoefficientBy(kProvenanceSize));
  }

  Value *getStackOffset(IRBuilder<> &IRB, bool IsFnEntry) {
    return ShadowStack.getStackPtr(Cycles, IRB, IsFnEntry);
  }

  using InstVisitor<BorrowSanitizerVisitor>::visit;

  void visitCallBase(CallBase &CB) {
    assert(!CB.getMetadata(LLVMContext::MD_nosanitize));
    assert(!isa<IntrinsicInst>(CB) && "intrinsics are handled elsewhere");

    if (IsRetag(&CB)) {
      if (CB.getType() == BS.PtrTy) {
        return instrumentRetagReg(CB);
      }
      return instrumentRetagMem(CB);
    }

    if (CB.isInlineAsm()) {
      if (ClAvoidBlockingDuringAsm &&
          mayBlock(cast<InlineAsm>(CB.getCalledOperand())))
        allowGCDuringCall(CB);
      if (ClHandleAsmConservative)
        visitAsmInstruction(CB);
      return;
    }

    if (auto *Call = dyn_cast<CallInst>(&CB)) {
      // We are going to insert code that relies on the fact that the callee
      // will become a non-readonly function after it is instrumented by us. To
      // prevent this code from being optimized out, mark that function
      // non-readonly in advance.
      // TODO: We can likely do better than dropping memory() completely here.
      AttributeMask B;
      B.addAttribute(Attribute::Memory).addAttribute(Attribute::Speculatable);
      Call->removeFnAttrs(B);
      if (Function *Func = Call->getCalledFunction()) {
        Func->removeFnAttrs(B);
      }
    }

    // If we've made it here, then we don't have a hard-coded way to handle this
    // function. We need to pass its arguments into our thread-local array and
    // then read the provenance for the return value.
    IRBuilder<> Before(&CB);

    // We store the provenance for each argument into thread-local arrays.
    // First, we calculate where each fixed parameter's provenance is stored.
    uint64_t CurrParamSlot = 0;

    Function *Callee = CB.getCalledFunction();
    bool MaybeUninstrumented = needsBoundaryValidation(Callee);
    SmallVector<std::pair<uint64_t, Provenance>> ParamSlots;

    // For byval arguments, we write every slot in the argument's range,
    // clearing the slots that do not hold provenance. This helps in supporting
    // cases where IR from different frontends disagrees about the ABIs used
    // for passing types. For example, a struct might be passed by Rust as
    // `byval [N ; i8]`, but received in C as `{ptr, ...}`. If both C and Rust
    // are instrumented, then boundary validation will not help us catch this
    // issue. We need to clear gaps eagerly so that the parameter TLS array is
    // empty in C. Fixing this for good would require support for the byte
    // type. We default to being conservative in this situation.
    SmallVector<std::pair<uint64_t, uint64_t>> ParamGaps;
    auto AddGap = [&](uint64_t Start, uint64_t End) {
      if (Start >= End)
        return;
      if (!ParamGaps.empty()) {
        auto &[PrevStart, PrevLen] = ParamGaps.back();
        if (PrevStart + PrevLen == Start) {
          PrevLen += End - Start;
          return;
        }
      }
      ParamGaps.push_back({Start, End - Start});
    };
    for (const auto &[i, Arg] : llvm::enumerate(CB.args())) {
      // Variadics have special handling.
      bool IsFixed = i < CB.getFunctionType()->getNumParams();
      if (!IsFixed)
        break;

      bool IsByVal = CB.paramHasAttr(i, Attribute::ByVal);
      Type *ArgTy = IsByVal ? CB.getParamByValType(i) : Arg->getType();

      std::optional<uint64_t> FirstSlot =
          allocParamSlots(ArgTy, &CurrParamSlot);
      if (!FirstSlot)
        break;

      SmallVector<ProvenanceField> ProvDesc = BS.getProvenanceLayout(ArgTy);

      uint64_t GapStart = *FirstSlot;
      for (const auto &[Idx, Desc] : llvm::enumerate(ProvDesc)) {
        uint64_t SlotIdx = *FirstSlot + Desc.getSlotIdx();
        if (IsByVal)
          AddGap(GapStart, SlotIdx);
        GapStart = SlotIdx + Desc.Elems.getFixedValue();
        Provenance ProvSrc;
        if (IsByVal) {
          Align ABIAlign = BS.DL->getABITypeAlign(ArgTy);
          Align ByValAlign = CB.getParamAlign(i).value_or(ABIAlign);
          // Read the field's provenance from the caller's copy of the byval
          // memory so that we can forward it to the callee.
          Value *ObjAddr = ptradd(Before, Arg, Desc.getByteOffset(BS.IntptrTy));
          Align FieldAlign = Desc.getAlign(ByValAlign);
          ProvSrc =
              loadProvenanceFromShadow(Before, ObjAddr, FieldAlign, Desc.Elems);
        } else {
          ProvSrc = assertProvenance(CB.getParent(), Desc.Elems, {Arg, Idx});
        }
        ParamSlots.push_back(std::make_pair(SlotIdx, ProvSrc));
      }
      if (IsByVal)
        AddGap(GapStart, CurrParamSlot);
    }

    if (CB.getFunctionType()->isVarArg()) {
      VAHelper->visitCallBase(CB, Before);
    }

    if (CB.isMustTailCall()) {
      // We need to pop the current frame, since
      // the semantics of a tail call are equivalent
      // to a return and then another call.
      popFrame(Before);
      if (GCEnterUninstFlag && needsBoundaryValidation(Callee)) {
        Before.CreateCall(BS.BsanFuncExitGCUnsafe, {GCEnterUninstFlag});
      }
    }

    // If we have parameter provenance, then store it to the TLS array.
    if (ShadowStack.getFrameHeaderTop().has_value()) {
      Value *StackOffset;
      if (CB.isMustTailCall()) {
        // Now that we've popped the frame, we
        // can clobber the current frame header.
        StackOffset = ShadowStack.getOrInitFrameHeaderTop(Before);
      } else {
        // Always update the provenance stack before any non-musttail call,
        // so the callee loads a valid frame top, even when there are
        // no pointer args.
        StackOffset = getStackOffset(Before, false);
      }
      Before.CreateStore(StackOffset, BS.ProvStackTLS);
    }

    for (auto [SlotIdx, NumSlots] : ParamGaps) {
      ProvenanceOffset Size(BS.IntptrTy, NumSlots * kMinProvAlignment.value());
      auto ParamSlot = ProvenancePtr::getParamSlot(BS, Before, SlotIdx);
      clearProvenance(Before, ParamSlot, Size);
    }

    for (auto [SlotIdx, Prov] : ParamSlots) {
      auto SlotPtr = ProvenancePtr::getParamSlot(BS, Before, SlotIdx);
      SlotPtr.store(BS, Before, Prov);
    }

    // Skip the epilogue for musttail calls, since
    // they need to be adjacent to a ret.
    if (CB.isMustTailCall()) {
      return;
    }

    // If a function call is a terminator, then we need to insert
    // the epilogue at the beginning of the next block. If it has
    // multiple successors, then we create a new intermediate block
    // for the epilogue, which will jump to the original destination.
    Instruction *NextInst;
    if (auto *II = dyn_cast<InvokeInst>(&CB)) {
      if (II->getNormalDest()->getSinglePredecessor()) {
        NextInst = &II->getNormalDest()->front();
      } else {
        BasicBlock *Src = II->getParent();
        BasicBlock *Dst = II->getNormalDest();
        BasicBlock *NewBB = SplitEdge(Src, Dst, &DT);
        Cycles.splitCriticalEdge(Src, Dst, NewBB);
        NextInst = &NewBB->front();
      }
    } else {
      assert(CB.getIterator() != CB.getParent()->end());
      NextInst = CB.getNextNode();
    }
    IRBuilder<> After(NextInst);
    After.SetCurrentDebugLocation(CB.getDebugLoc());

    Value *NumReturnProv = ConstantInt::get(BS.IntptrTy, 0);
    SmallVector<Value *> ReturnProvPtrs;

    SmallVector<ProvenanceField> ReturnDesc =
        BS.getProvenanceLayout(CB.getType());

    // Only sized return types have provenance
    if (CB.getType()->isSized()) {
      // The callee stores return provenance above the frame pointer.
      // so that it remains in view of the garbage collector. We need to
      // bump our "view" of the stack pointer forward so that it matches
      // what was set by the callee.
      for (const auto &[Idx, Desc] : llvm::enumerate(ReturnDesc)) {
        Value *Slot = bumpStackSlot(After, false, Desc.Elems);
        ReturnProvPtrs.push_back(Slot);
        Value *NumProv = After.CreateElementCount(BS.IntptrTy, Desc.Elems);
        NumReturnProv = After.CreateAdd(NumReturnProv, NumProv);
      }
    }

    // If we are returning from a possibly-uninstrumented function,
    // then we need need to validate the space on the shadow stack
    // where the return value's provenance is stored.
    if (MaybeUninstrumented) {
      // If we are calling a maybe-uninstrumented function,
      // then we also need to ensure that we have entered
      // "gc-safe" mode before we proceed.
      After.CreateCall(BS.BsanFuncEnterGCUnsafe, {});

      Value *Marker;
      Value *NullPtr = ConstantPointerNull::get(BS.PtrTy);
      // If this is a function that we can trust (e.g. an allocator)
      // then we write 1 into the boundary marker. This "magic value"
      // indicates to subsequent callees that they can trust that their
      // caller was instrumented. This is necessary for Rust's allocator
      // shims (e.g. `__rust_alloc`) which are thin wrappers around the
      // `__rdl_alloc` family of functions. The wrapper shims are left
      // uninstrumented when we run this pass through Rust's LLVM plugin
      // hooks, so they will clear provenance unless we skip boundary
      // validation.
      // FIXME: Figure out why these functions are skipped over.
      if (BS.shouldTrustFunction(TLI, &CB)) {
        Value *TrustedMarker = ConstantExpr::getIntToPtr(
            ConstantInt::get(BS.IntptrTy, 1), BS.PtrTy);
        Marker = Before.CreateCall(BS.BsanFuncMark, {TrustedMarker});
      } else {
        // Otherwise, we need to initialize the marker with the function
        // pointer that we are calling, so that the callee can check
        // against it.
        Marker = Before.CreateCall(BS.BsanFuncMark, {CB.getCalledOperand()});
        // If we do not have any return provenance, then
        // we do not need to validate any part of the shadow stack
        // on return.
        Value *Slot = getStackOffset(After, false);
        if (!ReturnProvPtrs.empty()) {
          After.CreateCall(BS.BsanFuncValidateRetval,
                           {Marker, Slot, NumReturnProv});
        }
        // We always need to store the expected value of our stack pointer,
        // which should sit below the return provenance. If our caller is
        // instrumented, then we can guarantee that the stack pointer is in the
        // correct spot, but if it is uninstrumented, then the stack pointer
        // might be far below where we expect it to be, if we crossed back into
        // instrumented code at some point.
        After.CreateStore(Slot, BS.ProvStackTLS);
      }
      // We always need to restore our boundary
      // marker to the value that it had before.
      After.CreateStore(Marker, BS.MarkerTLS);

      if (auto *II = dyn_cast<InvokeInst>(&CB)) {
        // An invoke may unwind to an additional block, which might
        // not be dominated by the invoke. In that case, we need to
        // store our return value marker at a location that we can
        // guarantee will be accessible in any block.
        if (!MarkerAlloca) {
          // We initialize an alloca for this purpose.
          // It's shared between every invoke that needs
          // boundary validation.
          IRBuilder<> EntryIRB(FnPrologueEnd);
          MarkerAlloca = EntryIRB.CreateAlloca(BS.PtrTy);
          EntryIRB.CreateStore(NullPtr, MarkerAlloca);
        }
        Before.CreateStore(Marker, MarkerAlloca);
        BasicBlock *UnwindDest = II->getUnwindDest();
        IRBuilder<> UnwindIRB(UnwindDest, UnwindDest->getFirstInsertionPt());

        UnwindIRB.CreateCall(BS.BsanFuncEnterGCUnsafe, {});
        Value *ToRestore = UnwindIRB.CreateLoad(BS.PtrTy, MarkerAlloca);
        UnwindIRB.CreateStore(ToRestore, BS.MarkerTLS);
      }
    }

    // Finally, load the return value's provenance from the shadow stack.
    for (const auto &[Idx, Ptr] : llvm::enumerate(ReturnProvPtrs)) {
      ElementCount Elems = ReturnDesc[Idx].Elems;
      ProvenancePtr RetDest = ProvenancePtr::getPtr(BS, After, Ptr);
      Provenance Prov = RetDest.load(BS, After, Elems);
      ProvMap.setProvenance({&CB, Idx}, Prov);
    }
  }

  // Inline assembly might invoke a system call, which
  // could block or otherwise suspend execution. We need to
  // ensure that this does not block the GC from running, or
  // else execution might be paused indefinitely as we wait
  // for a blocked thread when stopping the world. This function
  // returns true, conservatively, if a function has side-effects
  // that suggest it could be capable of blocking execution. This
  // skips compiler barriers, which would have side-effects without
  // any content.
  static bool mayBlock(InlineAsm *IA) {
    return (IA->hasSideEffects() ||
            // compiler-barriers
            IA->getConstraintString().contains("~{memory}")) &&
           !StringRef(IA->getAsmString()).trim().empty();
  }

  void allowGCDuringCall(CallBase &CB) {
    IRBuilder<> IRB(&CB);
    IRB.CreateCall(BS.BsanFuncExitGCUnsafe, {IRB.getTrue()});
    if (!CB.isTerminator()) {
      IRBuilder<>(CB.getNextNode()).CreateCall(BS.BsanFuncEnterGCUnsafe, {});
      return;
    }
    for (BasicBlock *Succ : successors(&CB))
      IRBuilder<>(Succ, Succ->getFirstInsertionPt())
          .CreateCall(BS.BsanFuncEnterGCUnsafe, {});
  }

  void visitAsmInstruction(CallBase &CB) {
    IRBuilder<> IRB(&CB);
    InlineAsm *IA = cast<InlineAsm>(CB.getCalledOperand());

    int NumRetOutputs = 0;
    Type *RetTy = CB.getType();
    if (!RetTy->isVoidTy()) {
      if (auto *ST = dyn_cast<StructType>(RetTy)) {
        NumRetOutputs = ST->getNumElements();
      } else {
        NumRetOutputs = 1;
      }
    }

    InlineAsm::ConstraintInfoVector Constraints = IA->ParseConstraints();
    unsigned NumOutputs = llvm::count_if(Constraints, [](const auto &Info) {
      return Info.Type == InlineAsm::isOutput;
    });

    NumOutputs -= NumRetOutputs;

    for (unsigned OuterIdx = 0; OuterIdx < NumOutputs; OuterIdx++) {
      Value *Operand = CB.getOperand(OuterIdx);
      SmallVector<ProvenanceField> Components =
          BS.getProvenanceLayout(Operand->getType());
      for (const auto &[InnerIdx, Comp] : llvm::enumerate(Components)) {
        ProvMap.setProvenance({Operand, InnerIdx}, Provenance::omnivalid(BS));
      }
    }
  }

  Provenance createScalarProvenancePHI(IRBuilder<> &IRB,
                                       iterator_range<pred_iterator> Blocks) {
    unsigned NumIncoming = std::distance(Blocks.begin(), Blocks.end());
    PHINode *TagNode = IRB.CreatePHI(BS.IntptrTy, NumIncoming, "_bsphi_tag");
    TagNode->dropDbgRecords();
    PHINode *InfoNode = IRB.CreatePHI(BS.PtrTy, NumIncoming, "_bsphi_info");
    InfoNode->dropDbgRecords();

    Provenance Omni = Provenance::omnivalid(BS);
    for (BasicBlock *BB : Blocks) {
      TagNode->addIncoming(Omni.Tag, BB);
      InfoNode->addIncoming(Omni.Info, BB);
    }
    return Provenance(TagNode, InfoNode);
  }

  Provenance createProvenancePHI(IRBuilder<> &IRB, ProvenanceField Comp,
                                 iterator_range<pred_iterator> Blocks) {
    if (Comp.Elems.isVector()) {
      report_fatal_error("Vectors are not supported.");
    }
    return createScalarProvenancePHI(IRB, Blocks);
  }

  void visitPHINode(PHINode &PN) {
    IRBuilder<> IRB(&PN);
    SmallVector<ProvenanceField> Components =
        BS.getProvenanceLayout(PN.getType());

    // PHI nodes need to be clustered at the beginning of
    // a basic block.
    BasicBlock *Parent = PN.getParent();

    // Cache the insertion point, so that we always allocate new
    // slots at the same location. This ensures that the slots for
    // each PHI node are allocated in the same relative order as the PHI nodes.
    // If we called `getFirstInsertionPt()` every time, then the insertion
    // point would always be different for each successive slot, and we would
    // end up allocating slots in reverse order. Each stack slot allocation
    // increments the value of the counter for the previous allocation, so
    // allocating in reverse order would violate SSA dominance, leading to a
    // compilation error.
    auto [It, _] =
        PHISlotInsertPtrs.try_emplace(Parent, &*Parent->getFirstInsertionPt());
    IRBuilder<> AfterPHI(It->second);

    for (auto [Idx, Comp] : llvm::enumerate(Components)) {
      Provenance Prov =
          createProvenancePHI(IRB, Comp, predecessors(PN.getParent()));
      ProvMap.setProvenance({&PN, Idx}, Prov);

      // TODO: does every PHI node need to be
      // rooted in this way?
      Value *Slot = allocStackSlot(AfterPHI, false);
      ProvenancePtr SlotPtr = ProvenancePtr::getPtr(BS, AfterPHI, Slot);
      SlotPtr.store(BS, AfterPHI, Prov);

      ProvPHINodes.push_back({{&PN, Idx}, Prov});
    }
  }

  void visitIntrinsicInst(IntrinsicInst &I) {
    switch (I.getIntrinsicID()) {
    case Intrinsic::lifetime_start:
      return instrumentLifetimeStart(I);
    case Intrinsic::lifetime_end:
      return instrumentLifetimeEnd(I);
    default:
      break;
    }
  }

  Provenance createAllocaMetadata(IRBuilder<> &IRB) {
    Value *Tag = newBorrowTag(IRB);
    Value *Info = IRB.CreateCall(BS.BsanFuncReserveStackSlot, {});
    return Provenance(Tag, Info);
  }

  void initAllocaMetadata(IRBuilder<> &IRB, AllocaInst *AI, Provenance Prov) {
    Value *AllocaSize = BS.getAllocaSizeBytes(IRB, AI);
    initAllocaMetadata(IRB, AI, AllocaSize, Prov);
  }

  void initAllocaMetadata(IRBuilder<> &IRB, Value *Addr, Value *Size,
                          Provenance Prov) {
    IRB.CreateCall(BS.BsanFuncAllocStack, {Addr, Size, Prov.Tag, Prov.Info});
  }

  void instrumentLifetimeStart(IntrinsicInst &II) {
    if (auto *AI = findAllocaForValue(II.getArgOperand(0), true)) {
      IRBuilder<> IRB(&II);
      Value *Tag = newBorrowTag(IRB);
      Provenance StartProv = ProvMap.updateTag(IRB, AI, Tag);
      initAllocaMetadata(IRB, AI, StartProv);
      auto SlotIt = AllocaFrameSlots.find(AI);
      if (SlotIt != AllocaFrameSlots.end()) {
        SlotIt->second.store(BS, IRB, StartProv);
      }
    }
  }

  void instrumentLifetimeEnd(IntrinsicInst &II) {
    if (auto *AI = findAllocaForValue(II.getArgOperand(0), true)) {
      if (auto Prov = getProvenance(II.getParent(), AI)) {
        IRBuilder<> IRB(&II);
        IRB.CreateCall(BS.BsanFuncDeallocStack, {AI, Prov->Tag, Prov->Info});
      }
    }
  }

  void visitMemSetInst(MemSetInst &I) {
    NextNodeIRBuilder IRB(&I);
    Value *Val = IRB.CreateIntCast(I.getValue(), IRB.getInt32Ty(), false);
    Value *Size = IRB.CreateIntCast(I.getLength(), BS.IntptrTy, false);
    IRB.CreateCall(BS.BsanFuncMemSet, {I.getDest(), Val, Size});
    ReplacedMemIntrinsics.push_back(&I);
  }

  void visitMemMoveInst(MemMoveInst &I) {
    NextNodeIRBuilder IRB(&I);
    Value *Size = IRB.CreateIntCast(I.getLength(), BS.IntptrTy, false);
    IRB.CreateCall(BS.BsanFuncMemMove, {I.getDest(), I.getSource(), Size});
    ReplacedMemIntrinsics.push_back(&I);
  }

  void visitMemCpyInst(MemCpyInst &I) {
    NextNodeIRBuilder IRB(&I);
    Value *Size = IRB.CreateIntCast(I.getLength(), BS.IntptrTy, false);
    IRB.CreateCall(BS.BsanFuncMemCpy, {I.getDest(), I.getSource(), Size});
    ReplacedMemIntrinsics.push_back(&I);
  }

  void visitVAStartInst(VAStartInst &I) { VAHelper->visitVAStartInst(I); }

  void visitVACopyInst(VACopyInst &I) { VAHelper->visitVACopyInst(I); }

  void insertReadCheck(IRBuilder<> &IRB, Value *Ptr, Value *Size) {
    if (auto Prov = getProvenance(IRB.GetInsertBlock(), Ptr)) {
      IRB.CreateCall(BS.BsanFuncRead, {Ptr, Size, Prov->Tag, Prov->Info});
    }
  }

  CallInst *insertWriteCheck(IRBuilder<> &IRB, Value *Ptr, Value *Size) {
    if (auto Prov = getProvenance(IRB.GetInsertBlock(), Ptr)) {
      return IRB.CreateCall(BS.BsanFuncWrite,
                            {Ptr, Size, Prov->Tag, Prov->Info});
    }
    return nullptr;
  }

  void visitLoadInst(LoadInst &LI) {
    if (LI.isAtomic())
      return;

    IRBuilder<> IRB(&LI);

    SmallVector<ProvenanceField> Components =
        BS.getProvenanceLayout(LI.getType());

    Value *Base = LI.getPointerOperand();
    for (const auto &[Idx, Comp] : llvm::enumerate(Components)) {
      Value *ObjAddr = ptradd(IRB, Base, Comp.getByteOffset(BS.IntptrTy));
      Align FieldAlign = Comp.getAlign(LI.getAlign());
      Provenance Prov = loadProvenanceFromShadow(IRB, ObjAddr, FieldAlign,
                                                 Comp.Elems, LI.getOrdering());
      ProvMap.setProvenance({&LI, Idx}, Prov);
    }
  }

  void visitStoreInst(StoreInst &SI) {
    Value *Ptr, *Val;
    Ptr = SI.getPointerOperand();
    Val = SI.getValueOperand();

    // In addition to propagating provenance, we also need to clear provenance
    // from memory locations that are clobbered by non-pointer stores.
    // This is necessary for accurate reference counting and to
    // make sure that pointers that are cast from integers via load / store
    // type punning receive omnivalid provenance.
    //
    // Provenance is stored before the application's store, which is given an
    // additional release ordering if it is atomic. Any thread that
    // acquires the stored value will also observe its provenance.
    IRBuilder<> IRB(&SI);
    ProvenancePtr ShadowPtr =
        ProvenancePtr::getPtrToShadow(BS, IRB, Ptr, SI.getAlign());
    copyProvenance(IRB, ShadowPtr, Val, SI.getOrdering());
    SI.setOrdering(addReleaseOrdering(SI.getOrdering()));
  }

  void copyProvenance(IRBuilder<> &IRB, ProvenancePtr Dest, Value *Val,
                      AtomicOrdering Ordering = AtomicOrdering::NotAtomic) {
    BasicBlock *BB = IRB.GetInsertBlock();
    Type *Ty = Val->getType();

    SmallVector<std::pair<ProvenanceField, Provenance>> FieldValues;
    SmallVector<ProvenanceField> Fields = BS.getProvenanceLayout(Ty);

    for (const auto &[Idx, Desc] : llvm::enumerate(Fields)) {
      Provenance Prov = assertProvenance(BB, Desc.Elems, {Val, Idx});
      FieldValues.push_back({Desc, Prov});
    }

    TypeSize StoreSize = BS.DL->getTypeStoreSize(Ty);
    Value *TotalSize = IRB.CreateTypeSize(BS.IntptrTy, StoreSize);

    copyProvenance(IRB, Dest, FieldValues, TotalSize, Ordering);
  }

  void copyProvenance(IRBuilder<> &IRB, ProvenancePtr Dest,
                      ArrayRef<std::pair<ProvenanceField, Provenance>> ProvDesc,
                      Value *TotalSize,
                      AtomicOrdering Ordering = AtomicOrdering::NotAtomic) {
    SmallVector<std::tuple<ProvenanceOffset, ProvenanceOffset>> SlotsToClear;
    ProvenanceOffset GapStart(BS.IntptrTy, 0);

    for (const auto &[Field, Prov] : ProvDesc) {
      auto [FieldPtr, FieldOffset] = Dest.field(IRB, Field, BS.IntptrTy);
      FieldPtr.store(BS, IRB, Prov, Ordering);

      Value *GapSize = IRB.CreateSub(FieldOffset.Val, GapStart.Val);
      if (!match(GapSize, m_Zero()))
        SlotsToClear.push_back(std::make_tuple(GapStart, GapSize));

      // The next gap starts at the slot after the last slot of this field.
      // Any bytes of the gap that share a slot with this field are covered
      // by the provenance we just stored, so they are not cleared.
      GapStart = ProvenanceOffset(
          IRB.CreateAdd(FieldOffset.Val, Field.getByteWidth(IRB, BS.IntptrTy)));
    }

    // The final gap only covers the slots that lie entirely within the
    // destination. The slot containing the end of the destination is
    // handled separately, since it is only partly overwritten.
    Value *Base = Dest.Shift ? Dest.Shift : ConstantInt::get(BS.IntptrTy, 0);
    Value *End = IRB.CreateAdd(Base, TotalSize);
    ProvenanceOffset FullEnd = ProvenanceOffset::alignDown(IRB, End);
    Value *FinalGapSize = IRB.CreateSub(FullEnd.Val, GapStart.Val);
    if (!match(FinalGapSize, m_Zero()))
      SlotsToClear.push_back(std::make_tuple(GapStart, FinalGapSize));

    for (auto &[Offset, GapSize] : SlotsToClear) {
      ProvenancePtr BaseAddr = Dest.ptradd(IRB, Offset);
      clearProvenance(IRB, BaseAddr, GapSize, Ordering);
    }

    Value *EndRem = IRB.CreateAnd(End, kBorTagOffsetMask);
    if (!match(EndRem, m_Zero()))
      clearIfStartsBefore(IRB, Dest.ptradd(IRB, FullEnd), EndRem, Ordering);
  }

  void clearIfStartsBefore(IRBuilder<> &IRB, ProvenancePtr Slot, Value *EndRem,
                           AtomicOrdering Ordering) {
    Provenance Old = Slot.load(BS, IRB, ElementCount::getFixed(1), Ordering);
    Value *Start = IRB.CreateAnd(Old.Tag, kBorTagOffsetMask);
    Value *Clear = IRB.CreateICmpULT(Start, EndRem);
    Value *Zero = ConstantInt::get(BS.IntptrTy, 0);
    if (Slot.UpdateRefCt && Ordering == AtomicOrdering::NotAtomic) {
      // __bsan_rc_dec ignores tags that aren't concrete, so passing 0 skips it.
      Value *DecTag = IRB.CreateSelect(Clear, Old.Tag, Zero);
      IRB.CreateCall(BS.BsanFuncRcDec, {DecTag, Old.Info, Slot.ShadowPtr});
    }
    IRB.CreateAlignedStore(IRB.CreateSelect(Clear, Zero, Old.Tag),
                           Slot.ShadowPtr, kMinProvAlignment);
  }

  void clearProvenance(IRBuilder<> &IRB, ProvenancePtr Dest, Value *Size,
                       AtomicOrdering Ordering = AtomicOrdering::NotAtomic) {
    auto Offset = ProvenanceOffset::alignUp(IRB, Size);
    clearProvenance(IRB, Dest, Offset, Ordering);
  }

  void clearProvenance(IRBuilder<> &IRB, ProvenancePtr Dest,
                       ProvenanceOffset Size,
                       AtomicOrdering Ordering = AtomicOrdering::NotAtomic) {
    const uint64_t SlotSize = kMinProvAlignment.value();
    // For large values, we call clear / memset,
    // depending on whether we need to update the
    // reference count of the destination.
    const uint64_t MaxInlineSlots = 4;

    if (auto *CI = dyn_cast<ConstantInt>(Size.Val)) {
      uint64_t Bytes = CI->getZExtValue();
      if (Bytes == 0)
        return;
      uint64_t NumSlots = Bytes / SlotSize;
      if (NumSlots <= MaxInlineSlots) {
        for (uint64_t I = 0; I < NumSlots; ++I) {
          ProvenanceOffset SlotOffset(BS.IntptrTy, I * SlotSize);
          ProvenancePtr SlotPtr = Dest.ptradd(IRB, SlotOffset);
          SlotPtr.store(BS, IRB, Provenance::omnivalid(BS), Ordering);
        }
        return;
      }
    }

    if (Dest.UpdateRefCt) {
      IRB.CreateCall(BS.BsanFuncShadowClearAligned,
                     {Dest.ShadowPtr, Dest.OriginPtr, Size.Val});

    } else {
      // We only need to clear tag values, since they gate the
      // validity of a provenance value.
      IRB.CreateMemSet(Dest.ShadowPtr,
                       ConstantInt::getNullValue(IRB.getInt8Ty()), Size.Val,
                       kMinProvAlignment);
    }
  }

  void handleCmpXchgOrRMW(Instruction &I, Align Alignment) {
    IRBuilder<> IRB(&I);
    Value *Addr = I.getOperand(0);
    Value *Val = I.getOperand(1);

    ProvenancePtr ShadowPtr =
        ProvenancePtr::getPtrToShadow(BS, IRB, Addr, Alignment);

    TypeSize StoreSize = BS.DL->getTypeStoreSize(Val->getType());
    Value *TotalSize = IRB.CreateTypeSize(BS.IntptrTy, StoreSize);

    // We clear the provenance of any pointer with an address that
    // falls into the range covered by the destination.
    Value *End = IRB.CreateAdd(ShadowPtr.Shift, TotalSize);
    ProvenanceOffset FullEnd = ProvenanceOffset::alignDown(IRB, End);
    clearProvenance(IRB, ShadowPtr, FullEnd);
    Value *EndRem = IRB.CreateAnd(End, kBorTagOffsetMask);
    if (!match(EndRem, m_Zero()))
      clearIfStartsBefore(IRB, ShadowPtr.ptradd(IRB, FullEnd), EndRem,
                          AtomicOrdering::NotAtomic);
  }

  void visitAtomicRMWInst(AtomicRMWInst &I) {
    handleCmpXchgOrRMW(I, I.getAlign());
    I.setOrdering(addReleaseOrdering(I.getOrdering()));
  }

  void visitAtomicCmpXchgInst(AtomicCmpXchgInst &I) {
    if (Plan.hasChecks(&I)) {
      NextNodeIRBuilder IRB(&I);
      Value *Success = IRB.CreateExtractValue(&I, 1);
      TypeSize StoreSize =
          BS.DL->getTypeStoreSize(I.getNewValOperand()->getType());
      Value *Size = IRB.CreateTypeSize(BS.IntptrTy, StoreSize);
      // The write check only applies when the exchange succeeds.
      if (CallInst *Check = insertWriteCheck(IRB, I.getPointerOperand(), Size))
        CmpXchgWriteChecks.push_back({Success, Check});
    }
    handleCmpXchgOrRMW(I, I.getAlign());
    I.setSuccessOrdering(addReleaseOrdering(I.getSuccessOrdering()));
  }

  void visitGetElementPtrInst(GetElementPtrInst &I) {
    ProvMap.forwardProvenance(&I, I.getPointerOperand());
  }

  void visitPtrToIntInst(PtrToIntInst &I) {
    if (auto Prov = getProvenance(I.getParent(), I.getPointerOperand())) {
      IRBuilder<> IRB(&I);
      IRB.CreateCall(BS.BsanFuncExposeProv, {Prov->Tag, Prov->Info});
    }
  }

  void visitIntToPtrInst(IntToPtrInst &I) {
    ProvMap.setProvenance(&I, Provenance::wildcard(BS));
  }

  void visitAddrSpaceCastInst(AddrSpaceCastInst &I) {
    // Address space casts do not affect provenance. As with GEPs, we
    // forward lazily rather than snapshotting -- see visitGetElementPtrInst.
    ProvMap.forwardProvenance(&I, I.getPointerOperand());
  }

  void visitBitCastInst(BitCastInst &I) {
    // Bitcasts propagate provenance, forwarded lazily -- see
    // visitGetElementPtrInst.
    // TODO: The arguments to a bitcast are never aggregates, but they can
    // be vectors, which we do not support yet.
    Value *Src = I.getOperand(0);
    if (Src->getType()->isPointerTy() && I.getType()->isPointerTy()) {
      ProvMap.forwardProvenance(&I, Src);
    }
  }

  // Computes the offset in terms of provenance components for an index into an
  // aggregate or array value. Used for implementing `extractvalue` and
  // `insertvalue`.
  std::pair<Type *, unsigned> getProvenanceOffset(IRBuilder<> &IRB, Type *Ty,
                                                  unsigned Idx) {
    if (auto *ST = dyn_cast<StructType>(Ty)) {
      unsigned Offset = 0;
      for (unsigned CurrIdx = 0; CurrIdx < Idx; ++CurrIdx) {
        Type *ElemType = ST->getElementType(CurrIdx);
        SmallVector<ProvenanceField> ProvDesc =
            BS.getProvenanceLayout(ElemType);
        Offset += ProvDesc.size();
      }
      return {ST->getElementType(Idx), Offset};
    }

    if (auto *AT = dyn_cast<ArrayType>(Ty)) {
      SmallVector<ProvenanceField> ProvDesc =
          BS.getProvenanceLayout(AT->getElementType());
      return {AT->getElementType(), ProvDesc.size() * Idx};
    }

    report_fatal_error("Cannot index into a non-struct or non-array type.");
  }

  void visitExtractValueInst(ExtractValueInst &EI) {
    IRBuilder<> IRB(&EI);
    Value *AggregateSrc = EI.getAggregateOperand();

    SmallVector<ProvenanceField> DestProvDesc =
        BS.getProvenanceLayout(EI.getType());

    Type *CurrType = AggregateSrc->getType();
    uint64_t StartIdx = 0;
    for (auto &Idx : EI.indices()) {
      unsigned IdxOffset = 0;
      std::tie(CurrType, IdxOffset) = getProvenanceOffset(IRB, CurrType, Idx);
      StartIdx += IdxOffset;
    }

    for (auto [Offset, Desc] : llvm::enumerate(DestProvDesc)) {
      if (auto Prov = getProvenance(IRB.GetInsertBlock(),
                                    {AggregateSrc, StartIdx + Offset})) {
        ProvMap.setProvenance({&EI, Offset}, *Prov);
      }
    }
  }

  void visitInsertValueInst(InsertValueInst &II) {
    IRBuilder<> IRB(&II);
    ProvMap.transfer(II.getAggregateOperand(), &II);
    Value *ToInsert = II.getInsertedValueOperand();
    SmallVector<ProvenanceField> SrcProvDesc =
        BS.getProvenanceLayout(ToInsert->getType());

    Type *CurrType = II.getType();
    uint64_t StartIdx = 0;
    for (auto &Idx : II.indices()) {
      unsigned IdxOffset = 0;
      std::tie(CurrType, IdxOffset) = getProvenanceOffset(IRB, CurrType, Idx);
      StartIdx += IdxOffset;
    }

    for (auto [Offset, Desc] : llvm::enumerate(SrcProvDesc)) {
      if (auto Prov = getProvenance(IRB.GetInsertBlock(), {ToInsert, Offset})) {
        ProvMap.setProvenance({&II, StartIdx + Offset}, *Prov);
      }
    }
  }

  void visitSelectInst(SelectInst &SI) {
    IRBuilder<> IRB(&SI);
    SmallVector<ProvenanceField> ProvDesc =
        BS.getProvenanceLayout(SI.getType());

    for (auto [Idx, Desc] : llvm::enumerate(ProvDesc)) {
      if (Desc.Elems.isVector()) {
        report_fatal_error("Vectors are not supported.");
      }
      BasicBlock *BB = SI.getParent();
      Provenance ProvL = assertProvenanceScalar(BB, {SI.getTrueValue(), Idx});
      Provenance ProvR = assertProvenanceScalar(BB, {SI.getFalseValue(), Idx});

      Value *Tag, *Info;
      if (ProvL != ProvR) {
        Tag = IRB.CreateSelect(SI.getCondition(), ProvL.Tag, ProvR.Tag);
        Info = IRB.CreateSelect(SI.getCondition(), ProvL.Info, ProvR.Info);
      } else {
        Tag = ProvL.Tag;
        Info = ProvL.Info;
      }
      ProvMap.setProvenance({&SI, Idx}, Provenance(Tag, Info));
    }
  }

  void popFrame(IRBuilder<> &IRB, Value *RetVal = nullptr) {
    if (ShadowStack.wasUsed()) {
      Value *NumStackAllocs = ShadowStack.getNumStackAllocSlots();
      Value *Start = ShadowStack.getStackPtr(Cycles, IRB, true);
      Value *NumProtectors = ShadowStack.countFnEntrySlots(IRB, Start);

      IRB.CreateCall(BS.BsanFuncPopFrame,
                     {Start, NumProtectors, NumStackAllocs});
    }

    if (RetVal) {
      SmallVector<Value *> ReturnProvPtrs;
      SmallVector<ProvenanceField> ProvDesc =
          BS.getProvenanceLayout(RetVal->getType());
      if (!ProvDesc.empty()) {
        Value *FrameTop = ShadowStack.getOrInitFrameHeaderTop(IRB);
        Value *ReturnBytes = ConstantInt::get(BS.IntptrTy, 0);
        for (const ProvenanceField &Desc : ProvDesc) {
          ReturnBytes =
              IRB.CreateAdd(ReturnBytes, getProvBytes(IRB, Desc.Elems));
          ReturnProvPtrs.push_back(ptrsub(IRB, FrameTop, ReturnBytes));
        }
        for (const auto &[Idx, Ptr] : llvm::enumerate(ReturnProvPtrs)) {
          auto MainPtr = ProvenancePtr::getPtr(BS, IRB, Ptr);
          Provenance Prov = assertProvenance(
              IRB.GetInsertBlock(), ProvDesc[Idx].Elems, {RetVal, Idx});
          MainPtr.store(BS, IRB, Prov);
        }
        IRB.CreateStore(ReturnProvPtrs.back(), BS.ProvStackTLS);
        return;
      }
    }

    if (auto FrameTop = ShadowStack.getFrameHeaderTop()) {
      IRB.CreateStore(FrameTop.value(), BS.ProvStackTLS);
    }
  }

  void visitReturnInst(ReturnInst &I) {
    // musttail calls pop the frame prior to the ret
    if (auto *CB = dyn_cast_or_null<CallBase>(I.getPrevNode()))
      if (CB->isMustTailCall())
        return;
    IRBuilder<> IRB(&I);
    popFrame(IRB, I.getReturnValue());
    if (GCEnterUninstFlag) {
      IRB.CreateCall(BS.BsanFuncExitGCUnsafe, {GCEnterUninstFlag});
    }
  }

  void visitResumeInst(ResumeInst &I) {
    IRBuilder<> IRB(&I);
    popFrame(IRB, I.getValue());
    if (GCEnterUninstFlag) {
      IRB.CreateCall(BS.BsanFuncExitGCUnsafe, {GCEnterUninstFlag});
    }
  }
};

// Our variadic handling is a direct port from
// MemorySanitizer. All architecture-specific
// decisions, and the overall design, is derived
// from MemorySanitizer. However, unlike MemorySanitizer,
// we always copy the "origin" values, because provenance
// is two words. See `VarArgAMD64Helper` for more documentation
// on the procedure used here. It is a much more representative
struct VarArgHelperBase : public VarArgHelper {
  Function &F;
  BorrowSanitizer &BS;
  BorrowSanitizerVisitor &BSV;
  SmallVector<CallInst *, 16> VAStartInstrumentationList;
  const unsigned VAListTagSize;

  VarArgHelperBase(Function &F, BorrowSanitizer &BS,
                   BorrowSanitizerVisitor &BSV, unsigned VAListTagSize)
      : F(F), BS(BS), BSV(BSV), VAListTagSize(VAListTagSize) {}

  /// Compute the shadow address for a given va_arg.
  ProvenancePtr getShadowPtrForVAArgument(IRBuilder<> &IRB,
                                          unsigned ArgOffset) {
    ProvenancePtr Base(BS.VAArgTagTLS, BS.VAArgInfoTLS, false);
    return Base.ptradd(IRB, ProvenanceOffset(BS.IntptrTy, ArgOffset));
  }

  void cleanUnusedTLS(IRBuilder<> &IRB, ProvenancePtr Ptr,
                      unsigned BaseOffset) {
    // The tails of `__bsan_va_arg_tls` is not large enough to fit full
    // value shadow, but it will be copied to backup anyway. Make it clean.
    if (BaseOffset >= kVarArgTLSSizeBytes)
      return;

    Value *TailSize = ConstantInt::getSigned(IRB.getInt32Ty(),
                                             kVarArgTLSSizeBytes - BaseOffset);

    // We can use memset here because we are clearing TLS. Any provenance
    // is rooted elsewhere on the shadow stack.
    IRB.CreateMemSet(Ptr.ShadowPtr, ConstantInt::getNullValue(IRB.getInt8Ty()),
                     TailSize, Align(8));
    IRB.CreateMemSet(Ptr.OriginPtr, ConstantInt::getNullValue(IRB.getInt8Ty()),
                     TailSize, Align(8));
  }

  void clearVAListTagForInst(IntrinsicInst &I) {
    IRBuilder<> IRB(&I);
    Value *VAListTag = I.getArgOperand(0);

    ProvenanceOffset Offset(BS.IntptrTy, VAListTagSize);
    ProvenancePtr Shadow = ProvenancePtr::getPtrToShadow(BS, IRB, VAListTag);
    // Here, we're clearing shadow, so we need to adjust reference counts.
    BSV.clearProvenance(IRB, Shadow, Offset, AtomicOrdering::NotAtomic);
  }

  void visitVAStartInst(VAStartInst &I) override {
    if (F.getCallingConv() == CallingConv::Win64)
      return;
    VAStartInstrumentationList.push_back(&I);
    clearVAListTagForInst(I);
  }

  void visitVACopyInst(VACopyInst &I) override {
    if (F.getCallingConv() == CallingConv::Win64)
      return;
    clearVAListTagForInst(I);
  }
};

struct VarArgAMD64Helper : public VarArgHelperBase {
  // An unfortunate workaround for asymmetric lowering of va_arg stuff.
  // See a comment in visitCallBase for more details.
  static const unsigned kAMD64GpEndOffset = 48; // AMD64 ABI Draft 0.99.6 p3.5.7
  static const unsigned kAMD64FpEndOffsetSSE = 176;
  // If SSE is disabled, fp_offset in va_list is zero.
  static const unsigned kAMD64FpEndOffsetNoSSE = kAMD64GpEndOffset;

  // On AMD64 platforms, variadic arguments are passed into two
  // regions of memory. The first region has a statically known size,
  // which is computed into `AMD64FpEndOffset` below. The second
  // region is adjacent, and holds any "overflow" beyond the static region.
  // It has a dynamic size.
  unsigned AMD64FpEndOffset;
  AllocaInst *VAArgTLSTagCopy = nullptr;
  AllocaInst *VAArgTLSInfoCopy = nullptr;
  Value *VAArgOverflowSize = nullptr;

  enum ArgKind { AK_GeneralPurpose, AK_FloatingPoint, AK_Memory };

  VarArgAMD64Helper(Function &F, BorrowSanitizer &BS,
                    BorrowSanitizerVisitor &BSV)
      : VarArgHelperBase(F, BS, BSV, /*VAListTagSize=*/24) {
    AMD64FpEndOffset = kAMD64FpEndOffsetSSE;
    for (const auto &Attr : F.getAttributes().getFnAttrs()) {
      if (Attr.isStringAttribute() &&
          (Attr.getKindAsString() == "target-features")) {
        if (Attr.getValueAsString().contains("-sse"))
          AMD64FpEndOffset = kAMD64FpEndOffsetNoSSE;
        break;
      }
    }
  }

  uint64_t getFixedRegionSize() override { return AMD64FpEndOffset; }

  ArgKind classifyArgument(Value *Arg) {
    // A very rough approximation of X86_64 argument classification rules.
    Type *T = Arg->getType();
    if (T->isX86_FP80Ty())
      return AK_Memory;
    if (T->isFPOrFPVectorTy())
      return AK_FloatingPoint;
    if (T->isIntegerTy() && T->getPrimitiveSizeInBits() <= 64)
      return AK_GeneralPurpose;
    if (T->isPointerTy())
      return AK_GeneralPurpose;
    return AK_Memory;
  }

  // For VarArg functions, store the argument shadow in an ABI-specific format
  // that corresponds to `va_list` layout.
  // We do this because Clang lowers `va_arg` in the frontend, and this pass
  // only sees the low level code that deals with `va_list` internals.
  void visitCallBase(CallBase &CB, IRBuilder<> &IRB) override {
    unsigned GpOffset = 0;
    unsigned FpOffset = kAMD64GpEndOffset;
    unsigned OverflowOffset = AMD64FpEndOffset;
    const DataLayout &DL = F.getDataLayout();

    // We preemptively clear the fixed section of the variadic array.
    // If there is any disagreement between this emulated instrumentation
    // and how values are copied in practice, then we want to have false
    // negatives, not false positives. Overflow is already cleared.
    IRB.CreateMemSet(BS.VAArgTagTLS, Constant::getNullValue(IRB.getInt8Ty()),
                     ConstantInt::get(IRB.getInt32Ty(), AMD64FpEndOffset),
                     kMinProvAlignment);

    for (const auto &[ArgNo, A] : llvm::enumerate(CB.args())) {
      bool IsFixed = ArgNo < CB.getFunctionType()->getNumParams();
      bool IsByVal = CB.paramHasAttr(ArgNo, Attribute::ByVal);
      if (IsByVal) {
        // ByVal arguments always go to the overflow area.
        // Fixed arguments passed through the overflow area will be
        // stepped over by `va_start`, so don't count them towards the offset.
        if (IsFixed)
          continue;
        assert(A->getType()->isPointerTy());
        Type *RealTy = CB.getParamByValType(ArgNo);
        uint64_t ArgSize = DL.getTypeAllocSize(RealTy);
        uint64_t AlignedSize = alignTo(ArgSize, 8);
        unsigned BaseOffset = OverflowOffset;
        ProvenancePtr DestPtr = getShadowPtrForVAArgument(IRB, OverflowOffset);
        OverflowOffset += AlignedSize;

        if (OverflowOffset > kVarArgTLSSizeBytes) {
          cleanUnusedTLS(IRB, DestPtr, BaseOffset);
          continue; // We have no space to copy shadow there.
        }

        ProvenancePtr SrcPtr =
            ProvenancePtr::getPtrToShadow(BS, IRB, A, kMinProvAlignment);

        // We are copying provenance into the variadic TLS array. Any provenance
        // value within a TLS array is rooted somewhere else on the shadow
        // stack, so we do not need to adjust reference counts.
        IRB.CreateMemCpy(DestPtr.ShadowPtr, kMinProvAlignment, SrcPtr.ShadowPtr,
                         kMinProvAlignment, ArgSize);
        IRB.CreateMemCpy(DestPtr.OriginPtr, kMinProvAlignment, SrcPtr.OriginPtr,
                         kMinProvAlignment, ArgSize);

      } else {
        ArgKind AK = classifyArgument(A);
        if (AK == AK_GeneralPurpose && GpOffset >= kAMD64GpEndOffset)
          AK = AK_Memory;
        if (AK == AK_FloatingPoint && FpOffset >= AMD64FpEndOffset)
          AK = AK_Memory;
        ProvenancePtr Ptr;
        unsigned Offset = 0;

        switch (AK) {
        case AK_GeneralPurpose:
          Offset = GpOffset;
          GpOffset += 8;
          assert(GpOffset <= kVarArgTLSSizeBytes);
          break;
        case AK_FloatingPoint:
          Offset = FpOffset;
          FpOffset += 16;
          assert(FpOffset <= kVarArgTLSSizeBytes);
          break;
        case AK_Memory:
          if (IsFixed)
            continue;

          uint64_t ArgSize = DL.getTypeAllocSize(A->getType());
          uint64_t AlignedSize = alignTo(ArgSize, kMinProvAlignment);
          unsigned BaseOffset = OverflowOffset;
          Offset = OverflowOffset;
          OverflowOffset += AlignedSize;
          if (OverflowOffset > kVarArgTLSSizeBytes) {
            Ptr = getShadowPtrForVAArgument(IRB, Offset);
            // We have no space to copy shadow there.
            cleanUnusedTLS(IRB, Ptr, BaseOffset);
            continue;
          }
        }
        if (IsFixed)
          continue;
        Ptr = getShadowPtrForVAArgument(IRB, Offset);
        BSV.copyProvenance(IRB, Ptr, A);
      }
    }
    Constant *OverflowSize =
        ConstantInt::get(IRB.getInt64Ty(), OverflowOffset - AMD64FpEndOffset);
    IRB.CreateStore(OverflowSize, BS.VAArgOverflowSizeTLS);
  }

  void finalizeInstrumentation() override {
    assert(!VAArgOverflowSize && !VAArgTLSTagCopy &&
           "finalizeInstrumentation called twice");
    if (!VAStartInstrumentationList.empty()) {
      // If there is a va_start in this function, then make a backup
      // copy of `va_arg_tls` within the function entry block.
      IRBuilder<> IRB(BSV.FnPrologueEnd);
      VAArgOverflowSize = IRB.CreateLoad(BS.IntptrTy, BS.VAArgOverflowSizeTLS);

      Value *CopySize = IRB.CreateAdd(
          ConstantInt::get(BS.IntptrTy, AMD64FpEndOffset), VAArgOverflowSize);

      VAArgTLSTagCopy = IRB.CreateAlloca(Type::getInt8Ty(*BS.C), CopySize);
      VAArgTLSTagCopy->setAlignment(kMinProvAlignment);

      VAArgTLSInfoCopy = IRB.CreateAlloca(Type::getInt8Ty(*BS.C), CopySize);
      VAArgTLSInfoCopy->setAlignment(kMinProvAlignment);

      Value *SrcSize = IRB.CreateBinaryIntrinsic(
          Intrinsic::umin, CopySize,
          ConstantInt::get(BS.IntptrTy, kVarArgTLSSizeBytes));

      // This is an exceedingly rare situation: we are copying shadow
      // values into main memory that isn't TLS. We do not need to increment
      // the reference counts of the provenance values that we are storing,
      // because they originate from anchored TLS. We can also skip decrementing
      // reference counts for the values being overwritten. This may leak
      // provenance, depending on how the stack is used in subsequent
      // instructions, but it is not necessary for soundness.
      IRB.CreateMemCpy(VAArgTLSTagCopy, kMinProvAlignment, BS.VAArgTagTLS,
                       kMinProvAlignment, SrcSize);
      IRB.CreateMemCpy(VAArgTLSInfoCopy, kMinProvAlignment, BS.VAArgInfoTLS,
                       kMinProvAlignment, SrcSize);
    }

    // Instrument `va_start`.
    // Copy `va_list` shadow from the backup copy of the TLS contents.
    for (CallInst *OrigInst : VAStartInstrumentationList) {
      NextNodeIRBuilder IRB(OrigInst);
      Value *VAListTag = OrigInst->getArgOperand(0);
      Value *RegSaveAreaPtrPtr =
          IRB.CreatePtrAdd(VAListTag, ConstantInt::get(BS.IntptrTy, 16));
      Value *RegSaveAreaPtr = IRB.CreateLoad(BS.PtrTy, RegSaveAreaPtrPtr);

      Value *RegSaveSize = ConstantInt::get(BS.IntptrTy, AMD64FpEndOffset);
      IRB.CreateCall(BS.BsanFuncShadowJoin, {RegSaveAreaPtr, VAArgTLSTagCopy,
                                             VAArgTLSInfoCopy, RegSaveSize});

      Value *OverflowArgAreaPtrPtr =
          IRB.CreatePtrAdd(VAListTag, ConstantInt::get(BS.IntptrTy, 8));
      Value *OverflowArgAreaPtr =
          IRB.CreateLoad(BS.PtrTy, OverflowArgAreaPtrPtr);

      Value *TagOverflowPtr = IRB.CreateConstGEP1_32(
          IRB.getInt8Ty(), VAArgTLSTagCopy, AMD64FpEndOffset);
      Value *InfoOverflowPtr = IRB.CreateConstGEP1_32(
          IRB.getInt8Ty(), VAArgTLSInfoCopy, AMD64FpEndOffset);

      IRB.CreateCall(BS.BsanFuncShadowJoin,
                     {OverflowArgAreaPtr, TagOverflowPtr, InfoOverflowPtr,
                      VAArgOverflowSize});
    }
  }
};

struct VarArgAArch64Helper : public VarArgHelperBase {
  static const unsigned kAArch64GrArgSize = 64;
  static const unsigned kAArch64VrArgSize = 128;

  static const unsigned kAArch64GrBegOffset = 0;
  static const unsigned kAArch64GrEndOffset = kAArch64GrArgSize;
  // Make VR space aligned to 16 bytes.
  static const unsigned kAArch64VrBegOffset = kAArch64GrEndOffset;
  static const unsigned kAArch64VrEndOffset =
      kAArch64VrBegOffset + kAArch64VrArgSize;
  static const unsigned kAArch64VAEndOffset = kAArch64VrEndOffset;

  AllocaInst *VAArgTLSTagCopy = nullptr;
  AllocaInst *VAArgTLSInfoCopy = nullptr;

  Value *VAArgOverflowSize = nullptr;

  enum ArgKind { AK_GeneralPurpose, AK_FloatingPoint, AK_Memory };

  VarArgAArch64Helper(Function &F, BorrowSanitizer &BS,
                      BorrowSanitizerVisitor &BSV)
      : VarArgHelperBase(F, BS, BSV, /*VAListTagSize=*/32) {}

  uint64_t getFixedRegionSize() override { return kAArch64VAEndOffset; }

  // A very rough approximation of aarch64 argument classification rules.
  std::pair<ArgKind, uint64_t> classifyArgument(Type *T) {
    if (T->isIntOrPtrTy() && T->getPrimitiveSizeInBits() <= 64)
      return {AK_GeneralPurpose, 1};
    if (T->isFloatingPointTy() && T->getPrimitiveSizeInBits() <= 128)
      return {AK_FloatingPoint, 1};

    if (T->isArrayTy()) {
      auto R = classifyArgument(T->getArrayElementType());
      R.second *= T->getArrayNumElements();
      return R;
    }

    if (const FixedVectorType *FV = dyn_cast<FixedVectorType>(T)) {
      auto R = classifyArgument(FV->getScalarType());
      R.second *= FV->getNumElements();
      return R;
    }

    return {AK_Memory, 0};
  }

  // Retrieve a va_list field of 'void*' size.
  Value *getVAField64(IRBuilder<> &IRB, Value *VAListTag, int Offset) {
    Value *SaveAreaPtrPtr =
        IRB.CreatePtrAdd(VAListTag, ConstantInt::get(BS.IntptrTy, Offset));
    return IRB.CreateLoad(Type::getInt64Ty(*BS.C), SaveAreaPtrPtr);
  }

  // Retrieve a va_list field of 'int' size.
  Value *getVAField32(IRBuilder<> &IRB, Value *VAListTag, int Offset) {
    Value *SaveAreaPtr =
        IRB.CreatePtrAdd(VAListTag, ConstantInt::get(BS.IntptrTy, Offset));
    Value *SaveArea32 = IRB.CreateLoad(IRB.getInt32Ty(), SaveAreaPtr);
    return IRB.CreateSExt(SaveArea32, BS.IntptrTy);
  }

  // The instrumentation stores the argument shadow in a non ABI-specific
  // format because it does not know which argument is named (since Clang,
  // like x86_64 case, lowers the va_args in the frontend and this pass only
  // sees the low level code that deals with va_list internals).
  // The first seven GR registers are saved in the first 56 bytes of the
  // va_arg tls array, followed by the first 8 FP/SIMD registers, and then
  // the remaining arguments.
  // Using constant offset within the va_arg TLS array allows fast copy
  // in the finalize instrumentation.
  void visitCallBase(CallBase &CB, IRBuilder<> &IRB) override {
    unsigned GrOffset = kAArch64GrBegOffset;
    unsigned VrOffset = kAArch64VrBegOffset;
    unsigned OverflowOffset = kAArch64VAEndOffset;

    IRB.CreateMemSet(BS.VAArgTagTLS, Constant::getNullValue(IRB.getInt8Ty()),
                     ConstantInt::get(IRB.getInt32Ty(), kAArch64VAEndOffset),
                     kMinProvAlignment);

    const DataLayout &DL = F.getDataLayout();
    for (const auto &[ArgNo, A] : llvm::enumerate(CB.args())) {
      bool IsFixed = ArgNo < CB.getFunctionType()->getNumParams();

      auto [AK, RegNum] = classifyArgument(A->getType());
      if (AK == AK_GeneralPurpose &&
          (GrOffset + RegNum * 8) > kAArch64GrEndOffset)
        AK = AK_Memory;
      if (AK == AK_FloatingPoint &&
          (VrOffset + RegNum * 16) > kAArch64VrEndOffset)
        AK = AK_Memory;

      unsigned Offset;
      switch (AK) {
      case AK_GeneralPurpose:
        Offset = GrOffset;
        GrOffset += 8 * RegNum;
        break;
      case AK_FloatingPoint:
        Offset = VrOffset;
        VrOffset += 16 * RegNum;
        break;
      case AK_Memory:
        // Don't count fixed arguments in the overflow area - va_start will
        // skip right over them.
        if (IsFixed)
          continue;
        uint64_t ArgSize = DL.getTypeAllocSize(A->getType());
        uint64_t AlignedSize = alignTo(ArgSize, 8);
        unsigned BaseOffset = OverflowOffset;
        Offset = BaseOffset;
        OverflowOffset += AlignedSize;
        if (OverflowOffset > kVarArgTLSSizeBytes) {
          auto Base = getShadowPtrForVAArgument(IRB, BaseOffset);
          // We have no space to copy shadow there.
          cleanUnusedTLS(IRB, Base, BaseOffset);
          continue;
        }
        break;
      }
      // Count Gp/Vr fixed arguments to their respective offsets, but don't
      // bother to actually store a shadow.
      if (IsFixed)
        continue;

      auto Ptr = getShadowPtrForVAArgument(IRB, Offset);
      BSV.copyProvenance(IRB, Ptr, A);
    }
    Constant *OverflowSize = ConstantInt::get(
        IRB.getInt64Ty(), OverflowOffset - kAArch64VAEndOffset);
    IRB.CreateStore(OverflowSize, BS.VAArgOverflowSizeTLS);
  }

  void finalizeInstrumentation() override {
    assert(!VAArgOverflowSize && !VAArgTLSInfoCopy &&
           "finalizeInstrumentation called twice");

    if (!VAStartInstrumentationList.empty()) {
      // If there is a va_start in this function, make a backup copy of
      // va_arg_tls somewhere in the function entry block.
      IRBuilder<> IRB(BSV.FnPrologueEnd);

      VAArgOverflowSize =
          IRB.CreateLoad(IRB.getInt64Ty(), BS.VAArgOverflowSizeTLS);

      Value *CopySize =
          IRB.CreateAdd(ConstantInt::get(BS.IntptrTy, kAArch64VAEndOffset),
                        VAArgOverflowSize);

      VAArgTLSTagCopy = IRB.CreateAlloca(Type::getInt8Ty(*BS.C), CopySize);
      VAArgTLSTagCopy->setAlignment(kMinProvAlignment);

      VAArgTLSInfoCopy = IRB.CreateAlloca(Type::getInt8Ty(*BS.C), CopySize);
      VAArgTLSInfoCopy->setAlignment(kMinProvAlignment);

      Value *SrcSize = IRB.CreateBinaryIntrinsic(
          Intrinsic::umin, CopySize,
          ConstantInt::get(BS.IntptrTy, kVarArgTLSSizeBytes));

      IRB.CreateMemCpy(VAArgTLSTagCopy, kMinProvAlignment, BS.VAArgTagTLS,
                       kMinProvAlignment, SrcSize);

      IRB.CreateMemCpy(VAArgTLSInfoCopy, kMinProvAlignment, BS.VAArgInfoTLS,
                       kMinProvAlignment, SrcSize);
    }

    Value *GrArgSize = ConstantInt::get(BS.IntptrTy, kAArch64GrArgSize);
    Value *VrArgSize = ConstantInt::get(BS.IntptrTy, kAArch64VrArgSize);

    // Instrument va_start, copy va_list shadow from the backup copy of
    // the TLS contents.
    for (CallInst *OrigInst : VAStartInstrumentationList) {
      NextNodeIRBuilder IRB(OrigInst);

      Value *VAListTag = OrigInst->getArgOperand(0);

      // The variadic ABI for AArch64 creates two areas to save the incoming
      // argument registers (one for 64-bit general register xn-x7 and another
      // for 128-bit FP/SIMD vn-v7).
      // We need then to propagate the shadow arguments on both regions
      // 'va::__gr_top + va::__gr_offs' and 'va::__vr_top + va::__vr_offs'.
      // The remaining arguments are saved on shadow for 'va::stack'.
      // One caveat is it requires only to propagate the non-named arguments,
      // however on the call site instrumentation 'all' the arguments are
      // saved. So to copy the shadow values from the va_arg TLS array
      // we need to adjust the offset for both GR and VR fields based on
      // the __{gr,vr}_offs value (since they are stores based on incoming
      // named arguments).
      Type *RegSaveAreaPtrTy = IRB.getPtrTy();

      // Read the stack pointer from the va_list.
      Value *StackSaveAreaPtr =
          IRB.CreateIntToPtr(getVAField64(IRB, VAListTag, 0), RegSaveAreaPtrTy);

      // Read both the __gr_top and __gr_off and add them up.
      Value *GrTopSaveAreaPtr = getVAField64(IRB, VAListTag, 8);
      Value *GrOffSaveArea = getVAField32(IRB, VAListTag, 24);

      Value *GrRegSaveAreaPtr = IRB.CreateIntToPtr(
          IRB.CreateAdd(GrTopSaveAreaPtr, GrOffSaveArea), RegSaveAreaPtrTy);

      // Read both the __vr_top and __vr_off and add them up.
      Value *VrTopSaveAreaPtr = getVAField64(IRB, VAListTag, 16);
      Value *VrOffSaveArea = getVAField32(IRB, VAListTag, 28);

      Value *VrRegSaveAreaPtr = IRB.CreateIntToPtr(
          IRB.CreateAdd(VrTopSaveAreaPtr, VrOffSaveArea), RegSaveAreaPtrTy);

      // It does not know how many named arguments is being used and, on the
      // callsite all the arguments were saved.  Since __gr_off is defined as
      // '0 - ((8 - named_gr) * 8)', the idea is to just propagate the variadic
      // argument by ignoring the bytes of shadow from named arguments.
      Value *GrRegSaveAreaShadowPtrOff =
          IRB.CreateAdd(GrArgSize, GrOffSaveArea);

      Value *GrSrcTagPtr =
          IRB.CreateInBoundsPtrAdd(VAArgTLSTagCopy, GrRegSaveAreaShadowPtrOff);
      Value *GrSrcInfoPtr =
          IRB.CreateInBoundsPtrAdd(VAArgTLSInfoCopy, GrRegSaveAreaShadowPtrOff);

      Value *GrCopySize = IRB.CreateSub(GrArgSize, GrRegSaveAreaShadowPtrOff);

      IRB.CreateCall(BS.BsanFuncShadowJoin,
                     {GrRegSaveAreaPtr, GrSrcTagPtr, GrSrcInfoPtr, GrCopySize});

      // Again, but for FP/SIMD values.
      Value *VrRegSaveAreaShadowPtrOff =
          IRB.CreateAdd(VrArgSize, VrOffSaveArea);

      Value *VrTagSrcPtr = IRB.CreateInBoundsPtrAdd(
          IRB.CreateInBoundsPtrAdd(VAArgTLSTagCopy,
                                   IRB.getInt32(kAArch64VrBegOffset)),
          VrRegSaveAreaShadowPtrOff);

      Value *VrInfoSrcPtr = IRB.CreateInBoundsPtrAdd(
          IRB.CreateInBoundsPtrAdd(VAArgTLSInfoCopy,
                                   IRB.getInt32(kAArch64VrBegOffset)),
          VrRegSaveAreaShadowPtrOff);

      Value *VrCopySize = IRB.CreateSub(VrArgSize, VrRegSaveAreaShadowPtrOff);

      IRB.CreateCall(BS.BsanFuncShadowJoin,
                     {VrRegSaveAreaPtr, VrTagSrcPtr, VrInfoSrcPtr, VrCopySize});

      Value *StackTagSrcPtr = IRB.CreateInBoundsPtrAdd(
          VAArgTLSTagCopy, IRB.getInt32(kAArch64VAEndOffset));

      Value *StackInfoSrcPtr = IRB.CreateInBoundsPtrAdd(
          VAArgTLSInfoCopy, IRB.getInt32(kAArch64VAEndOffset));

      IRB.CreateCall(BS.BsanFuncShadowJoin,
                     {StackSaveAreaPtr, StackTagSrcPtr, StackInfoSrcPtr,
                      VAArgOverflowSize});
    }
  }
};

/// A no-op implementation of VarArgHelper.
struct VarArgNoOpHelper : public VarArgHelper {
  VarArgNoOpHelper(Function &F, BorrowSanitizer &BS,
                   BorrowSanitizerVisitor &BSV) {}

  void visitCallBase(CallBase &CB, IRBuilder<> &IRB) override {}

  void visitVAStartInst(VAStartInst &I) override {}

  void visitVACopyInst(VACopyInst &I) override {}

  void finalizeInstrumentation() override {}

  uint64_t getFixedRegionSize() override { return 0; }
};

} // end anonymous namespace

static VarArgHelper *createVarArgHelper(Function &Func, BorrowSanitizer &BS,
                                        BorrowSanitizerVisitor &BSV) {

  if (ClInstrumentVariadics) {
    // VarArg handling is only implemented on AMD64 and aarch64.
    Triple TargetTriple(Func.getParent()->getTargetTriple());

    if (TargetTriple.getArch() == Triple::x86_64)
      return new VarArgAMD64Helper(Func, BS, BSV);

    if (TargetTriple.isAArch64())
      return new VarArgAArch64Helper(Func, BS, BSV);
  }
  return new VarArgNoOpHelper(Func, BS, BSV);
}

bool BorrowSanitizer::instrumentFunction(Function &F,
                                         FunctionAnalysisManager &FAM,
                                         const StackSafetyGlobalInfo &SSGI) {
  if (&F == SafepointPollFn) {
    return false;
  }

  if (F.empty()) {
    return false;
  }

  if (F.getLinkage() == GlobalValue::AvailableExternallyLinkage) {
    return false;
  }

  if (F.getName().starts_with(BSAN_PREFIX)) {
    return false;
  }

  if (F.getName().starts_with(RUST_FN("retag"))) {
    return false;
  }

  if (F.isPresplitCoroutine()) {
    return false;
  }

  if (F.hasFnAttribute(Attribute::DisableSanitizerInstrumentation)) {
    return false;
  }

  // A naked function's body reads its arguments from registers and the stack
  // directly, so any call that we insert would clobber them.
  if (F.hasFnAttribute(Attribute::Naked)) {
    return false;
  }

  const TargetLibraryInfo &TLI = FAM.getResult<TargetLibraryAnalysis>(F);
  initializeCallbacks(*F.getParent(), TLI);

  // Do this early, to avoid invalidating analysis results.
  placeSafepoints(F, FAM);

  DominatorTree &DT = FAM.getResult<DominatorTreeAnalysis>(F);

  BorrowSanitizerVisitor Visitor(F, *this, TLI, DT, SSGI);

  AttributeMask B;
  B.addAttribute(Attribute::Memory).addAttribute(Attribute::Speculatable);
  F.removeFnAttrs(B);

  Visitor.run();

  F.addFnAttr(Attribute::DisableSanitizerInstrumentation);
  return true;
}

void BorrowSanitizer::enableSafepoints(Module &M) {
  assert(BsanFuncSafepointPoll && GCTrigger);
  SafepointPollFn =
      Function::Create(FunctionType::get(Type::getVoidTy(*C), false),
                       GlobalValue::InternalLinkage, kSafepointPollName, M);
  SafepointPollFn->addFnAttr(Attribute::NoUnwind);

  BasicBlock *Entry = BasicBlock::Create(*C, "entry", SafepointPollFn);
  BasicBlock *Slow = BasicBlock::Create(*C, "slow", SafepointPollFn);
  BasicBlock *Exit = BasicBlock::Create(*C, "exit", SafepointPollFn);
  IRBuilder<> IRB(Entry);
  // Load the global "gc trigger" flag. If true, then another thread has
  // requested for the GC to run, so we need to halt until it completes.

  // We use a monotonic load. We need there to be some global consistent
  // order of operations, but we do not need anything stronger. This is
  // not used for synchronizing the state of each thread, so it's fine if
  // we see a stale value. We'll reach it on the next safepoint.
  LoadInst *Pending =
      IRB.CreateAlignedLoad(IRB.getInt32Ty(), GCTrigger, Align(4));
  Pending->setAtomic(AtomicOrdering::Monotonic);

  // Check if the value is equal to one, which indicates that we
  // should try to poll
  Value *IsPending = IRB.CreateICmpNE(Pending, IRB.getInt32(0));
  // The true path, where the GC is enabled, is unlikely.
  auto *Unlikely = MDBuilder(*C).createUnlikelyBranchWeights();
  IRB.CreateCondBr(IsPending, Slow, Exit, Unlikely);

  IRB.SetInsertPoint(Slow);
  CallInst *SlowCall = IRB.CreateCall(BsanFuncSafepointPoll, {});

  // The poll is inlined into instrumented functions, so we need to
  // prevent the visitor from instrumenting it.
  MDNode *NoSanitize = MDNode::get(*C, {});
  Pending->setMetadata(LLVMContext::MD_nosanitize, NoSanitize);
  SlowCall->setMetadata(LLVMContext::MD_nosanitize, NoSanitize);
  IRB.CreateBr(Exit);
  IRB.SetInsertPoint(Exit);
  IRB.CreateRetVoid();
}

void BorrowSanitizer::disableSafepoints(Module &M) {
  if (SafepointPollFn) {
    SafepointPollFn->eraseFromParent();
    SafepointPollFn = nullptr;
  }
}

void BorrowSanitizer::placeSafepoints(Function &F,
                                      FunctionAnalysisManager &FAM) {
  assert(SafepointPollFn && "`enableSafepoints` has not been called");
  assert(!F.hasGC() && "function already has a GC strategy");
  F.setGC(kSafepointGCName);
  PreservedAnalyses PA = PlaceSafepointsPass().run(F, FAM);
  F.clearGC();
  FAM.invalidate(F, PA);
}