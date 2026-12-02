//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef BSAN_SHADOW_H
#define BSAN_SHADOW_H
#include "sanitizer_common/sanitizer_internal_defs.h"

using namespace __sanitizer;

struct Provenance;
static constexpr uptr kMinProvAlignment = 8;

// We slab-allocate blocks of 256 bytes within a dedicated 1 TB
// memory region. This allows up to 2^32 allocation metadata
// objects to be allocated at once.
static constexpr uptr kBlockSize = 256;

typedef u8 Block[kBlockSize];

// Blocks are identified by 32-bit indices.
typedef u32 BlockIndex;

typedef uptr BorTag;

// Borrow tags are assigned in multiples of `kBorTagStride`. The low 3 bits of a
// tag stored in shadow memory hold the byte offset [0, 7] of the pointer within
// its 8-byte provenance slot. These bits are never set outside of shadow
// memory.
static constexpr BorTag kBorTagStride = (BorTag)1 << 3;
static constexpr BorTag kBorTagOffsetMask = kBorTagStride - 1;

static_assert(kBorTagStride == kMinProvAlignment,
              "tag offset bits must cover every byte of a provenance slot");

// Reserved tag values.
static constexpr BorTag kOmnivalidTag = 0 * kBorTagStride;
static constexpr BorTag kInvalidTag = 1 * kBorTagStride;
static constexpr BorTag kWildcardTag = 2 * kBorTagStride;
static constexpr BorTag kFirstConcreteTag = 3 * kBorTagStride;

#define CONCRETE(tag) ((tag) > kWildcardTag)
#define STRIP_TAG_OFFSET(tag) ((tag) & ~kBorTagOffsetMask)

struct MappingDesc {
  uptr start;
  uptr end;
  enum Type {
    INVALID = 1,
    ALLOCATOR = 2,
    APP = 4,
    SHADOW = 8,
    ORIGIN = 16,
    METADATA = 32,
  } type;
  const char *name;
};

const uptr kMetadataSpaceSize = 0x10000000000ULL; // 1T.

#if SANITIZER_LINUX && defined(__aarch64__)
// The mapping assumes 48-bit VMA. AArch64 maps:
// - 0x0000000000000-0x0100000000000: 39/42/48-bits program own segments
// - 0x0a00000000000-0x0b00000000000: 48-bits PIE program segments
//   Ideally, this would extend to 0x0c00000000000 (2^45 bytes - the
//   maximum ASLR region for 48-bit VMA) but it is too hard to fit in
//   the larger app/shadow/origin regions.
// - 0x0e00000000000-0x1000000000000: 48-bits libraries segments
const MappingDesc kMemoryLayout[] = {
    {0X0000000000000, 0X0100000000000, MappingDesc::APP, "app-10-13"},
    {0X0100000000000, 0X0200000000000, MappingDesc::SHADOW, "shadow-14"},
    {0X0200000000000, 0X0210000000000, MappingDesc::METADATA, "metadata"},
    {0X0210000000000, 0X0300000000000, MappingDesc::INVALID, "invalid"},
    {0X0300000000000, 0X0400000000000, MappingDesc::ORIGIN, "origin-14"},
    {0X0400000000000, 0X0600000000000, MappingDesc::SHADOW, "shadow-15"},
    {0X0600000000000, 0X0800000000000, MappingDesc::ORIGIN, "origin-15"},
    {0X0800000000000, 0X0A00000000000, MappingDesc::INVALID, "invalid"},
    {0X0A00000000000, 0X0B00000000000, MappingDesc::APP, "app-14"},
    {0X0B00000000000, 0X0C00000000000, MappingDesc::SHADOW, "shadow-10-13"},
    {0X0C00000000000, 0X0D00000000000, MappingDesc::INVALID, "invalid"},
    {0X0D00000000000, 0X0E00000000000, MappingDesc::ORIGIN, "origin-10-13"},
    {0x0E00000000000, 0x0E40000000000, MappingDesc::ALLOCATOR, "allocator"},
    {0X0E40000000000, 0X1000000000000, MappingDesc::APP, "app-15"},
};
#define MEM_TO_SHADOW(mem) ((uptr)mem ^ 0xB00000000000ULL)
#define SHADOW_TO_ORIGIN(shadow) (((uptr)(shadow)) + 0x200000000000ULL)

const uptr kAllocatorSpace = 0xE00000000000ULL;
const uptr kAllocatorSpaceSize = 0x40000000000ULL; // 4T.

const uptr kMetadataSpace = 0X0200000000000ULL;

#elif (SANITIZER_LINUX && defined(__x86_64__))
// All of the following configurations are supported.
// ASLR disabled: main executable and DSOs at 0x555550000000
// PIE and ASLR: main executable and DSOs at 0x7f0000000000
// non-PIE: main executable below 0x100000000, DSOs at 0x7f0000000000
// Heap at 0x700000000000.
const MappingDesc kMemoryLayout[] = {
    {0x000000000000ULL, 0x010000000000ULL, MappingDesc::APP, "app-1"},
    {0x010000000000ULL, 0x100000000000ULL, MappingDesc::SHADOW, "shadow-2"},
    {0x100000000000ULL, 0x110000000000ULL, MappingDesc::INVALID, "invalid"},
    {0x110000000000ULL, 0x200000000000ULL, MappingDesc::ORIGIN, "origin-2"},
    {0x200000000000ULL, 0x300000000000ULL, MappingDesc::SHADOW, "shadow-3"},
    {0x300000000000ULL, 0x400000000000ULL, MappingDesc::ORIGIN, "origin-3"},
    {0x400000000000ULL, 0x500000000000ULL, MappingDesc::INVALID, "invalid"},
    {0x500000000000ULL, 0x510000000000ULL, MappingDesc::SHADOW, "shadow-1"},
    {0x510000000000ULL, 0x600000000000ULL, MappingDesc::APP, "app-2"},
    {0x600000000000ULL, 0x610000000000ULL, MappingDesc::ORIGIN, "origin-1"},
    {0x610000000000ULL, 0x620000000000ULL, MappingDesc::METADATA, "metadata"},
    {0x620000000000ULL, 0x700000000000ULL, MappingDesc::INVALID, "invalid"},
    {0x700000000000ULL, 0x740000000000ULL, MappingDesc::ALLOCATOR, "allocator"},
    {0x740000000000ULL, 0x800000000000ULL, MappingDesc::APP, "app-3"}};

#define MEM_TO_SHADOW(mem) (((uptr)(mem)) ^ 0x500000000000ULL)
#define SHADOW_TO_ORIGIN(mem) (((uptr)(mem)) + 0x100000000000ULL)

const uptr kAllocatorSpace = 0x700000000000ULL;
const uptr kAllocatorSpaceSize = 0x40000000000ULL; // 4T.

const uptr kMetadataSpace = 0x610000000000ULL;
#else
#error "BorrowSanitizer: unsupported platform."
#endif

const uptr kMemoryLayoutSize = sizeof(kMemoryLayout) / sizeof(kMemoryLayout[0]);

#define MEM_TO_ORIGIN(mem) (SHADOW_TO_ORIGIN(MEM_TO_SHADOW((mem))))
#define SHADOW_TO_MEM(shadow) MEM_TO_SHADOW(shadow)

#ifndef __clang__
__attribute__((optimize("unroll-loops")))
#endif
inline bool addr_is_type(uptr addr, int mapping_types) {
// It is critical for performance that this loop is unrolled (because then it is
// simplified into just a few constant comparisons).
#ifdef __clang__
#pragma unroll
#endif
  for (unsigned i = 0; i < kMemoryLayoutSize; ++i)
    if ((kMemoryLayout[i].type & mapping_types) &&
        addr >= kMemoryLayout[i].start && addr < kMemoryLayout[i].end)
      return true;
  return false;
}

#define MEM_IS_APP(mem)                                                        \
  (addr_is_type((uptr)(mem), MappingDesc::APP | MappingDesc::ALLOCATOR))
#define MEM_IS_SHADOW(mem) addr_is_type((uptr)(mem), MappingDesc::SHADOW)
#define MEM_IS_ORIGIN(mem) addr_is_type((uptr)(mem), MappingDesc::ORIGIN)

namespace __bsan {

// A range of shadow memory.
struct ShadowRange {
  ShadowRange(uptr begin, uptr end) {
    begin &= ~(kMinProvAlignment - 1);
    end &= ~(kMinProvAlignment - 1);
    tags = (BorTag *)MEM_TO_SHADOW(begin);
    blocks = (Block **)MEM_TO_ORIGIN(begin);
    size = begin < end ? (end - begin) / kMinProvAlignment : 0;
  }
  BorTag *tags;
  Block **blocks;
  uptr size;
};

bool InitShadowWithReExec();
void JoinShadow(void *dest, const void *src_shadow, const void *src_origin,
                uptr size);

void TransferShadow(void *dest, const void *src, uptr size);
void ClearShadow(void *dest, uptr size);
void ClearShadowAligned(uptr shadow_start, uptr origin_start,
                        uptr size_aligned);
void WriteShadow(void *dest, Provenance prov);
// Zeroes the shadow of the application range [begin, end) without adjusting
// reference counts. Whole pages are returned to the OS, so the cost is
// proportional to the amount of shadow that was actually written to, and
// not to the size of the range.
void ReleaseShadow(uptr begin, uptr end);
} // namespace __bsan

#endif