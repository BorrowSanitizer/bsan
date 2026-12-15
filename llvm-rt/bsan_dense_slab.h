//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef BSAN_DENSE_ALLOC_H
#define BSAN_DENSE_ALLOC_H

// This is a port of TSAN's DenseSlabAlloc. Hands out
// 256-byte blocks of memory from a fixed, 1 TB region. Blocks are
// allocated from segments that partition the region, such that each
// block can be identified by a unique 32 bit ID.
#include "bsan_platform.h"
#include "sanitizer_common/sanitizer_common.h"

using namespace __sanitizer;

// We slab-allocate blocks of 256 bytes within a dedicated 1 TB
// memory region. This allows up to 2^32 allocation metadata
// objects to be allocated at once.
static constexpr uptr kBlockSize = 256;

// A block is an opaque array of bytes.
typedef u8 Block[kBlockSize];

namespace __borsan {

// Every platform needs to reserve a 1 TB region for allocating
// the maximum 2^32 unique blocks.
const uptr kMetadataSpaceSize = 0x10000000000ULL; // 1T.

template <uptr kRegionStart> class DenseSlabAlloc {
public:
  // The block size needs to be a power of two, so that we can
  // efficiently convert an index into a pointer to its block
  // using an add + shift.
  static constexpr uptr kBlockShift = __builtin_ctzll(kBlockSize);
  static_assert((kBlockSize & (kBlockSize - 1)) == 0,
                "kBlockSizeBytes must be a power-of-two");

  // Threads allocate 1 MB "segments" of blocks.
  static constexpr uptr kSegmentSize = 1 * 1024 * 1024;
  static constexpr uptr kBlocksPerSegment = kSegmentSize / kBlockSize;
  static_assert((kSegmentSize % kBlockSize) == 0,
                "a segment must be large enough to contain at least one block");

  static constexpr uptr kNumSegments = kMetadataSpaceSize / kSegmentSize;
  static_assert((kRegionStart & (kSegmentSize - 1)) == 0,
                "the region must be segment-aligned");

  class BlockIndex {
  public:
    constexpr BlockIndex() : idx_(0) {}
    constexpr explicit BlockIndex(u32 idx) : idx_(idx) {}

    static BlockIndex MapInv(Block *block) {
      uptr addr = reinterpret_cast<uptr>(block);
      return BlockIndex(static_cast<u32>((addr - kRegionStart) >> kBlockShift));
    }

    Block *block() const {
      uptr addr = kRegionStart + (static_cast<uptr>(idx_) << kBlockShift);
      return reinterpret_cast<Block *>(addr);
    }

    constexpr operator u32() const { return idx_; }
    constexpr bool operator==(BlockIndex o) const { return idx_ == o.idx_; }
    constexpr bool operator!=(BlockIndex o) const { return idx_ != o.idx_; }

  private:
    u32 idx_;
  };

  // A thread-local cache of free blocks.
  class DenseSlabAllocCache {
    static constexpr uptr kSize = 128;
    uptr pos_ = 0;
    BlockIndex cache_[kSize];
    // Each cache owns a "segment" of memory,
    // which is an array of blocks. If the
    // cache is empty, then we refill it by
    // bump-allocating through the segment.
    uptr cursor_ = 0;
    uptr end_ = 0;
    friend class DenseSlabAlloc;

  public:
    constexpr DenseSlabAllocCache() : pos_(0), cache_(), cursor_(0), end_(0) {}
  };

  typedef DenseSlabAllocCache Cache;

  DenseSlabAlloc(LinkerInitialized, const char *name) : name_(name) {}
  explicit DenseSlabAlloc(const char *name) : name_(name) {
    atomic_store(&block_freelist_, 0, memory_order_relaxed);
    atomic_store(&seg_freelist_, 0, memory_order_relaxed);
    atomic_store(&fillpos_, 0, memory_order_relaxed);
  }
  ~DenseSlabAlloc() {}

  BlockIndex Alloc(Cache *c) {
    if (c->pos_ == 0)
      Refill(c);
    return c->cache_[--c->pos_];
  }

  void Free(Cache *c, BlockIndex idx) {
    if (!idx)
      return;
    if (c->pos_ == Cache::kSize)
      Drain(c);
    c->cache_[c->pos_++] = idx;
  }

  void FlushCache(Cache *c) {
    // Remove all blocks from the cache
    while (c->pos_)
      Drain(c);
    // If the segment still has free space,
    // then push the segment to the free list.
    DrainSegment(c);
  }

private:
  // The freelist is organized as a lock-free stack of batches of nodes.
  // The stack itself uses Block::next links, while the batch within each
  // stack node uses Block::batch links.
  // Low 32-bits of block_freelist_ is the node index, top 32-bits is
  // ABA-counter.
  atomic_uint64_t block_freelist_;
  atomic_uint64_t seg_freelist_;
  atomic_uintptr_t fillpos_;
  const char *const name_;

  struct FreeBlock {
    BlockIndex next;
    BlockIndex batch;
  };

  struct FreeSegment {
    BlockIndex next;
  };

  static_assert(kBlockSize >= sizeof(FreeBlock),
                "a block must have room for the freelist links");
  static_assert(kBlockSize >= sizeof(FreeSegment),
                "a block must have room for the freelist links");

  static FreeBlock *MapBlock(BlockIndex idx) {
    return reinterpret_cast<FreeBlock *>(idx.block());
  }

  static FreeSegment *MapSegment(BlockIndex idx) {
    return reinterpret_cast<FreeSegment *>(idx.block());
  }

  static constexpr u64 kCounterInc = 1ull << 32;
  static constexpr u64 kCounterMask = ~(kCounterInc - 1);

  // Unchanged from TSAN.
  NOINLINE void Refill(Cache *c) {
    // Pop 1 batch of nodes from the freelist.
    BlockIndex idx;
    u64 xchg;
    u64 cmp = atomic_load(&block_freelist_, memory_order_acquire);
    do {
      idx = static_cast<BlockIndex>(cmp);
      if (!idx)
        return RefillSegment(c);
      FreeBlock *ptr = MapBlock(idx);
      xchg = ptr->next | (cmp & kCounterMask);
    } while (!atomic_compare_exchange_weak(&block_freelist_, &cmp, xchg,
                                           memory_order_acq_rel));
    // Unpack it into c->cache.
    while (idx) {
      c->cache_[c->pos_++] = idx;
      idx = MapBlock(idx)->batch;
    }
  }

  // Unchanged from TSAN.
  NOINLINE void Drain(Cache *c) {
    // Build a batch of at most Cache::kSize / 2 nodes linked by Block::batch.
    BlockIndex head_idx(0);
    for (uptr i = 0; i < Cache::kSize / 2 && c->pos_; i++) {
      BlockIndex idx = c->cache_[--c->pos_];
      FreeBlock *ptr = MapBlock(idx);
      ptr->batch = head_idx;
      head_idx = idx;
    }
    // Push it onto the freelist stack.
    FreeBlock *head = MapBlock(head_idx);
    u64 xchg;
    u64 cmp = atomic_load(&block_freelist_, memory_order_acquire);
    do {
      head->next = static_cast<BlockIndex>(cmp);
      xchg = head_idx | ((cmp & kCounterMask) + kCounterInc);
    } while (!atomic_compare_exchange_weak(&block_freelist_, &cmp, xchg,
                                           memory_order_acq_rel));
  }

  NOINLINE void DrainSegment(Cache *c) {
    bool has_remaining = c->cursor_ != c->end_;
    auto head_idx = static_cast<BlockIndex>(c->cursor_);
    c->cursor_ = 0;
    c->end_ = 0;
    if (has_remaining) {
      FreeSegment *head = MapSegment(head_idx);
      u64 xchg;
      u64 cmp = atomic_load(&seg_freelist_, memory_order_acquire);
      do {
        head->next = static_cast<BlockIndex>(cmp);
        xchg = head_idx | ((cmp & kCounterMask) + kCounterInc);
      } while (!atomic_compare_exchange_weak(&seg_freelist_, &cmp, xchg,
                                             memory_order_acq_rel));
    }
  }

  NOINLINE void RefillSegment(Cache *c) {
    if (c->cursor_ == c->end_) {
      // Pop 1 segment from the freelist.
      BlockIndex idx;
      u64 xchg;
      u64 cmp = atomic_load(&seg_freelist_, memory_order_acquire);
      do {
        idx = static_cast<BlockIndex>(cmp);
        if (!idx) {
          // The segment free list is empty.
          AllocSegment(c);
          break;
        }
        FreeSegment *ptr = MapSegment(idx);
        xchg = ptr->next | (cmp & kCounterMask);
      } while (!atomic_compare_exchange_weak(&seg_freelist_, &cmp, xchg,
                                             memory_order_acq_rel));
      // We popped a segment from the free list.
      if (idx) {
        c->cursor_ = idx;
        c->end_ = RoundDownTo(idx + kBlocksPerSegment, kBlocksPerSegment);
      }
    }
    // Fill the cache with as many free blocks as possible.
    uptr rem = c->end_ - c->cursor_;
    uptr batch = Min(Cache::kSize, rem);
    for (uptr i = 0; i < batch; i++)
      c->cache_[c->pos_++] = static_cast<BlockIndex>(c->cursor_++);
  }

  NOINLINE void AllocSegment(Cache *c) {
    // Allocate a new segment. We treat the "fillpos_", which is the
    // index of the next free segment, as global atomic counter. All
    // we need is a relaxed ordering to ensure that each thread will
    // receive a unique index.
    uptr seg = atomic_fetch_add(&fillpos_, 1, memory_order_relaxed);
    if (UNLIKELY(seg >= kNumSegments)) {
      Printf("BorrowSanitizer: %s overflow (%zu segments of %zu bytes). "
             "Dying.\n",
             name_, kNumSegments, kSegmentSize);
      Die();
    }
    VPrintf(3, "BorrowSanitizer: growing %s: segment %zu out of %zu\n", name_,
            seg, kNumSegments);
    c->cursor_ = seg * kBlocksPerSegment;
    c->end_ = c->cursor_ + kBlocksPerSegment;
    if (UNLIKELY(c->cursor_ == 0))
      c->cursor_ = 1;
  }
};

} // namespace __borsan
#endif
