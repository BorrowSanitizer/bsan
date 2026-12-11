//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef BSAN_SHADOW_H
#define BSAN_SHADOW_H

#include "bsan.h"
#include "bsan_dense_slab.h"
#include "bsan_interface_internal.h"
#include "bsan_platform.h"
#include "sanitizer_common/sanitizer_internal_defs.h"

using __sanitizer::uptr;

namespace __bsan {

struct ProvenanceSlot {
  static ProvenanceSlot FromAligned(uptr addr) {
    return ProvenanceSlot(addr, (BorTag *)MEM_TO_SHADOW(addr),
                          (Block **)MEM_TO_ORIGIN(addr));
  }
  static ProvenanceSlot FromUnaligned(uptr addr) {
    return FromAligned(RM_SHIFT(addr));
  }

  // If this slot holds a pointer with concrete provenance.
  bool ContainsPointer() const { return RM_SHIFT(raw_tag()) != kOmnivalidTag; }

  // If this slot holds a pointer with concrete provenance that
  // falls within the range [lo, hi) in main memory.
  uptr ContainsPointerWithin(uptr lo, uptr hi) {
    if (!ContainsPointer())
      return 0;
    uptr start = addr_ + shift();
    return start >= lo && start < hi ? start : 0;
  }

  // The provenance of the pointer stored in this slot.
  Provenance Load() { return Provenance(RM_SHIFT(*tag_addr_), *block_addr_); }

  // Clears provenance from this slot.
  void Clear() { Store(Provenance::omnivalid(), 0); }

  // Stores provenance into this slot, marking it with the specified "shift"
  // between the location of the pointer's address in main memory.
  void Store(Provenance prov, uptr shift) {
    StoreRaw(prov.tag() | shift, prov.block());
  }

  // Stores a tag that already carries its shift, such as one copied
  // directly from shadow memory. The new value's reference count is
  // incremented before the old one's is decremented, in case they refer to
  // the same allocation.
  void StoreRaw(BorTag tag, Block *block) {
    BorTag old_tag = raw_tag();
    if (tag != 0)
      __bsan_rc_inc(tag, block, tag_addr_);
    if (old_tag != 0)
      __bsan_rc_dec(old_tag, *block_addr_, tag_addr_);
    *tag_addr_ = tag;
    if (tag != 0)
      *block_addr_ = block;
  }

  // The application address where this slot begins.
  uptr addr() const { return addr_; }

  // The offset within this slot where its pointer begins.
  uptr shift() const { return SHIFT_OF(*tag_addr_); }

  // The tag stored in this slot, including its shift.
  BorTag raw_tag() const { return *tag_addr_; }

  BorTag *tag_addr() const { return tag_addr_; }
  Block **block_addr() const { return block_addr_; }

private:
  friend struct ShadowRange;
  ProvenanceSlot(uptr addr, BorTag *tag_addr, Block **block_addr)
      : addr_(addr), tag_addr_(tag_addr), block_addr_(block_addr) {}
  uptr addr_;
  BorTag *tag_addr_;
  Block **block_addr_;
};

// A range of shadow memory.
struct ShadowRange {
  using Item = ProvenanceSlot;

  class Iterator {
  public:
    Item operator*() const {
      return ProvenanceSlot(begin_ + cursor_ * kMinProvAlignment,
                            &tag_start_[cursor_], &block_start_[cursor_]);
    }

    Iterator &operator++() {
      cursor_ += step_;
      return *this;
    }

    bool operator==(const Iterator &other) const {
      return tag_start_ == other.tag_start_ && cursor_ == other.cursor_;
    }

    bool operator!=(const Iterator &other) const { return !(*this == other); }

  private:
    friend struct ShadowRange;
    // `step` is added to the cursor on each increment: 1 to move forward,
    // or -1 (wrapping) to move backward.
    Iterator(uptr begin, uptr cursor, uptr step)
        : begin_(begin), tag_start_((BorTag *)MEM_TO_SHADOW(begin)),
          block_start_((Block **)MEM_TO_ORIGIN(begin)), cursor_(cursor),
          step_(step) {}

    uptr begin_;
    BorTag *tag_start_;
    Block **block_start_;
    uptr cursor_;
    uptr step_;
  };

  static ShadowRange Between(uptr begin, uptr end) {
    end = RoundUpTo(kMinProvAlignment);
    return ShadowRange(begin, begin < end ? end - begin : 0);
  }

  // Every slot that overlaps the application range [start, start + size).
  ShadowRange(uptr start, uptr size) {
    begin_ = RM_SHIFT(start);
    if (size == 0) {
      end_ = begin_;
      size_ = 0;
      return;
    }
    end_ = RoundUpTo(start + size, kMinProvAlignment);
    size_ = (end_ - begin_) / kMinProvAlignment;
  }

  // Visits the range in reverse order.
  ShadowRange Reversed() const {
    ShadowRange range = *this;
    range.reversed_ = !reversed_;
    return range;
  }

  Iterator begin() const {
    return reversed_ ? Iterator(begin_, size_ - 1, kBackward)
                     : Iterator(begin_, 0, kForward);
  }
  Iterator end() const {
    return reversed_ ? Iterator(begin_, kBackward, kBackward)
                     : Iterator(begin_, size_, kForward);
  }

private:
  static constexpr uptr kForward = 1;
  static constexpr uptr kBackward = (uptr)-1;
  uptr begin_;
  uptr end_;
  uptr size_;
  bool reversed_ = false;
};

bool InitShadowWithReExec();

// Writes provenance for a range of `size` bytes with components split
// across the `src_shadow` and `src_origin` arrays into the `dest` address.
// This is used to copy provenance from TLS arrays into shadow memory.
void JoinShadow(void *dest, const void *src_shadow, const void *src_origin,
                uptr size);

// Copies the provenance from a range of `size` bytes
// starting at `src` to `dest`, adjusting the alignment
// of each provenance value along the way.
void TransferShadow(void *dest, const void *src, uptr size);

// Writes omnivalid provenance to the shadow of `size` bytes past `dest`.
void ClearShadow(void *dest, uptr size);

// Writes a provenance value to the shadow of the given destination address.
void WriteShadow(void *dest, Provenance prov);

// Zeroes the shadow of the application range [begin, end) without adjusting
// reference counts. Whole pages are returned to the OS, so the cost is
// proportional to the amount of shadow that was actually written to, and
// not to the size of the range.
void ReleaseShadow(uptr begin, uptr end);
} // namespace __bsan

#endif
