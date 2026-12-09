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
#include "bsan_platform.h"
#include "sanitizer_common/sanitizer_internal_defs.h"

using __sanitizer::uptr;

namespace __bsan {

// A range of shadow memory.
struct ShadowRange {

  using Item = Provenance;

  class Iterator {
  public:
    Item operator*() const {
      BorTag tag = StripTagOffset(tag_start_[cursor_]);
      Block *block = block_start_[cursor_];
      return Provenance(tag, block);
    }

    Iterator &operator++() {
      cursor_++;
      return *this;
    }

    bool operator==(const Iterator &other) const {
      return tag_start_ == other.tag_start_ && cursor_ == other.cursor_;
    }

    bool operator!=(const Iterator &other) const { return !(*this == other); }

  private:
    friend struct ShadowRange;
    Iterator(uptr begin, uptr cursor)
        : tag_start_((BorTag *)MEM_TO_SHADOW(begin)),
          block_start_((Block **)MEM_TO_ORIGIN(begin)), cursor_(cursor) {}

    BorTag *tag_start_;
    Block **block_start_;
    uptr cursor_;
  };

  ShadowRange(uptr begin, uptr end) {
    begin_ = begin & ~(kMinProvAlignment - 1);
    end_ = end & ~(kMinProvAlignment - 1);
    size_ = begin_ < end_ ? (end_ - begin_) / kMinProvAlignment : 0;
  }

  Iterator begin() const { return Iterator(begin_, 0); }
  Iterator end() const { return Iterator(begin_, size_); }

private:
  uptr begin_;
  uptr end_;
  uptr size_;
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
