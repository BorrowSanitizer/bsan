//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "bsan_set.h"
#include "bsan.h"

namespace __borsan {

uptr BorTagSet::LowerBound(BorTag tag) const {
  // Binary search over the elements of the array
  uptr lo = 0;
  uptr hi = size();
  while (lo < hi) {
    uptr mid = lo + (hi - lo) / 2;
    if ((*this)[mid] < tag) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

bool BorTagSet::Contains(BorTag tag) const {
  uptr i = LowerBound(tag);
  return i < size() && (*this)[i] == tag;
}

bool BorTagSet::Insert(BorTag tag) {
  uptr i = LowerBound(tag);

  if (i < size() && (*this)[i] == tag)
    return false;

  EnsureCapacity(size() + 1);

  // Move up every tag after the index,
  // leaving an empty slot for the new tag.
  for (uptr j = size() - 1; j > i; --j) {
    (*this)[j] = (*this)[j - 1];
  }
  (*this)[i] = tag;
  return true;
}

void BorTagSet::Erase(BorTag tag) {
  uptr i = LowerBound(tag);
  if (i >= size() || (*this)[i] != tag) {
    return;
  }
  for (uptr j = i; j + 1 < size(); ++j) {
    (*this)[j] = (*this)[j + 1];
  }
  size_--;
}

void BorTagSet::EnsureCapacity(uptr req_size) {
  if (req_size > capacity_) {
    uptr capacity = capacity_ * 2;
    if (capacity < 16)
      capacity = 16;
    if (capacity < req_size)
      capacity = req_size;
    CHECK_LE(capacity, (u32)-1);

    BorTag *p = (BorTag *)InternalAlloc(capacity * sizeof(BorTag));
    internal_memcpy(p, data(), size_ * sizeof(BorTag));
    if (!IsInline())
      InternalFree(heap_);

    heap_ = p;
    capacity_ = capacity;
  }
  size_ = req_size;
}

void ProvenanceSet::Insert(BlockIndex idx) {
  if (!set_.contains(idx)) {
    set_[idx] = BorTagSet();
  }
}

bool ProvenanceSet::Insert(Provenance prov) {
  if (!IsConcrete(prov.tag()))
    return false;
  return set_[prov.idx()].Insert(prov.tag());
}

void ProvenanceSet::Clear() {
  set_.forEach([](DenseMap<u32, BorTagSet>::value_type &kv) {
    kv.second.Clear();
    return true;
  });
}

bool ProvenanceSet::Contains(BlockIndex idx) { return Find(idx) != nullptr; }

bool ProvenanceSet::Contains(Provenance prov) {
  if (auto *tags = Find(prov.idx())) {
    return tags->Contains(prov.tag());
  }
  return false;
}

ProvenanceSet::~ProvenanceSet() {
  set_.forEach([](DenseMap<u32, BorTagSet>::value_type &kv) {
    kv.second.Reset();
    return true;
  });
}

} // namespace __borsan