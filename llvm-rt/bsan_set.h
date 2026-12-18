//===----------------------------------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef BSAN_SET_H
#define BSAN_SET_H

#include "bsan.h"
#include "sanitizer_common/sanitizer_allocator_internal.h"
#include "sanitizer_common/sanitizer_common.h"
#include "sanitizer_common/sanitizer_dense_map.h"

using __sanitizer::DenseMap;

namespace __borsan {

// A set of borrow tags, implemented as a sorted array.
// This has inline capacity for 2 tags, which covers the
// overwhelming majority of all trees for all allocations.
// We need a custom representation, instead of using
// Vector<BorTag>, because the sanitizer vector does not
// have a copy constructor, and we need to use this as the
// value in a DenseMap.
class BorTagSet {
public:
  static constexpr u32 kInlineCapacity = 2;

  BorTagSet() : size_(0), capacity_(kInlineCapacity), heap_(nullptr) {}
  const BorTag *data() const { return IsInline() ? inline_ : heap_; }
  // Mutable access to the underlying array.
  BorTag *data() { return IsInline() ? inline_ : heap_; }
  uptr size() const { return size_; }

  bool Insert(BorTag tag);
  void Erase(BorTag tag);
  bool Contains(BorTag tag) const;

  // Frees the underlying allocation.
  void Reset() {
    if (!IsInline())
      InternalFree(heap_);
    size_ = 0;
    capacity_ = kInlineCapacity;
    heap_ = nullptr;
  }

  // Removes all elements of the list without freeing
  // the underlying allocation.
  void Clear() { size_ = 0; }

  BorTag &operator[](uptr i) {
    DCHECK_LT(i, size_);
    return data()[i];
  }

  const BorTag &operator[](uptr i) const {
    DCHECK_LT(i, size_);
    return data()[i];
  }

  template <typename Fn> void ForEach(Fn fn) const {
    for (uptr i = 0; i < this->size(); ++i) {
      fn((*this)[i]);
    }
  }

  // Keep only the tags that satisfy the given predicate.
  template <typename Fn> void RetainIf(Fn keep) {
    uptr w = 0;
    for (uptr r = 0; r < this->size(); ++r) {
      BorTag tag = (*this)[r];
      if (keep(tag)) {
        (*this)[w++] = tag;
      }
    }
    size_ = w;
  }

private:
  u32 size_;
  u32 capacity_;
  union {
    BorTag inline_[kInlineCapacity];
    BorTag *heap_;
  };

  bool IsInline() const { return capacity_ <= kInlineCapacity; }

  // Returns the index where this tag exists, or needs
  // to be inserted.
  uptr LowerBound(BorTag tag) const;
  void EnsureCapacity(uptr size);
};

// A set of concrete provenance values (e.g. not wildcard, omnivalid, or null).
// Implemented as a mapping from allocations to sets of borrow tags.
class ProvenanceSet {
public:
  ProvenanceSet() = default;
  ~ProvenanceSet();
  ProvenanceSet(const ProvenanceSet &) = delete;
  ProvenanceSet &operator=(const ProvenanceSet &) = delete;

  // Returns true if the provenance value was not already present. Wildcard
  // provenance is never inserted, so it returns false.
  bool Insert(Provenance prov);
  void Insert(BlockIndex idx);

  bool Contains(Provenance prov);
  bool Contains(BlockIndex idx);

  void Clear();

  // The number of distinct allocations in the set.
  uptr NumBlocks() const { return set_.size(); }

  // Ensures the set can hold `num_blocks` allocations without rehashing.
  void Reserve(uptr num_blocks) { set_.reserve(num_blocks); }

  void Swap(ProvenanceSet &other) { set_.swap(other.set_); }

  // Removes all entries from the set, after executing the
  // given callback for each allocation.
  void TakeFrom(ProvenanceSet &other) {
    Reserve(NumBlocks() + other.NumBlocks());
    other.Drain([&](u32 idx, BorTagSet &tags) {
      BorTagSet &dest = set_[idx];
      tags.ForEach([&](BorTag tag) { dest.Insert(tag); });
    });
  }

  // Removes all entries from the set, after executing the given callback for
  // each allocation. The callback receives the allocation's block and its set
  // of tags.
  template <typename Fn> void Drain(Fn visit) {
    set_.forEach([&](DenseMap<u32, BorTagSet>::value_type &key_value) {
      visit(BlockIndex(key_value.first), key_value.second);
      key_value.second.Reset();
      return true;
    });
    set_.clear();
  }

  // Retain only the provenance values that satisfy the given predicate.
  template <typename Fn> void RetainIf(Fn retain) {
    InternalMmapVector<u32> to_erase;
    set_.forEach([&](DenseMap<u32, BorTagSet>::value_type &key_value) {
      key_value.second.RetainIf([&](BorTag tag) {
        return retain(Provenance(tag, BlockIndex(key_value.first)));
      });
      if (key_value.second.size() == 0) {
        key_value.second.Reset();
        to_erase.push_back(key_value.first);
      }
      return true;
    });
    for (unsigned i = 0; i < to_erase.size(); ++i)
      set_.erase(to_erase[i]);
  }

private:
  BorTagSet *Find(BlockIndex idx) {
    auto *key_value = set_.find(idx);
    return key_value ? &key_value->second : nullptr;
  }

  const BorTagSet *Find(BlockIndex idx) const {
    const auto *key_value = set_.find(idx);
    return key_value ? &key_value->second : nullptr;
  }

  DenseMap<u32, BorTagSet> set_;
};

} // namespace __borsan

#endif // BSAN_GC_H