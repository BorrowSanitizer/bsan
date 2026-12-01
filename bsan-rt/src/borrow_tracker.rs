use core::marker::PhantomData;
use core::ops::Deref;
use core::ptr::NonNull;

use spin::MutexGuard;

use crate::errors::{UBInfo, UBResult};
use crate::helpers::{AllocRange, Size};
use crate::sanitizer_common::Span;
use crate::tree_borrows::data_structures::DedupRangeMap;
use crate::tree_borrows::diagnostics::AccessCause;
use crate::tree_borrows::perms::{AccessKind, Permission};
use crate::tree_borrows::refcount::RefCount;
use crate::tree_borrows::tree::LocationState;
use crate::tree_borrows::{IdempotentForeignAccess, NewPermission, Tree, TreeImpl, VisitCounter};
use crate::{
    AllocId, AllocInfo, BorTag, GlobalCtx, Provenance, PruneResult, RetagFlags, RetagInfo,
};

impl GlobalCtx {
    pub fn access(
        &self,
        prov: Provenance,
        range: AllocRange,
        kind: AccessKind,
        span: Span,
    ) -> UBResult<()> {
        match BorrowTracker::for_access(self, prov, range)? {
            Some(bt) => bt.access(kind, span),
            None => Ok(()),
        }
    }

    pub fn retag(
        &self,
        prov: &mut Provenance,
        range: AllocRange,
        info: RetagInfo<'_>,
        span: Span,
    ) -> UBResult<()> {
        if let Some(bt) = BorrowTracker::for_access(self, *prov, range)? {
            *prov = bt.retag(info, span)?;
        }
        Ok(())
    }

    pub fn dealloc(&self, prov: Provenance, base_addr: Size, span: Span) -> UBResult<()> {
        match BorrowTracker::for_dealloc(self, prov, base_addr)? {
            Some(bt) => bt.dealloc(span),
            None => Ok(()),
        }
    }

    pub fn dealloc_stack(&self, prov: Provenance, span: Span) {
        if let Some(bt) = BorrowTracker::for_alloc(self, prov) {
            let _ = bt.dealloc(span);
        }
    }

    pub fn expose_tag(&self, prov: Provenance) {
        if !self.flags.wildcard {
            return;
        }
        if let Some(bt) = BorrowTracker::for_alloc(self, prov) {
            bt.expose_tag();
        }
    }

    pub fn protector_end(&self, prov: Provenance, span: Span) {
        if let Some(bt) = BorrowTracker::for_alloc(self, prov) {
            let _ = bt.protector_end(span);
        }
    }

    pub fn debug_take_snapshot(&self, prov: Provenance) {
        if let Some(bt) = BorrowTracker::for_alloc(self, prov) {
            self.take_snapshot(bt.state.alloc_id, bt.tree().clone());
        }
    }

    pub fn debug_print_diff(&self, prov: Provenance) {
        if let Some(bt) = BorrowTracker::for_alloc(self, prov) {
            self.with_snapshot(bt.state.alloc_id, |old_tree: &TreeImpl| {
                bt.tree().print_tree_diff(old_tree);
            });
        }
    }

    pub fn debug_print_tree(&self, prov: Provenance, show_unnamed: bool) {
        if let Some(bt) = BorrowTracker::for_alloc(self, prov) {
            bt.tree().print_tree(show_unnamed);
        }
    }

    pub fn debug_tree_size(&self, prov: Provenance) -> Option<usize> {
        BorrowTracker::for_alloc(self, prov).map(|bt| bt.tree().node_count())
    }
}

// A dereferenceable pointer to an instance of `AllocInfo`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(transparent)]
pub struct AllocInfoPtr(NonNull<AllocInfo>);

// A pointer to an instance of `AllocInfo`.
impl AllocInfoPtr {
    pub fn as_ptr(self) -> *mut AllocInfo {
        self.0.as_ptr()
    }

    pub fn state<'b>(self) -> MutexGuard<'b, AllocState> {
        // The contents of `AllocInfo` are `Send`, `Sync`, and/or and
        // interior mutable, such that it can always be borrowed here.
        let info: &'b AllocInfo = unsafe { self.0.as_ref() };
        info.state.lock()
    }
}

impl Deref for AllocInfoPtr {
    type Target = AllocInfo;

    fn deref(&self) -> &Self::Target {
        unsafe { self.0.as_ref() }
    }
}

impl From<NonNull<AllocInfo>> for AllocInfoPtr {
    fn from(value: NonNull<AllocInfo>) -> Self {
        Self(value)
    }
}

/// The state associated with an allocation.
/// This is specific to its lifetime. Deallocating
/// an allocation clears its state, returning it to
/// a default "invalid" value.
#[derive(Debug)]
pub struct AllocState {
    /// The number of provenance values in shadow
    /// memory that have a reference to this allocation.
    rc: RefCount,
    /// A unique identifier for this allocation, or
    /// zero if it has been deallocated.
    alloc_id: AllocId,
    /// The base address of this allocation, or zero
    /// if it has been deallocated.
    base_addr: Size,
    /// The tree of permissions associated with this
    /// allocation. This is set to `None` on deallocation.
    tree: Option<TreeImpl>,
}

impl Default for AllocState {
    fn default() -> Self {
        Self { rc: Default::default(), alloc_id: AllocId::ZERO, base_addr: Size::ZERO, tree: None }
    }
}

impl AllocState {
    pub fn new(root_tag: BorTag, base_addr: Size, size: Size, span: Span) -> Self {
        Self { base_addr, tree: Some(TreeImpl::new(root_tag, size, span)), ..Default::default() }
    }

    // Reinitializes the allocation state, preserving
    // its existing reference count.
    pub fn reinit(
        &mut self,
        root_tag: BorTag,
        base_addr: Size,
        size: Size,
        span: Span,
    ) -> Option<TreeImpl> {
        self.alloc_id = AllocId::default();
        self.base_addr = base_addr;
        self.tree.replace(TreeImpl::new(root_tag, size, span))
    }

    pub fn increment(&mut self, tag: BorTag) -> bool {
        let was_zero = self.rc.increment();
        self.tree.as_mut().map_or(was_zero, |tree| tree.increment(tag))
    }

    pub fn decrement(&mut self, tag: BorTag) -> bool {
        let is_zero = self.rc.decrement();
        self.tree.as_mut().map_or(is_zero, |tree| tree.decrement(tag))
    }

    pub fn prune(&mut self, ctx: &GlobalCtx, dead_tags: &[BorTag]) -> PruneResult {
        let absent_from_heap = self.rc.get() == 0;
        let tree_is_empty = if let Some(tree) = self.tree.as_mut() {
            tree.remove_dead_tags(ctx, dead_tags)
        } else {
            true
        };
        // We can only eject metadata with
        // a zero reference count.
        if absent_from_heap {
            if tree_is_empty {
                PruneResult::Eject
            } else {
                PruneResult::Retain
            }
        } else {
            // The tree has a node left on the heap
            // somewhere, so we can remove it from the
            // pending set and wait for it to be requeued.
            PruneResult::Remove
        }
    }

    #[cfg(feature = "debug")]
    pub(crate) fn summarize(&self) -> crate::AllocInfoSummary {
        crate::AllocInfoSummary::Valid {
            alloc_id: self.alloc_id,
            base_addr: self.base_addr,
            size: self.tree.as_ref().map_or(Size::ZERO, |tree| tree.size()),
        }
    }
}

pub mod state {
    mod sealed {
        pub trait Sealed {}
    }
    pub trait Invariant: sealed::Sealed {}
    pub enum Locked {}
    pub enum Live {}
    pub enum InBounds {}

    impl sealed::Sealed for Locked {}
    impl sealed::Sealed for Live {}
    impl sealed::Sealed for InBounds {}
    impl Invariant for Locked {}
    impl Invariant for Live {}
    impl Invariant for InBounds {}
}

use state::{InBounds, Invariant, Live, Locked};

/// A validated "handle" for an allocation metadata object,
/// which can perform the effects of an access for a particular
/// range of memory.
pub struct BorrowTracker<'a, S: Invariant> {
    ctx: &'a GlobalCtx,
    /// The borrow tag of the permission used to validate the access.
    bor_tag: BorTag,
    /// A pointer to the allocation metadata object associated with the
    /// provenance used for this access.
    alloc_info: AllocInfoPtr,
    /// The range of the access relative to the base of the allocation.
    range: AllocRange,
    /// The state of the allocation, which must remain locked for the
    /// duration of the access.
    state: MutexGuard<'a, AllocState>,
    _invariant: PhantomData<S>,
}

impl<'a> BorrowTracker<'a, Locked> {
    fn lock(ctx: &'a GlobalCtx, bor_tag: BorTag, alloc_info: AllocInfoPtr) -> Option<Self> {
        let state = alloc_info.state();
        let size = state.tree.as_ref()?.size();
        let range = AllocRange { start: Size::ZERO, size };
        Some(Self { ctx, bor_tag, alloc_info, range, state, _invariant: PhantomData })
    }

    pub fn for_alloc(ctx: &'a GlobalCtx, prov: Provenance) -> Option<Self> {
        debug_assert!(!prov.bor_tag.has_offset());
        if !prov.bor_tag.is_concrete() {
            return None;
        }
        Self::lock(ctx, prov.bor_tag, prov.alloc_info())
    }

    fn live(self) -> UBResult<BorrowTracker<'a, Live>> {
        if self.bor_tag.is_concrete() && !self.tree().contains_tag(self.bor_tag) {
            return Err(UBInfo::UseAfterFree);
        }
        Ok(self.attach())
    }
}

impl<'a> BorrowTracker<'a, Live> {
    fn for_tag(ctx: &'a GlobalCtx, prov: Provenance, range: AllocRange) -> UBResult<Option<Self>> {
        debug_assert!(!prov.bor_tag.has_offset());
        let alloc_info = match prov.bor_tag {
            BorTag::OMNIVALID => return Ok(None),
            BorTag::INVALID => return Err(UBInfo::UseAfterFree),
            BorTag::WILDCARD => match ctx.get_exposed_provenance(range) {
                Some(exposed) => exposed,
                // We cannot resolve this wildcard access to an exposed
                // allocation. The access may target an allocation that we
                // do not track at all (e.g. a global, which has omnivalid
                // provenance and so is never registered as exposed), so we
                // permit it to avoid false positives.
                None => return Ok(None),
            },
            _ => prov.alloc_info(),
        };
        let bt = BorrowTracker::lock(ctx, prov.bor_tag, alloc_info).ok_or(UBInfo::UseAfterFree)?;
        bt.live().map(Some)
    }

    fn within(mut self, range: AllocRange) -> UBResult<BorrowTracker<'a, InBounds>> {
        let base_addr = self.state.base_addr;
        let alloc_size = self.tree().size();

        // At this point, we know that we are accessing a valid allocation, but we cannot
        // tell if our access is in-bounds. It is crucial for this to be a wrapping sub here,
        // since we want to accurately model the effect of applying an oversized offset on
        // the allocation.
        let offset = Size::from_bytes(range.start.bytes().wrapping_sub(base_addr.bytes()));
        if range.start < base_addr || (offset + range.size > alloc_size) {
            return Err(UBInfo::AccessOutOfBounds {
                alloc_id: self.state.alloc_id,
                access_size: range.size,
                alloc_size,
                offset,
            });
        }
        self.range = AllocRange { start: offset, size: range.size };
        Ok(self.attach())
    }
}

impl<'a> BorrowTracker<'a, InBounds> {
    fn for_access(
        ctx: &'a GlobalCtx,
        prov: Provenance,
        range: AllocRange,
    ) -> UBResult<Option<Self>> {
        let res = BorrowTracker::for_tag(ctx, prov, range)
            .and_then(|bt| bt.map(|bt| bt.within(range)).transpose());
        match res {
            Err(_) if range.size == Size::ZERO => Ok(None),
            res => res,
        }
    }

    fn for_dealloc(
        ctx: &'a GlobalCtx,
        prov: Provenance,
        base_addr: Size,
    ) -> UBResult<Option<Self>> {
        let start = AllocRange { start: base_addr, size: Size::ZERO };
        let Some(bt) = BorrowTracker::for_tag(ctx, prov, start)? else { return Ok(None) };
        let range = AllocRange { start: base_addr, size: bt.range.size };
        let res = bt.within(range);
        match res {
            Err(_) if range.size == Size::ZERO => Ok(None),
            res => res.map(Some),
        }
    }
}

impl<'a, S: Invariant> BorrowTracker<'a, S> {
    fn attach<T: Invariant>(self) -> BorrowTracker<'a, T> {
        let Self { ctx, bor_tag, alloc_info, range, state, _invariant } = self;
        BorrowTracker { ctx, bor_tag, alloc_info, range, state, _invariant: PhantomData }
    }

    /// Returns an immutable reference to the tree for the allocation being accessed.
    fn tree(&self) -> &TreeImpl {
        // Creating a `BorrowTracker` requires validating that the tree holds an
        // initialized value. This allows us to skip checking for `None` on subsequent
        // accesses.
        unsafe { self.state.tree.as_ref().unwrap_unchecked() }
    }

    /// Returns a mutable reference to the tree for the allocation being accessed.
    fn tree_mut(&mut self) -> &mut TreeImpl {
        // Creating a `BorrowTracker` requires validating that the tree holds an
        // initialized value. This allows us to skip checking for `None` on subsequent
        // accesses.
        unsafe { self.state.tree.as_mut().unwrap_unchecked() }
    }
}

impl<S: Invariant> BorrowTracker<'_, S> {
    fn protector_end(mut self, span: Span) -> UBResult<()> {
        let visits = VisitCounter::new();
        let (ctx, tag, alloc_id) = (self.ctx, self.bor_tag, self.state.alloc_id);
        self.tree_mut().perform_protector_end_access(ctx, tag, alloc_id, span, visits.cell())
    }

    fn expose_tag(mut self) {
        let range = AllocRange { start: self.state.base_addr, size: self.tree().size() };
        self.ctx.insert_exposed_provenance(range, self.alloc_info);

        let tag = self.bor_tag;
        let tree = self.tree_mut();
        if tree.contains_tag(tag) {
            let protected = tree.get_protector_kind(tag).is_some();
            tree.expose_tag(tag, protected);
        }
    }

    fn dealloc(mut self, span: Span) -> UBResult<()> {
        let visits = VisitCounter::new();
        let (ctx, tag) = (self.ctx, self.bor_tag);
        let (alloc_id, base_addr) = (self.state.alloc_id, self.state.base_addr);
        let mut tree = unsafe { self.state.tree.take().unwrap_unchecked() };
        let size = tree.size();
        let range = AllocRange { start: Size::ZERO, size };
        tree.dealloc(ctx, tag, range, alloc_id, span, visits.cell())?;
        ctx.remove_exposed_provenance(AllocRange { start: base_addr, size }, true);
        Ok(())
    }
}

impl BorrowTracker<'_, InBounds> {
    fn access(mut self, access_kind: AccessKind, span: Span) -> UBResult<()> {
        let visits = VisitCounter::new();
        let (ctx, tag, range, alloc_id) = (self.ctx, self.bor_tag, self.range, self.state.alloc_id);
        self.tree_mut().perform_access(
            ctx,
            tag,
            range,
            access_kind,
            AccessCause::Explicit(access_kind),
            alloc_id,
            span,
            visits.cell(),
        )
    }

    fn retag(mut self, retag_info: RetagInfo<'_>, span: Span) -> UBResult<Provenance> {
        let ctx = self.ctx;
        let alloc_id = self.state.alloc_id;
        let parent_tag = self.bor_tag;
        let new_tag = BorTag::default();
        let new_perm: NewPermission = NewPermission::new(retag_info);

        let protected = new_perm.protector.is_some();

        // Compute initial "inside" permissions.
        let loc_state = |frozen: bool| -> LocationState {
            let perm = if frozen { new_perm.freeze_perm } else { new_perm.nonfreeze_perm };
            let sifa = perm.strongest_idempotent_foreign_access(protected);
            if perm.associated_access().is_some() {
                assert!(perm.associated_access().unwrap() == AccessKind::Read);
                LocationState::new_accessed(perm, sifa)
            } else {
                LocationState::new_non_accessed(perm, sifa)
            }
        };

        let mut inside_perms = DedupRangeMap::new(
            retag_info.size,
            LocationState::new_accessed(Permission::new_disabled(), IdempotentForeignAccess::None),
        );

        let mut cursor = Size::ZERO;
        if let Some(im_layout) = retag_info.im_layout {
            for &[offset, size] in im_layout {
                if cursor != offset {
                    for (_loc_range, loc) in inside_perms.iter_mut(cursor, offset - cursor) {
                        *loc = loc_state(true);
                    }
                }
                for (_loc_range, loc) in inside_perms.iter_mut(offset, size) {
                    *loc = loc_state(false);
                }
                cursor = offset + size
            }
            if cursor < retag_info.size {
                let width = retag_info.size - cursor;
                for (_loc_range, loc) in inside_perms.iter_mut(cursor, width) {
                    *loc = loc_state(true);
                }
            }
        } else if retag_info.size > Size::ZERO {
            let perm = loc_state(retag_info.flags.contains(RetagFlags::IS_FREEZE));
            for (_loc_range, loc) in inside_perms.iter_mut(Size::ZERO, retag_info.size) {
                *loc = perm;
            }
        }

        let base_offset = self.range.start;
        let visits = VisitCounter::new();
        for (perm_range, loc_state) in inside_perms.iter_all() {
            if let Some(access_kind) = loc_state.permission().associated_access() {
                // Some reborrows incur a read access to the parent.
                // Adjust range to be relative to allocation start
                let range_in_alloc = AllocRange {
                    start: Size::from_bytes(perm_range.start) + base_offset,
                    size: Size::from_bytes(perm_range.end - perm_range.start),
                };

                // Perform the access (update the Tree Borrows FSM)
                self.tree_mut().perform_access(
                    ctx,
                    parent_tag,
                    range_in_alloc,
                    access_kind,
                    AccessCause::Reborrow,
                    alloc_id,
                    span,
                    visits.cell(),
                )?;
            }
        }

        // base offset should be the offset, from zero, where the retag is taking place within the allocation.
        self.tree_mut().new_child(
            base_offset,
            parent_tag,
            new_tag,
            inside_perms,
            new_perm.outside_perm,
            new_perm.protector,
            span,
        )?;

        Ok(Provenance { alloc_info: self.alloc_info.as_ptr(), bor_tag: new_tag })
    }
}
