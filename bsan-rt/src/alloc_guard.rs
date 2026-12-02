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

impl Provenance {
    /// Returns a validated pointer to the allocation metadata object for
    /// this provenance value, if it has a concrete tag. This returns `None`
    /// for all other provenance values.
    fn alloc_info(self) -> Option<AllocInfoPtr> {
        debug_assert!(!self.alloc_info.is_null());
        self.bor_tag
            .is_concrete()
            .then_some(unsafe { NonNull::new_unchecked(self.alloc_info) }.into())
    }

    /// # Safety
    /// This provenance value must have a concrete borrow tag.
    unsafe fn alloc_info_unchecked(self) -> AllocInfoPtr {
        debug_assert!(self.bor_tag.is_concrete());
        unsafe { self.alloc_info().unwrap_unchecked() }
    }

    /// Increments the reference count, returning `true` if the count
    /// went from zero to one.
    pub fn increment(self) -> bool {
        self.alloc_info().is_some_and(|info| info.state().increment(self.bor_tag))
    }

    /// Decrements the reference count, returning `true` if the count
    /// reached zero.
    pub fn decrement(self) -> bool {
        self.alloc_info().is_some_and(|info| info.state().decrement(self.bor_tag))
    }

    /// Returns a [`Place`] covering the given range.
    pub fn range(self, range: AllocRange) -> Place {
        Place { prov: self, range }
    }

    /// Deallocates the heap object with this provenance.
    pub fn dealloc_heap(self, ctx: &GlobalCtx, base_addr: Size, span: Span) -> UBResult<()> {
        match AccessGuard::for_dealloc(ctx, self, base_addr.into())? {
            Some(guard) => guard.dealloc(span),
            None => Ok(()),
        }
    }

    /// Deallocates the stack object with this provenance.
    /// This does not require a base address, because it is
    /// used to model the effects of LLVM's `lifetime.end` and
    /// popping a stack frame.  
    pub fn dealloc_stack(self, ctx: &GlobalCtx, span: Span) {
        if let Some(guard) = AllocGuard::for_alloc(ctx, self) {
            let _ = guard.dealloc(span);
        }
    }

    /// Globally marks this provenance as having been exposed
    /// to pointer-to-integer conversion.
    pub fn expose(self, ctx: &GlobalCtx) {
        if !ctx.flags.wildcard {
            return;
        }
        if let Some(guard) = AllocGuard::for_alloc(ctx, self) {
            guard.expose_tag();
        }
    }

    /// Removes protection from this provenance value.
    pub fn protector_end(self, ctx: &GlobalCtx, span: Span) {
        if let Some(guard) = AllocGuard::for_alloc(ctx, self) {
            let _ = guard.protector_end(span);
        }
    }

    /// Takes a "snapshot" of the entire tree for this allocation, for use in debugging.
    pub fn debug_take_snapshot(self, ctx: &GlobalCtx) {
        if let Some(guard) = AllocGuard::for_alloc(ctx, self) {
            ctx.take_snapshot(guard.state().alloc_id, guard.tree().clone());
        }
    }

    /// Prints the difference between the current state of the tree for this allocation
    /// and the previous snapshot, if one exists.
    pub fn debug_print_diff(self, ctx: &GlobalCtx) {
        if let Some(guard) = AllocGuard::for_alloc(ctx, self) {
            ctx.with_snapshot(guard.state().alloc_id, |old_tree: &TreeImpl| {
                guard.tree().print_tree_diff(old_tree);
            });
        }
    }

    /// Prints the current state of the tree for this allocation.
    pub fn debug_print_tree(self, ctx: &GlobalCtx, show_unnamed: bool) {
        if let Some(guard) = AllocGuard::for_alloc(ctx, self) {
            guard.tree().print_tree(show_unnamed);
        }
    }

    /// Returns the number of nodes within the tree for this allocation.
    pub fn debug_tree_size(self, ctx: &GlobalCtx) -> Option<usize> {
        AllocGuard::for_alloc(ctx, self).map(|guard| guard.tree().node_count())
    }
}

/// A range of bytes within a given allocation.
#[derive(Debug, Copy, Clone)]
pub struct Place {
    prov: Provenance,
    range: AllocRange,
}

impl Place {
    /// Performs the effects of a memory access for the given range.
    pub fn access(self, ctx: &GlobalCtx, kind: AccessKind, span: Span) -> UBResult<()> {
        match AccessGuard::for_access(ctx, self)? {
            Some(guard) => guard.access(kind, span),
            None => Ok(()),
        }
    }

    /// Performs the effects of a retag, returning a new provenance value that
    /// provides a permission to access the given range.
    pub fn retag(self, ctx: &GlobalCtx, info: RetagInfo<'_>, span: Span) -> UBResult<Provenance> {
        match AccessGuard::for_access(ctx, self)? {
            Some(guard) => guard.retag(info, span),
            None => Ok(self.prov),
        }
    }
}

/// A pointer to a non-null instance of [`AllocInfo`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(transparent)]
pub struct AllocInfoPtr(NonNull<AllocInfo>);

impl AllocInfoPtr {
    pub fn as_ptr(self) -> *mut AllocInfo {
        self.0.as_ptr()
    }

    fn info<'b>(self) -> &'b AllocInfo {
        // Safety:
        // The contents of `AllocInfo` are interior mutable,
        // and the region containing the allocation for this
        // object is never unmapped.
        unsafe { self.0.as_ref() }
    }

    pub fn state<'b>(self) -> MutexGuard<'b, AllocInfoInner> {
        self.info().0.lock()
    }

    pub fn try_state<'b>(self) -> Option<MutexGuard<'b, AllocInfoInner>> {
        self.info().0.try_lock()
    }
}

impl From<NonNull<AllocInfo>> for AllocInfoPtr {
    fn from(value: NonNull<AllocInfo>) -> Self {
        Self(value)
    }
}

/// The state associated with an allocation.
#[derive(Debug, Default)]
pub struct AllocInfoInner {
    /// The number of provenance values in shadow
    /// memory that have a reference to this allocation.
    rc: RefCount,
    /// The state specific to the current lifetime of this
    /// allocation, or `None` if it has been deallocated.
    live: Option<AllocState>,
}

/// An allocation that has been validated as live.
#[derive(Debug)]
pub struct AllocState {
    /// A unique identifier for this lifetime of the allocation.
    alloc_id: AllocId,
    /// The base address of this allocation.
    base_addr: Size,
    /// The tree of permissions associated with this allocation.
    tree: TreeImpl,
}

impl AllocState {
    fn new(root_tag: BorTag, range: AllocRange, span: Span) -> Self {
        Self {
            alloc_id: AllocId::default(),
            base_addr: range.start,
            tree: TreeImpl::new(root_tag, range.size, span),
        }
    }
}

impl AllocInfoInner {
    /// Creates a new instance.
    pub fn new(root_tag: BorTag, range: AllocRange, span: Span) -> Self {
        Self { rc: RefCount::default(), live: Some(AllocState::new(root_tag, range, span)) }
    }

    /// Reinitializes the allocation state, preserving its existing reference count.
    /// Keeping the existing reference count is necessary for soundness, because a
    /// dangling pointer with provenance for this allocation from a previous lifetime
    /// could still be reachable from the heap.
    pub fn reinit(
        &mut self,
        root_tag: BorTag,
        range: AllocRange,
        span: Span,
    ) -> Option<AllocState> {
        self.live.replace(AllocState::new(root_tag, range, span))
    }

    /// Increments the reference count for the given borrow tag.
    /// This also adjusts the allocation-level reference count.
    pub fn increment(&mut self, tag: BorTag) -> bool {
        let was_zero = self.rc.increment();
        self.live.as_mut().map_or(was_zero, |live| live.tree.increment(tag))
    }

    /// Decrements the reference count for the given borrow tag.
    /// This also adjusts the allocation-level reference count.
    pub fn decrement(&mut self, tag: BorTag) -> bool {
        let is_zero = self.rc.decrement();
        self.live.as_mut().map_or(is_zero, |live| live.tree.decrement(tag))
    }

    /// Attempts to prune the nodes from the tree that are identified by the
    /// list of "dead" borrow tags. These tags must be unreachable in memory.
    pub fn prune(&mut self, ctx: &GlobalCtx, dead_tags: &[BorTag]) -> PruneResult {
        let absent_from_heap = self.rc.get() == 0;
        let tree_is_empty =
            self.live.as_mut().is_none_or(|live| live.tree.remove_dead_tags(ctx, dead_tags));
        // We can only eject metadata with a zero reference count.
        if absent_from_heap {
            if tree_is_empty { PruneResult::Eject } else { PruneResult::Retain }
        } else {
            // The tree has a node left on the heap
            // somewhere, so we can remove it from the
            // pending set and wait for it to be requeued.
            PruneResult::Remove
        }
    }

    #[cfg(feature = "debug")]
    pub(crate) fn summarize(&self) -> crate::AllocInfoSummary {
        match &self.live {
            Some(live) =>
                crate::AllocInfoSummary::Valid {
                    alloc_id: live.alloc_id,
                    base_addr: live.base_addr,
                    size: live.tree.size(),
                },
            None => crate::AllocInfoSummary::Deallocated,
        }
    }
}

/// A validated "handle" for an allocation metadata object,
/// which can perform the effects of an access for a particular
/// range of memory.
pub struct AllocGuard<'a, R = ()> {
    ctx: &'a GlobalCtx,
    /// The borrow tag of the permission used to validate the access.
    bor_tag: BorTag,
    /// A pointer to the allocation metadata object associated with the
    /// provenance used for this access.
    alloc_info: AllocInfoPtr,
    /// The state of the allocation, which must remain locked for the
    /// duration of the access.
    state: MutexGuard<'a, AllocInfoInner>,
    /// The range of the access relative to the base of the allocation.
    range: R,
}

/// A handle to a valid allocation, for an access within a valid range.
type AccessGuard<'a> = AllocGuard<'a, AllocRange>;

impl<'a> AllocGuard<'a> {
    fn lock(ctx: &'a GlobalCtx, bor_tag: BorTag, alloc_info: AllocInfoPtr) -> Option<Self> {
        let state = alloc_info.state();
        state.live.as_ref()?;
        Some(Self { ctx, bor_tag, alloc_info, state, range: () })
    }

    fn for_alloc(ctx: &'a GlobalCtx, prov: Provenance) -> Option<Self> {
        debug_assert!(!prov.bor_tag.has_offset());
        prov.alloc_info().and_then(|info| Self::lock(ctx, prov.bor_tag, info))
    }

    fn for_tag(ctx: &'a GlobalCtx, prov: Provenance, range: AllocRange) -> UBResult<Option<Self>> {
        debug_assert!(!prov.bor_tag.has_offset());
        let alloc_info = match prov.bor_tag {
            BorTag::OMNIVALID => return Ok(None),
            BorTag::INVALID => return Err(UBInfo::UseAfterFree),
            BorTag::WILDCARD =>
                match ctx.get_exposed_provenance(range) {
                    Some(exposed) => exposed,
                    // We cannot resolve this wildcard access to an exposed
                    // allocation. The access may target an allocation that we
                    // do not track at all (e.g. a global, which has omnivalid
                    // provenance and so is never registered as exposed), so we
                    // permit it to avoid false positives.
                    None => return Ok(None),
                },
            // We have a concrete borrow tag, which guarantees
            // a valid allocation metadata object.
            _ => unsafe { prov.alloc_info_unchecked() },
        };
        let guard = Self::lock(ctx, prov.bor_tag, alloc_info).ok_or(UBInfo::UseAfterFree)?;
        if guard.bor_tag.is_concrete() && !guard.tree().contains_tag(guard.bor_tag) {
            return Err(UBInfo::UseAfterFree);
        }
        Ok(Some(guard))
    }

    fn within(self, range: AllocRange) -> UBResult<AccessGuard<'a>> {
        let AllocState { alloc_id, base_addr, ref tree } = *self.state();
        let alloc_size = tree.size();

        // At this point, we know that we are accessing a valid allocation, but we cannot
        // tell if our access is in-bounds. It is crucial for this to be a wrapping sub here,
        // since we want to accurately model the effect of applying an oversized offset on
        // the allocation.
        let offset = Size::from_bytes(range.start.bytes().wrapping_sub(base_addr.bytes()));
        if range.start < base_addr || (offset + range.size > alloc_size) {
            return Err(UBInfo::AccessOutOfBounds {
                alloc_id,
                access_size: range.size,
                alloc_size,
                offset,
            });
        }
        let Self { ctx, bor_tag, alloc_info, state, range: () } = self;
        let range = AllocRange { start: offset, size: range.size };
        Ok(AllocGuard { ctx, bor_tag, alloc_info, state, range })
    }
}

// Errors are ignored for zero-sized accesses.
fn unless_zero_sized<T>(size: Size, res: UBResult<Option<T>>) -> UBResult<Option<T>> {
    match res {
        Err(_) if size == Size::ZERO => Ok(None),
        res => res,
    }
}

impl<'a> AccessGuard<'a> {
    fn for_access(ctx: &'a GlobalCtx, place: Place) -> UBResult<Option<Self>> {
        let Place { prov, range } = place;
        let res = AllocGuard::for_tag(ctx, prov, range)
            .and_then(|guard| guard.map(|guard| guard.within(range)).transpose());
        unless_zero_sized(range.size, res)
    }

    fn for_dealloc(
        ctx: &'a GlobalCtx,
        prov: Provenance,
        base_addr: Size,
    ) -> UBResult<Option<Self>> {
        let start = AllocRange { start: base_addr, size: Size::ZERO };
        let Some(guard) = AllocGuard::for_tag(ctx, prov, start)? else { return Ok(None) };
        let range = AllocRange { start: base_addr, size: guard.tree().size() };
        unless_zero_sized(range.size, guard.within(range).map(Some))
    }
}

impl<R> AllocGuard<'_, R> {
    /// Returns the state of the allocation's current lifetime.
    fn state(&self) -> &AllocState {
        // Creating an `AllocGuard` requires validating that the allocation is
        // live. This allows us to skip checking for `None` on subsequent accesses.
        unsafe { self.state.live.as_ref().unwrap_unchecked() }
    }

    fn state_mut(&mut self) -> &mut AllocState {
        unsafe { self.state.live.as_mut().unwrap_unchecked() }
    }

    fn tree(&self) -> &TreeImpl {
        &self.state().tree
    }

    fn tree_mut(&mut self) -> &mut TreeImpl {
        &mut self.state_mut().tree
    }

    fn protector_end(mut self, span: Span) -> UBResult<()> {
        let visits = VisitCounter::new();
        let (ctx, tag, alloc_id) = (self.ctx, self.bor_tag, self.state().alloc_id);
        self.tree_mut().perform_protector_end_access(ctx, tag, alloc_id, span, visits.cell())
    }

    fn expose_tag(mut self) {
        let range = AllocRange { start: self.state().base_addr, size: self.tree().size() };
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
        let AllocState { alloc_id, base_addr, mut tree } =
            unsafe { self.state.live.take().unwrap_unchecked() };
        let size = tree.size();
        let range = AllocRange { start: Size::ZERO, size };
        tree.dealloc(ctx, tag, range, alloc_id, span, visits.cell())?;
        ctx.remove_exposed_provenance(AllocRange { start: base_addr, size }, true);
        Ok(())
    }
}

impl AccessGuard<'_> {
    fn access(mut self, access_kind: AccessKind, span: Span) -> UBResult<()> {
        let visits = VisitCounter::new();
        let (ctx, tag, range, alloc_id) =
            (self.ctx, self.bor_tag, self.range, self.state().alloc_id);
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
        let alloc_id = self.state().alloc_id;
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
