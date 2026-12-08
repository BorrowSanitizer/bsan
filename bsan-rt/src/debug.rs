/// A struct for summarizing debug information about memory operations
#[cfg(feature = "debug")]
struct DebugSummary {
    op: &'static str,
    ptr: usize,
    bor_tag: BorTag,
    info: AllocInfoSummary,
}

/// A shallow version of [`AllocInfo`], for use in debug logging.
#[cfg(feature = "debug")]
#[derive(Debug)]
pub(crate) enum AllocInfoSummary {
    Omnivalid,
    Wildcard,
    Null,
    Deallocated,
    Valid { alloc_id: AllocId, base_addr: Size, size: Size },
}

#[cfg(feature = "debug")]
impl fmt::Display for DebugSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.info {
            AllocInfoSummary::Omnivalid => {
                write!(f, "[{}] 0x{:x} @{:?} -> (omnivalid)", self.op, self.ptr, self.bor_tag)
            }
            AllocInfoSummary::Wildcard => {
                write!(f, "[{}] 0x{:x} @{:?} -> (wildcard)", self.op, self.ptr, self.bor_tag)
            }
            AllocInfoSummary::Null => {
                write!(f, "[{}] 0x{:x} @{:?} -> (null)", self.op, self.ptr, self.bor_tag)
            }
            AllocInfoSummary::Deallocated => {
                write!(f, "[{}] 0x{:x} @{:?} -> (deallocated)", self.op, self.ptr, self.bor_tag)
            }
            AllocInfoSummary::Valid { alloc_id, base_addr, size } =>
                write!(
                    f,
                    "[{}] 0x{:x} @{:?} -> ({:?}, {:?}, {:?})",
                    self.op, self.ptr, self.bor_tag, alloc_id, base_addr, size
                ),
        }
    }
}

macro_rules! debug_bsan {
    ($op:literal, $p:expr, $prov:expr) => {
        #[cfg(feature = "debug")]
        {
            let prov: Provenance = $prov;
            #[allow(unused_unsafe)]
            let info = match prov.bor_tag {
                BorTag::OMNIVALID => AllocInfoSummary::Omnivalid,
                BorTag::INVALID => AllocInfoSummary::Null,
                BorTag::WILDCARD => AllocInfoSummary::Wildcard,
                _ => unsafe { &*prov.alloc_info }.summarize(),
            };
            let summary = DebugSummary { op: $op, ptr: $p as usize, bor_tag: prov.bor_tag, info };
            libc_print::std_name::println!("{}", summary);
        }
    };
}
