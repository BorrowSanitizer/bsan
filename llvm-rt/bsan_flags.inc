#ifndef BSAN_FLAG
# error "Define BSAN_FLAG prior to including this file!"
#endif

// BSAN_FLAG(Type, Name, DefaultValue, Description)
// See COMMON_FLAG in sanitizer_flags.inc for more details.

BSAN_FLAG(bool, node_debug_info, true,
          "Enable node-level diagnostics from the tree.")
BSAN_FLAG(uptr, stacktrace_max_len, 3,
          "Maximum number of frames captured for BorrowSanitizer stack traces.")
BSAN_FLAG(uptr, visits_per_gc, 150000,
          "Trigger a garbage collection request once any single thread has"
          "visited this many tree nodes. 0 disables the garbage collector.")
BSAN_FLAG(uptr, zct_inserts_per_gc, 1 << 16,
          "Trigger a garbage collection request once any single thread's"
          " zero count table has gained this many entries since the last"
          " collection. Has no effect when visits_per_gc is 0.")
BSAN_FLAG(bool, wildcard, false,
          "Use wildcard provenance semantics.")
BSAN_FLAG(uptr, tree_gc_min_nodes, 64,
          "Only prune borrow trees with more than this many nodes."
          "0 makes every initialized tree prunable.")
BSAN_FLAG(uptr, max_compacted_children, 16,
          "Only compact away a dead node by reparenting its children onto its"
          "parent if doing so leaves the parent with at most this many children.")BSAN_FLAG(uptr, gc_hang_threshold_ms, 10000,
          "Report an error and die if the garbage collector waits longer than"
          "this many milliseconds for every thread to reach a safepoint."
          "0 disables the check.")
