//@run: 1
// A read-modify-write always writes, so it is forbidden through a pointer
// derived from a shared reference without interior mutability.
use std::sync::atomic::{AtomicUsize, Ordering};

fn main() {
    let x = 0usize;
    let ptr = &x as *const usize as *const AtomicUsize;
    let _ = unsafe { (*ptr).fetch_add(1, Ordering::SeqCst) };
}
