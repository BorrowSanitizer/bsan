//@run:0
//@rustc-env: BSAN_OPTIONS=visits_per_gc=1

use c_deps as _;
use std::io::Write;
use std::os::fd::AsRawFd;

unsafe extern "C" {
    fn read_then_bump(p: *mut u64, fd: i32) -> u64;
}

fn main() {
    let (reader, mut writer) = std::io::pipe().unwrap();
    let mut v = 1u64;
    let p = &mut v;

    std::thread::scope(|s| {
        // This thread will attempt to read from the pipe
        // using a syscall invoked via inline assembly, which
        // will block.
        let t = s.spawn(move || unsafe { read_then_bump(p, reader.as_raw_fd()) });

        // Wait to ensure that the thread progresses and becomes
        // blocked.
        std::thread::sleep(std::time::Duration::from_millis(100));
        let mut x = 0u64;

        // Retag, which will immediately trigger a GC
        // due to visits_per_gc=1
        let r = &mut x;
        *r += 1;

        writer.write_all(b"x").unwrap();
        assert_eq!(t.join().unwrap(), 2);
    });
    assert_eq!(v, 2);
}
