#include <stdint.h>
#include <unistd.h>

// Blocks in read(2), issued through inline assembly on x86_64,
// then writes through `p`.
uint64_t read_then_bump(uint64_t *p, int fd) {
  char buf;
#if defined(__x86_64__)
  long ret;
  __asm__("syscall"
          : "=a"(ret)
          : "a"(0L), "D"((long)fd), "S"(&buf), "d"(1L)
          : "rcx", "r11", "memory");
#else
  (void)read(fd, &buf, 1);
#endif
  return ++*p;
}
