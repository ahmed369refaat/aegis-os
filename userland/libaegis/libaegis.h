/* libaegis.h — the AegisOS libc subset (E1-1, the userland product
 * round). A freestanding-friendly layer over the kernel's internal
 * ABI (the v0.4 hybrid the spawned domains speak): malloc/free over
 * a page-granular arena mmap, a stdio subset (stdout/stderr write,
 * a fixed-width decimal + hex formatter), the string/memory family,
 * and the syscall trampolines the other layers build on.
 *
 * CONSTRAINTS (this kernel's ring 3): NO FPU/SSE state — everything
 * is integer C; every allocation is page-aligned (the kernel's mmap
 * granularity); no threads, no environment block, no locales — the
 * subset the shell, the pkg and the service blobs actually need.
 */
#ifndef LIBAEGIS_H
#define LIBAEGIS_H

typedef unsigned char  u8;
typedef unsigned short u16;
typedef unsigned int   u32;
typedef unsigned long  u64;
typedef signed char    i8;
typedef short          i16;
typedef int            i32;
typedef long           i64;
typedef unsigned long  size_t;
typedef long           ssize_t;
typedef long           ptrdiff_t;

/* ── the raw syscall ABI ── */
static inline i64 sys6(i64 nr, i64 a, i64 b, i64 c, i64 d, i64 e)
{
    i64 ret;
    register i64 r10 __asm__("r10") = d;
    register i64 r8 __asm__("r8") = e;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return ret;
}

/* the internal op numbers (kernel-x86_64/src/syscall.rs) */
#define SYS_READ        0
#define SYS_WRITE       1
#define SYS_OPEN        2
#define SYS_CLOSE       3
#define SYS_MMAP        4
#define SYS_MUNMAP      5
#define SYS_PIPE        12
#define SYS_DUP         13
#define SYS_MKDIR       16
#define SYS_UNLINK      17
#define SYS_FORK        18
#define SYS_EXEC        19
#define SYS_WAIT        20
#define SYS_GETPID      37 /* E2-1/ADR-0052: past the 33..36 collision belt */
#define SYS_GETPPID     38 /* E5-1/ADR-0054: the parent's pid (0 = parentless) */
#define SYS_UNAME       39 /* E5-2/ADR-0054: the utsname contract, 6x65 NUL-padded */

/* E5-2/ADR-0054: the Linux utsname contract — six 65-byte fields
 * (64 content + NUL), in order: sysname, nodename, release,
 * version, machine, domainname. 390 bytes total; the kernel fills
 * and copies out through the page-checked window. */
struct aegis_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};
#define SYS_SCHED_YIELD 24
#define SYS_PIPE_READ   30
#define SYS_PIPE_WRITE  31
#define SYS_EXIT        63

/* errno surface (the negative halves of the kernel's -errno) */
#define EACCES  (-2)
#define EAGAIN  (-3)
#define EBADF   (-5)
#define EEXIST  (-11)
#define EFAULT  (-9)
#define EINVAL  (-14)
#define EISDIR  (-16)
#define ENOENT  (-1)
#define ENOMEM  (-12)
#define ENOSPC  (-15)
#define ENOSYS  (-20)
#define EPERM   (-4)
#define EPIPE   (-6)

void *malloc(size_t n);
void  free(void *p);
size_t strlen(const char *s);
void *memset(void *d, int c, size_t n);
void *memcpy(void *d, const void *s, size_t n);
void  u32_to_dec(u32 v, char *out, u32 *len);
void  u64_to_hex(u64 v, char *out, u32 *len);
ssize_t puts(const char *s);
ssize_t putu32(u32 v);
ssize_t put_hex(u64 v);
void   exit(int code) __attribute__((noreturn));

/* ── E1-3: the process family — the shell's own surface ──
 *
 * fork/execve/wait4 over the internal ABI's arm numbers, with the
 * SAME errno identities the kernel answers (-errno as i64). The
 * wrappers add no policy: they are thin, honest trampolines so the
 * shell and the services stop hand-rolling this asm. argv/envp are
 * NUL-terminated pointer arrays ending in NULL, built by the caller
 * in ITS OWN data pages (the exec arm reads them before the point
 * of no return).
 */
i64   fork(void);
i64   execve(const char *path, char *const argv[], char *const envp[]);
i64   wait4(i64 pid, i32 *wstatus, i64 options);
i64   getpid(void);
i64   getppid(void);
i64   uname(struct aegis_utsname *buf);
i64   read(int fd, void *buf, size_t n);

/* readline: one line from fd 0 into buf (max n-1 bytes + NUL).
 * Returns the length (>= 0), or the negative errno. Blocks in the
 * READ arm exactly as the shell does; a line ends at '\n' (kept)
 * or EOF/buffer-full (no '\n'). Never scans past n. */
ssize_t readline(char *buf, size_t n);

#endif /* LIBAEGIS_H */
