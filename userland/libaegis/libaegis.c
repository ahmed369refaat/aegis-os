/* libaegis.c — the AegisOS libc subset (E1-1).
 *
 * malloc: a first-fit free list over page-granular arenas taken from
 * the kernel's mmap. Two size classes keep it honest and small:
 *   - SMALL (<= 512 B): 4-KiB arena pages carved into fixed 512-B
 *     blocks — O(1) alloc/free, no fragmentation possible within a
 *     block, and the block header doubles as the free-list link.
 *   - LARGE (> 512 B): one dedicated mmap per allocation, rounded up
 *     to pages — free returns the pages to the kernel wholesale.
 * The free list is singly linked through the block headers; malloc
 * NEVER grows the arena unless no free block fits (fail-closed: an
 * mmap failure returns NULL, it never panics).
 *
 * stdio: puts/putu32/put_hex over the WRITE syscall (fd 1), with a
 * private 64-byte formatting buffer — no locks (single-threaded
 * ring 3 by design), no buffering beyond one write per call.
 */
#include "libaegis.h"

/* ── string / memory ── */

size_t strlen(const char *s)
{
    size_t n = 0;
    while (s && s[n])
        n++;
    return n;
}

void *memset(void *d, int c, size_t n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = (u8)c;
    return d;
}

void *memcpy(void *d, const void *s, size_t n)
{
    u8 *dp = (u8 *)d;
    const u8 *sp = (const u8 *)s;
    while (n--)
        *dp++ = *sp++;
    return d;
}

/* ── formatting (fixed width, no printf machinery) ── */

void u32_to_dec(u32 v, char *out, u32 *len)
{
    char tmp[10];
    u32 n = 0;
    if (v == 0)
        tmp[n++] = '0';
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (u32 i = 0; i < n; i++)
        out[i] = tmp[n - 1 - i];
    *len = n;
}

void u64_to_hex(u64 v, char *out, u32 *len)
{
    static const char digits[] = "0123456789abcdef";
    char tmp[16];
    u32 n = 0;
    if (v == 0)
        tmp[n++] = '0';
    while (v > 0) {
        tmp[n++] = digits[v & 0xF];
        v >>= 4;
    }
    for (u32 i = 0; i < n; i++)
        out[i] = tmp[n - 1 - i];
    *len = n;
}

/* ── stdio subset ── */

ssize_t puts(const char *s)
{
    size_t n = strlen(s);
    if (n == 0)
        return 0;
    return (ssize_t)sys6(SYS_WRITE, 1, (i64)s, (i64)n, 0, 0);
}

ssize_t putu32(u32 v)
{
    char buf[10];
    u32 n = 0;
    u32_to_dec(v, buf, &n);
    return (ssize_t)sys6(SYS_WRITE, 1, (i64)buf, (i64)n, 0, 0);
}

ssize_t put_hex(u64 v)
{
    char buf[16];
    u32 n = 0;
    u64_to_hex(v, buf, &n);
    return (ssize_t)sys6(SYS_WRITE, 1, (i64)buf, (i64)n, 0, 0);
}

void exit(int code)
{
    sys6(SYS_EXIT, (i64)(u32)code, 0, 0, 0, 0);
    for (;;)
        __asm__ volatile("hlt");
}

/* ── malloc / free ── */

/* the SMALL block size and per-arena count */
#define BLK      512
#define ARENA_SZ 4096
#define ARENA_BLKS ((ARENA_SZ - 16) / BLK) /* 16 B arena header */

/* a small block: [in_use u32][pad u32][payload 504 B]. Free blocks
 * link through their first payload word. */
typedef struct blk_hdr {
    u32 in_use;
    u32 pad;
} blk_hdr;

/* an arena: [next arena ptr][block heads...] — carved once. */
typedef struct arena_hdr {
    struct arena_hdr *next;
} arena_hdr;

static arena_hdr *arenas = 0;
static blk_hdr *free_head = 0;

static int arena_grow(void)
{
    /* one page from the kernel; fail-closed to the caller */
    i64 pg = sys6(SYS_MMAP, 0, ARENA_SZ, 3 /* RW */, 0, 0);
    if (pg < 0)
        return 0;
    u8 *base = (u8 *)pg;
    arena_hdr *ar = (arena_hdr *)base;
    ar->next = arenas;
    arenas = ar;
    /* carve the blocks after the 16-B arena header, chain them onto
     * the free list (newest first — LIFO keeps hot blocks cached) */
    u8 *p = base + 16;
    for (u32 i = 0; i < ARENA_BLKS; i++, p += BLK) {
        blk_hdr *b = (blk_hdr *)p;
        b->in_use = 0;
        b->pad = 0;
        *(blk_hdr **)(p + sizeof(blk_hdr)) = free_head;
        free_head = b;
    }
    return 1;
}

void *malloc(size_t n)
{
    if (n == 0)
        return 0;
    if (n > BLK - sizeof(blk_hdr)) {
        /* LARGE: one dedicated mmap, rounded to pages. The block
         * header rides the first 16 bytes of the FIRST page so free
         * can tell large from small without any side table. */
        size_t pages = (n + sizeof(blk_hdr) + ARENA_SZ - 1) / ARENA_SZ;
        i64 pg = sys6(SYS_MMAP, 0, (i64)pages * ARENA_SZ, 3, 0, 0);
        if (pg < 0)
            return 0;
        blk_hdr *b = (blk_hdr *)pg;
        b->in_use = 0xFFFF; /* the LARGE marker */
        b->pad = (u32)pages;
        return (u8 *)pg + sizeof(blk_hdr);
    }
    /* SMALL: first-fit off the free list, growing once if empty */
    if (!free_head && !arena_grow())
        return 0;
    blk_hdr *b = free_head;
    free_head = *(blk_hdr **)((u8 *)b + sizeof(blk_hdr));
    b->in_use = 1;
    return (u8 *)b + sizeof(blk_hdr);
}

void free(void *p)
{
    if (!p)
        return;
    blk_hdr *b = (blk_hdr *)((u8 *)p - sizeof(blk_hdr));
    if (b->in_use == 0xFFFF) {
        /* LARGE: return the pages wholesale */
        sys6(5 /* SYS_MUNMAP */, (i64)b, (i64)b->pad * ARENA_SZ, 0, 0, 0);
        return;
    }
    b->in_use = 0;
    *(blk_hdr **)((u8 *)b + sizeof(blk_hdr)) = free_head;
    free_head = b;
}

/* ── E1-3: the process family — thin trampolines over the internal
 * ABI's arms. No policy, no allocation, no errno translation: the
 * kernel's -errno IS the return value (the identities the callers
 * already switch on). ── */

i64 fork(void)
{
    return sys6(SYS_FORK, 0, 0, 0, 0, 0);
}

i64 execve(const char *path, char *const argv[], char *const envp[])
{
    /* envp is accepted but unused: this kernel's exec arm takes no
     * environment (the spawned-domain contract) — NULL keeps the
     * shape honest for callers that pass one. */
    (void)envp;
    return sys6(SYS_EXEC, (i64)path, (i64)argv, 0, 0, 0);
}

i64 wait4(i64 pid, i32 *wstatus, i64 options)
{
    return sys6(SYS_WAIT, pid, (i64)wstatus, options, 0, 0);
}

/* E2-1/ADR-0052: the pid arm exists — internal 37, past the
 * 33..36 collision belt (the K22 lesson; see ABI-VERSION). The
 * wrapper is the same thin trampoline as its family: the kernel's
 * answer IS the value (a pid is never negative, so the -errno
 * identities cannot collide). */

i64 getpid(void)
{
    return sys6(SYS_GETPID, 0, 0, 0, 0, 0);
}

/* E5-1/ADR-0054: the parent arm — same thin trampoline; 0 names
 * "no parent" (supervisor-created, or an orphan the dead init left
 * behind), which the -errno identities cannot collide with. */
i64 getppid(void)
{
    return sys6(SYS_GETPPID, 0, 0, 0, 0, 0);
}

/* E5-2/ADR-0054: uname — one page-checked pointer, 390 bytes out.
 * 0 on success, the negative errno otherwise (EFAULT on a partial
 * mapping). */
i64 uname(struct aegis_utsname *buf)
{
    return sys6(SYS_UNAME, (i64)buf, 0, 0, 0, 0);
}

i64 read(int fd, void *buf, size_t n)
{
    return sys6(SYS_READ, fd, (i64)buf, (i64)n, 0, 0);
}

ssize_t readline(char *buf, size_t n)
{
    if (!buf || n == 0)
        return 0;
    size_t got = 0;
    while (got + 1 < n) {
        char c;
        i64 r = sys6(SYS_READ, 0, (i64)&c, 1, 0, 0);
        if (r < 0)
            return (ssize_t)r;  /* the kernel's own errno */
        if (r == 0)
            break;              /* EOF: the line ends without '\n' */
        buf[got++] = c;
        if (c == '\n')
            break;              /* the line delimiter (kept) */
    }
    buf[got] = 0;
    return (ssize_t)got;
}
