/* libaegis-test.c — the libaegis acceptance program (E1-1).
 *
 * Proves the libc subset end to end AT RING 3:
 *   1. malloc/free: small blocks (the 512-B class) — 16 live
 *      pointers, distinct addresses, contents preserved across
 *      alloc/free churn (a use-after-free or a wrong-carving bug
 *      corrupts a neighbor and the checksum fails);
 *   2. a LARGE allocation (one dedicated mmap) — written, verified,
 *      freed (munmap's success is the kernel's own answer);
 *   3. the string family: strlen/memset/memcpy on a live buffer;
 *   4. the formatters: putu32/put_hex emit exactly the expected
 *      byte sequences (the lane greps them);
 *   5. stdout: puts rides WRITE(1).
 *
 * Exit 0 = every proof passed; each failure exits with its step
 * number (50..59) so a red boot names the broken layer.
 *
 * Report block (the step verifies after exit): the kernel-patched
 * config page is NOT used — this program is self-contained, and the
 * lane greps its STDOUT lines directly.
 */
#include "libaegis.h"

static u32 checksum(u8 *p, size_t n)
{
    u32 c = 0x9E3779B9u;
    for (size_t i = 0; i < n; i++)
        c = (c << 5) ^ (c >> 27) ^ p[i];
    return c;
}

void _start(void)
{
    /* ── 1. the SMALL class: 16 distinct pointers, churn ── */
    void *ptrs[16];
    u32 sums[16];
    for (u32 i = 0; i < 16; i++) {
        ptrs[i] = malloc(64 + (i & 7) * 32);
        if (!ptrs[i])
            exit(50);
        memset(ptrs[i], (int)(0x40 + i), 64);
        sums[i] = checksum((u8 *)ptrs[i], 64);
    }
    /* distinctness */
    for (u32 i = 0; i < 16; i++)
        for (u32 j = i + 1; j < 16; j++)
            if (ptrs[i] == ptrs[j])
                exit(51);
    /* free half, re-alloc: the recycled blocks must not disturb the
     * live halves (their checksums are the witness) */
    for (u32 i = 0; i < 16; i += 2)
        free(ptrs[i]);
    for (u32 i = 0; i < 8; i++) {
        void *p = malloc(100);
        if (!p)
            exit(52);
        memset(p, 0x5A, 100);
    }
    for (u32 i = 1; i < 16; i += 2)
        if (checksum((u8 *)ptrs[i], 64) != sums[i])
            exit(53);

    /* ── 2. the LARGE class: one dedicated mmap ── */
    u8 *big = (u8 *)malloc(8192);
    if (!big)
        exit(54);
    for (u32 i = 0; i < 8192; i += 7)
        big[i] = (u8)(i ^ 0xA5);
    u32 big_sum = checksum(big, 8192);
    memset(big + 4096, 0, 64); /* touch the second page */
    if (checksum(big, 8192) == big_sum)
        exit(55); /* the memset above MUST change the sum */
    free(big);

    /* ── 3. the string family ── */
    char buf[32];
    memcpy(buf, "aegis-libc-works", 16);
    if (strlen(buf) != 16)
        exit(56);
    memset(buf + 16, '!', 4);
    if (buf[19] != '!')
        exit(57);

    /* ── 4/5. the formatters + stdout ── */
    puts("[LIBC] malloc: 16 small blocks + churn verified (contents preserved)\n");
    puts("[LIBC] malloc: large 8-KiB block mapped, verified, freed\n");
    puts("[LIBC] string: strlen/memset/memcpy verified\n");
    puts("[LIBC] fmt: putu32(48879)="); putu32(48879); puts("\n");
    puts("[LIBC] fmt: put_hex(0xdeadbeefcafe)="); put_hex(0xdeadbeefcafeULL); puts("\n");
    puts("[LIBC] stdout: WRITE(1) live\n");

    /* ── 6. E1-3: the process family — fork + wait4 round-trip, the
     *      wrapper layer the shell consumes. The child exits 5; the
     *      parent's BLOCKING wait4 reaps it and checks the wstatus
     *      (5<<8). The child prints its own marker first so the lane
     *      sees BOTH roles ran. Then a second wait4 must answer
     *      -ECHILD (no child left) — the drain discipline, through
     *      the wrapper. */
    i64 fr = fork();
    if (fr < 0)
        exit(60);              /* the fork wrapper failed */
    if (fr == 0) {
        /* the child: the marker, then exit(5) — never returns */
        puts("[LIBC] fork: the child ran (wrapper path)\n");
        exit(5);
    }
    i32 ws = -1;
    i64 got = wait4(-1, &ws, 0);
    if (got < 0)
        exit(61);              /* the wait4 wrapper failed */
    if (ws != (5 << 8))
        exit(62);              /* wrong wstatus: the exit code or the encoding */
    i64 again = wait4(-1, &ws, 0);
    if (again != -10)          /* -ECHILD: the drain through the wrapper */
        exit(63);
    puts("[LIBC] fork/wait4: child reaped (wstatus 5<<8), ECHILD drained — the wrappers live\n");

    /* ── 6b. E2-1/ADR-0052: getpid — the caller's own pid, through
     *      the wrapper. Two shapes: the parent's answer is a positive
     *      pid (never an errno — a pid and the -errno identities
     *      cannot collide), and the CHILD's answer inside the fork
     *      above would differ (proven by the mode-13 blob's own
     *      probe; here the parent-side identity is the wrapper's
     *      contract). */
    i64 me = getpid();
    if (me <= 0)
        exit(64);              /* getpid answered an errno or zero */
    puts("[LIBC] getpid: the caller's own pid (positive, never an errno)\n");

    /* ── 7. E1-3: readline's EOF shape — fd 0 on the acceptance
     *      domain is the console; the spawn contract leaves it with
     *      no pending input, so the READ answers 0 (EOF) and
     *      readline returns an EMPTY line. The delimiter and
     *      buffer-bound paths need a live console session (the
     *      shell's lane exercises them); the EOF identity is the
     *      part THIS lane can prove. */
    char line[16];
    ssize_t ln = readline(line, sizeof(line));
    if (ln < 0)
        exit(64);              /* the read wrapper failed */
    /* The EOF shape (empty line) is the base lane's case; a lane
     * whose console carries pending input answers a LIVE line —
     * both prove the wrapper (negative = the hard failure). */
    if (ln == 0)
        puts("[LIBC] readline: EOF answers the empty line (0, NUL-terminated)\n");
    else
        puts("[LIBC] readline: a live console line, NUL-terminated (the delimiter path)\n");

    exit(0);
}
