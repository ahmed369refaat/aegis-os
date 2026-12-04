//! Ring-3 init blob (Phase 7, M3): PID 1's wait4 loop — the Unix init
//! pattern, proven end to end at CPL=3.
//!
//! The cast: PID 1 forks child A; A forks the grandchild B and
//! exit_group(7)s; B — orphaned the moment A dies — is REPARENTED to
//! PID 1 (ADR-0022 D7's `reparent_children`, live in the lib since
//! round K) and exit_group(33)s. Whichever order the dispatcher picks,
//! init's BLOCKING wait4(-1) loop reaps BOTH (the wstatus values are
//! the identity proof: 7<<8 is A, 33<<8 is the adopted orphan), and
//! the loop only ends when wait4 answers -ECHILD — no child left,
//! zombie or live. That drain loop IS init's job description; this
//! blob is the smallest honest version of it.
//!
//! One page of state: a PRIVATE mmap'd wstatus target, allocated
//! AFTER the fork (the CoW rule mode 13 pinned: fork marks every
//! shared page read-only in both tables — a fresh mmap after it is
//! parent-private RW). Counters ride r12 (A) / r13 (B).
//!
//! E1-2 (the service supervisor): the data page's first byte is the
//! MODE. Mode 0 (the base lanes' INIT_DATA) runs the original
//! two-children proof unchanged. Mode 1 is the SUPERVISOR: PID 1
//! runs the service ("/bin/sh") THREE times — fork, execve, blocking
//! wait4 reap, FORK AGAIN (the restart policy, the shape every
//! service manager from SysV init to systemd lives on) — asserting
//! each run's wstatus == 0 before respawning, then exits clean.
//! The restart is the slice's whole point: an init that launches a
//! service once is a launcher; one that reaps AND respawns on the
//! SAME pid-1 budget (one wstatus target mmap'd once, reused across
//! runs — the page stays parent-private because respawn forks do
//! demote it, so each reap's fork re-mmaps; the CoW rule, honored
//! per cycle) is a supervisor. Exit 0 = three supervised runs, each
//! verified; the 90..99 exits name the failing step as always.
//!
//! Every step checks the kernel's answer; the failure exits name
//! their step (90..95) so a red boot says where. Only a fully
//! drained loop with exactly one child of each exits 0.
//!
//! ABI: LINUX v1 (ADR-0003) — the supervisor declares it via
//! set_domain_abi (fork children inherit it). nr in RAX; args in
//! RDI, RSI, RDX, R10; RAX = result or -errno.
//!
//! E2-3 (the TABLE supervisor): mode 2 walks a DECLARATIVE service
//! table the kernel plants on the data page (the policy core's
//! `ServiceTable::encode`: count, then {budget, path_len, the
//! NUL-padded path} per service at stride 130). The walk is the
//! mode-1 cycle per service: fork → execve the TABLE's path →
//! fresh-mmap wstatus (the CoW rule) → blocking wait4 → wstatus 0 →
//! respawn to the budget → next service. The whole table verified
//! then exit_group(0); failure exits 83..86 (the table malformed, a
//! fork/mmap/wait failure), and a nonzero wstatus names the service
//! and its wstatus in one number (210 + index*10 + wstatus>>8). The
//! mode-2 exec child marshals the path from the record (data+0x100)
//! and builds argv itself — the table, not a hardcoded string, is
//! what runs.
#![no_std]

use core::arch::global_asm;

global_asm!(
    r#"
    .section .text.ring3,"ax"
    .globl _ring3_start
_ring3_start:
    /* E1-2: the data page's first byte selects the mode. The blob's
       image lives at 0x400000 and the data page at 0x403000 (the
       flat-blob contract) — one byte, zero ambiguity. */
    movzx eax, byte ptr [0x00403000]
    cmp eax, 1
    je 60f                         /* mode 1: the service supervisor */
    cmp eax, 2
    je 65f                         /* mode 2: the TABLE supervisor (E2-3) */
    cmp eax, 3
    je 75f                         /* mode 3: the PRODUCT supervisor (R1) */
    cmp eax, 4
    je 77f                         /* mode 4: the PRODUCT TABLE supervisor (R4) */
    /* mode 0: the original Phase-7 proof, unchanged */
    mov eax, 57                       /* fork() — nr 57: child A */
    syscall
    test rax, rax
    js 90f                            /* fork refused */
    jz 10f                            /* rax == 0: we are A */
    mov r15, rax                      /* init: A's pid (diagnostics) */
    /* The wstatus target must be PRIVATE (the CoW rule): a fresh
       mmap AFTER the fork is parent-private RW. */
    mov eax, 9                        /* mmap(0, 4096, RW, 0x22) — nr 9 */
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov r10d, 0x22
    syscall
    cmp rax, 0x1000
    jl 91f                            /* the wstatus mmap failed */
    mov r14, rax                      /* the wstatus target */
    xor r12d, r12d                    /* A reaped (wstatus 7<<8) */
    xor r13d, r13d                    /* B reaped (wstatus 33<<8) */
1:  mov eax, 61                       /* wait4(-1, ws, 0, 0) — nr 61:
                                          the BLOCKING reap. Parks while
                                          children run; a completion
                                          wakes it; ECHILD ends it. */
    mov rdi, -1
    mov rsi, r14
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, -10                      /* -ECHILD: the loop is drained */
    je 2f
    cmp rax, 3
    jl 92f                            /* an errno that is not ECHILD */
    mov ecx, dword ptr [r14]          /* the reaped child's wstatus */
    cmp ecx, 0x0700                   /* A's exit_group(7): WIFEXITED,
                                          WEXITSTATUS == 7 */
    jne 3f
    inc r12d
    jmp 1b
3:  cmp ecx, 0x2100                   /* B's exit_group(33): the adopted
                                          orphan crossed the boundary */
    jne 93f                           /* a wstatus we did not order */
    inc r13d
    jmp 1b
2:  cmp r12d, 1                       /* exactly one of each — no
                                          stray child, no double reap */
    jne 94f
    cmp r13d, 1
    jne 94f

    /* ── Phase 7: init launches the shell — the third child. The
       child execve("/bin/sh") and never returns; the parent's
       BLOCKING wait4 is the init-shape relationship. The shell
       exits 0 on a finished script AND on an idle console (~2 s
       without input — the base lanes' case), so both worlds reap a
       clean wstatus; anything else dies loudly. ── */
    mov eax, 57                       /* fork() — nr 57: the shell */
    syscall
    test rax, rax
    js 96f                            /* fork refused */
    jz 30f                            /* we are the exec child */
    mov r15, rax                      /* the shell's pid (diagnostics) */
    /* The CoW rule mode 13 pinned, applied to OURSELVES: THIS fork
       demoted the old wstatus page (r14, a private mmap made before
       this fork) to read-only in both tables — and the wait4 arm
       demands a WRITABLE wstatus target (-EFAULT otherwise, measured
       live: init died 34 = 20+EFAULT). A fresh mmap AFTER the fork
       is parent-private RW. */
    mov eax, 9                        /* mmap(0, 4096, RW, 0x22) — nr 9 */
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov r10d, 0x22
    syscall
    cmp rax, 0x1000
    jl 99f                            /* the wstatus mmap failed */
    mov r14, rax
4:  mov eax, 61                       /* wait4(-1, ws, 0, 0) — blocks
                                          while the shell runs; a
                                          reaped pid is POSITIVE, so
                                          the loop keeps waiting until
                                          ECHILD ends it (the drain
                                          discipline, again) */
    mov rdi, -1
    mov rsi, r14
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, -10                      /* ECHILD: the shell reaped, no
                                          children left */
    je 5f
    cmp rax, 3
    jge 6f                            /* a pid — check the wstatus */
    /* wait4 answered an errno that is not ECHILD: init exits
       20+|errno| so the kmain error line NAMES the refusal. */
    mov rdi, 20
    sub rdi, rax
    mov eax, 231
    syscall
6:  cmp dword ptr [r14], 0            /* the reaped child's wstatus:
                                          0 = the script ran or the
                                          console was idle — both
                                          clean. (An execve refusal
                                          lands here as 40+|errno|.) */
    jne 7f                            /* NONZERO: die naming the code —
                                          init exits 100+(wstatus>>8):
                                          142=execve ENOENT, 148=ENOEXEC,
                                          152=ENOMEM, 154=EFAULT (the
                                          child's 40+|errno| encoder),
                                          197=the shell's own 97 */
    jmp 4b                            /* wait again — ECHILD ends it */
5:  mov eax, 231                      /* exit_group(0): the loop
                                          drained clean AND the shell
                                          came home clean */
    xor edi, edi
    syscall

30: /* we are the exec child: build "/bin/sh" and argv in the data
       page (the arm reads the strings BEFORE the point of no
       return — the old image's pages), then execve. */
    movabs rax, 0x0068732f6e69622f    /* "/bin/sh\0" */
    mov qword ptr [0x00403000], rax
    mov dword ptr [0x00403008], 0x00006873 /* "sh\0\0" — argv[0] */
    mov qword ptr [0x00403010], 0x00403008 /* argv[0] -> "sh" */
    mov qword ptr [0x00403018], 0          /* argv[1] = NULL */
    mov eax, 59                       /* execve(path, argv, NULL) */
    mov rdi, 0x00403000
    mov rsi, 0x00403010
    xor edx, edx
    syscall                           /* never returns on success */
    /* execve refused — die NAMING the errno: the exit code is
       40 + |errno| (ENOENT=42, ENOEXEC=48, ENOMEM=52, EFAULT=54...),
       so init's error line says exactly which arm refused. */
    mov rdi, 40
    sub rdi, rax
    mov eax, 231
    syscall

10: /* we are A: fork the grandchild, then exit(7). B is born our
       child; our death orphans it — PID 1 must adopt it. */
    mov eax, 57                       /* fork() — nr 57: grandchild B */
    syscall
    test rax, rax
    js 95f                            /* A's fork refused */
    jz 20f                            /* rax == 0: we are B */
    mov eax, 231                      /* exit_group(7) — nr 231 */
    mov edi, 7
    syscall

20: /* we are B: the orphan. exit_group(33) — whether we die before
       or after our parent, PID 1's loop is the one that reaps us. */
    mov eax, 231
    mov edi, 33
    syscall

    /* ── the failure exits: the number names the step ── */
90: mov eax, 231
    mov edi, 90                       /* init's fork refused */
    syscall
91: mov eax, 231
    mov edi, 91                       /* the wstatus mmap failed */
    syscall
92: mov eax, 231
    mov edi, 92                       /* wait4 answered an errno != ECHILD */
    syscall
93: mov eax, 231
    mov edi, 93                       /* an unexpected wstatus */
    syscall
94: mov eax, 231
    mov edi, 94                       /* wrong reap counts */
    syscall
95: mov eax, 231
    mov edi, 95                       /* A's fork refused */
    syscall
    /* unreachable-here marker */
96: mov eax, 231
    mov edi, 96                       /* the shell fork refused, or
                                          execve("/bin/sh") refused */
    syscall
7:  /* the wstatus namer: exit 100 + (wstatus >> 8) */
    mov ecx, dword ptr [r14]
    shr ecx, 8
    add ecx, 100
    mov eax, 231
    mov edi, ecx
    syscall
97: mov eax, 231
    mov edi, 97                       /* the shell wait answered an
                                          errno that is not ECHILD */
    syscall
98: mov eax, 231
    mov edi, 98                       /* the shell's wstatus nonzero */
    syscall
99: mov eax, 231
    mov edi, 99                       /* the shell-wait wstatus mmap
                                          failed */
    syscall

    /* ── E1-2 mode 1: the service supervisor ──
       PID 1 runs "/bin/sh" THREE times. Each cycle: fork; the child
       execve's (never returns); the parent mmaps a FRESH wstatus
       target (the CoW rule: THIS fork demoted any earlier private
       page to read-only in both tables), then BLOCKING wait4(-1)
       reaps the run and ECHILD drains the cycle. wstatus 0 verified
       each time; three verified runs then exit_group(0). The
       restart IS the slice: reap-and-respawn on one budget. The
       mode-1 failure exits are 80/81/82 (their own labels — the
       90s belong to mode 0 and sit ABOVE this block, unreachable
       by a forward reference from here). */
60: xor r13d, r13d                 /* the run counter (0..2) */
    /* the shared wstatus target, mmap'd per cycle below */
61: /* ── cycle: fork the service ── */
    mov eax, 57                       /* fork() — nr 57 */
    syscall
    test rax, rax
    js 80f                            /* the fork refused */
    jz 70f                            /* rax == 0: the exec child */
    mov r15, rax                      /* the service's pid */
    /* the wstatus target: a fresh mmap AFTER the fork (parent-
       private RW — the CoW rule, every cycle) */
    mov eax, 9                        /* mmap(0, 4096, RW, 0x22) */
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov r10d, 0x22
    syscall
    cmp rax, 0x1000
    jl 81f                            /* the wstatus mmap failed */
    mov r14, rax
62: mov eax, 61                       /* wait4(-1, ws, 0, 0) — blocks
                                          while the service runs */
    mov rdi, -1
    mov rsi, r14
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, -10                      /* ECHILD: this cycle drained */
    je 63f
    cmp rax, 3
    jl 82f                            /* an errno that is not ECHILD */
    jmp 62b                           /* reap until ECHILD (the drain
                                          discipline — one service,
                                          but the loop does not
                                          assume it) */
63: cmp dword ptr [r14], 0            /* the run's wstatus: 0 = the
                                          script ran or the console
                                          was idle — both clean */
    jne 71f                           /* nonzero: the mode-1 namer */
    inc r13d                          /* one more VERIFIED run */
    cmp r13d, 3
    jl 61b                            /* the restart policy: fork the
                                          service AGAIN — the whole
                                          point of a supervisor */
    mov eax, 231                      /* exit_group(0): three runs,
                                          each reaped and verified */
    xor edi, edi
    syscall

71: /* mode 1's wstatus namer: exit 200 + (wstatus >> 8) — the 2xx
       range cannot collide with mode 0's 1xx namer, so a red boot
       names the MODE and the wstatus in one number. */
    mov ecx, dword ptr [r14]
    shr ecx, 8
    add ecx, 200
    mov eax, 231
    mov edi, ecx
    syscall

70: /* the exec child: build "/bin/sh" + argv in the data page, then
       execve. The arm reads the strings BEFORE the point of no
       return (the old image's pages). */
    movabs rax, 0x0068732f6e69622f    /* "/bin/sh\0" */
    mov qword ptr [0x00403000], rax
    mov dword ptr [0x00403008], 0x00006873 /* "sh\0\0" — argv[0] */
    mov qword ptr [0x00403010], 0x00403008 /* argv[0] -> "sh" */
    mov qword ptr [0x00403018], 0          /* argv[1] = NULL */
    mov eax, 59                       /* execve(path, argv, NULL) */
    mov rdi, 0x00403000
    mov rsi, 0x00403010
    xor edx, edx
    syscall                           /* never returns on success */
    /* execve refused — die NAMING the errno: 40 + |errno| */
    mov rdi, 40
    sub rdi, rax
    mov eax, 231
    syscall

    /* ── mode 1's own failure exits (80..82 — see the block comment
       above: the 90s are mode 0's and sit above this text) ── */
80: mov eax, 231
    mov edi, 80                       /* mode 1: the service fork
                                          refused */
    syscall
81: mov eax, 231
    mov edi, 81                       /* mode 1: the wstatus mmap
                                          failed */
    syscall
82: mov eax, 231
    mov edi, 82                       /* mode 1: the wait4 answered an
                                          errno that is not ECHILD */
    syscall

    /* ── E2-3 mode 2: the TABLE supervisor ──
       PID 1 walks a DECLARATIVE service table planted on its data
       page by the kernel (the policy core's ServiceTable::encode —
       the layout the host tests pin): byte 0 = count, then per
       service: budget at +0, path_len at +1, the NUL-padded path at
       +2, deps as little-endian u16 x2 at +130, stride 134 (the
       E4-1 wire). The walker IGNORES the deps fields — the kernel
       reorders the table BEFORE the encode (policy in the core,
       mechanism in the blob), so the walk order IS the dependency
       order by construction. For each service, fork, the exec child execve's the
       TABLE's path (not a hardcoded string) → the parent mmaps a
       FRESH wstatus target (the CoW rule, per cycle) → blocking
       wait4 reaps → wstatus 0 verified → [the E3-1b restart backoff:
       a 50 ms nanosleep before the next fork] → respawn until the
       budget. The whole run: every service's every run verified,
       then exit_group(0). Failure exits 83..86 (mode 2's own range):
       83 the table is malformed (count 0 or beyond 8), 84 a fork
       refused, 85 a wstatus mmap failed, 86 a wait4 errno that is
       not ECHILD. A nonzero wstatus names the service and wstatus:
       exit 210 + service_index*10 + (wstatus >> 8) — the 2xx range
       stays clear of mode 0's 1xx and mode 1's 200+namer. */
65: xor r13d, r13d                 /* r13: the service index (0..count-1) */
    /* the table's header: count at data+1 (the mode byte is +0) */
    movzx eax, byte ptr [0x00403001]
    test eax, eax
    jz 83f                            /* an empty table is malformed */
    cmp eax, 8
    ja 83f                            /* beyond MAX_SERVICES */
    mov r10d, eax                     /* r10: the service count */
    /* r11: the service record's base = data + 1 + index*130 */
    mov r11, 0x00403002
67: /* ── one service: r11 points at its record ── */
    xor r12d, r12d                 /* r12: the run counter (0..budget-1) */
    movzx ebx, byte ptr [r11]         /* the budget */
    test ebx, ebx
    jz 83f                            /* a zero budget is malformed */
    /* copy the path into the exec area at data+0x600 (the record's
       NUL-padded 128 bytes are already a C string in place — but the
       exec child needs argv built too, so marshal here: path at
       data+0x600, argv[0] pointing at it). movsb copies RSI -> RDI:
       the SOURCE is the record's path bytes, the DESTINATION is the
       exec area (the E2-3 open bug was exactly this pair swapped —
       it copied the empty exec area over the record and execve'd a
       zero path, ENOENT). */
    lea rsi, [r11 + 2]                /* SOURCE: the record's path bytes */
    mov rdi, 0x00403600               /* DEST: the exec path area (past the table image: encode occupies 0x403001..0x403106 for 8 services max; 0x403600 is clear) */
    mov rcx, 128
    rep movsb
68: /* ── one run: fork the service ── */
    mov eax, 57                       /* fork() — nr 57 */
    syscall
    test rax, rax
    js 84f                            /* the fork refused */
    jz 72f                            /* rax == 0: the exec child */
    /* the wstatus target: a fresh mmap AFTER the fork (the CoW rule
       — the run counter rides r12 across cycles) */
    mov eax, 9                        /* mmap(0, 4096, RW, 0x22) */
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov r10d, 0x22
    syscall
    cmp rax, 0x1000
    jl 85f                            /* the wstatus mmap failed */
    mov r14, rax
69: mov eax, 61                       /* wait4(-1, ws, 0, 0) — blocks */
    mov rdi, -1
    mov rsi, r14
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, -10                      /* ECHILD: this run drained */
    je 70f
    cmp rax, 3
    jl 86f                            /* an errno that is not ECHILD */
    jmp 69b                           /* reap until ECHILD */
70: cmp dword ptr [r14], 0            /* the run's wstatus must be 0 */
    jne 73f                           /* nonzero: mode 2's namer */
    inc r12d                          /* one more VERIFIED run */
    cmp r12d, ebx
    jge 751f                          /* the budget is complete — skip the backoff (no sleep after the LAST run) */
    /* ── the restart backoff (E3-1b / ADR-0053's named residual):
       sleep 50 ms BEFORE forking this service again. A supervisor
       that respawns instantly hammers a failing service (and the
       fork queue); the backoff paces the restart without touching
       the table format — the budget field already bounds the runs.
       nanosleep(2) nr 35: req at data+0x700 (tv_sec=0, tv_nsec=
       50,000,000), rem at data+0x710 (the kernel's remaining-time
       out-param — never examined; an interrupted sleep just paces
       the NEXT cycle). A refused sleep is NOT fatal: pacing is
       policy, not correctness — the walk continues whatever the
       kernel answers. */
    mov qword ptr [0x00403700], 0     /* tv_sec = 0 */
    mov rax, 50000000
    mov qword ptr [0x00403708], rax   /* tv_nsec = 50 ms */
    mov eax, 35                       /* nanosleep(&req, &rem) */
    mov rdi, 0x00403700
    mov rsi, 0x00403710
    syscall
751: cmp r12d, ebx
    jl 68b                            /* the restart policy: fork AGAIN (after the backoff) */
    /* this service's budget is complete — advance to the next */
    inc r13d
    cmp r13d, r10d
    jge 74f                           /* the table is done */
    add r11, 134                      /* the next record (the E4-1
                                          wire: budget 1 + path_len 1
                                          + path 128 + deps 4) */
    jmp 67b
74: mov eax, 231                      /* exit_group(0): the whole table
                                          walked, every run verified */
    xor edi, edi
    syscall

73: /* mode 2's wstatus namer: 210 + index*10 + (wstatus >> 8) */
    mov ecx, dword ptr [r14]
    shr ecx, 8
    mov eax, r13d
    imul eax, eax, 10
    add eax, 210
    add ecx, eax
    mov eax, 231
    mov edi, ecx
    syscall

72: /* the exec child: argv[0] points at the marshalled path (data
       +0x600), argv[1] = NULL; execve the TABLE's path */
    mov qword ptr [0x00403680], 0x00403600 /* argv[0] -> the path */
    mov qword ptr [0x00403688], 0          /* argv[1] = NULL */
    mov eax, 59                       /* execve(path, argv, NULL) */
    mov rdi, 0x00403600
    mov rsi, 0x00403680
    xor edx, edx
    syscall                           /* never returns on success */
    /* execve refused — die NAMING the errno: 50 + |errno| */
    mov rdi, 50
    sub rdi, rax
    mov eax, 231
    syscall

    /* ── mode 2's own failure exits (83..86) ── */
83: mov eax, 231
    mov edi, 83                       /* mode 2: the table is malformed
                                          (count 0 / > 8 / zero budget) */
    syscall
84: mov eax, 231
    mov edi, 84                       /* mode 2: a service fork refused */
    syscall
85: mov eax, 231
    mov edi, 85                       /* mode 2: a wstatus mmap failed */
    syscall
86: mov eax, 231
    mov edi, 86                       /* mode 2: a wait4 errno that is
                                          not ECHILD */
    syscall

    /* == R1 (the product-runtime round): mode 3 - the PRODUCT
       supervisor, PID 1's long-lived shape. The E1-2 proof ran a
       BUDGET (3 runs, then exit); the product runs FOREVER: one
       service child at a time, fork -> child execve("/bin/sh") ->
       parent BLOCKING wait4(-1) -> reap -> FORK AGAIN, forever.
       Orphan reaping rides the same wait4(-1): any child the
       wider world reparents to PID 1 is consumed by the same
       loop. exit_group NEVER runs on the success path: PID 1
       exits only on an explicit kernel shutdown, which does not
       exist yet (R1's own boundary - the loop IS the product).
       Failure exits 87/88/89 name themselves; a wstatus that is
       not clean still respawns (a crashed service is RESTARTED,
       not fatal - the supervisor's whole job). The marker prints
       ONCE (the first completed cycle), then the loop goes quiet
       - the log stays readable, the machine stays alive. */
75: xor r13d, r13d                 /* completed cycles (marker gate) */
750: /* -- the forever cycle -- */
    mov eax, 57                       /* fork() - nr 57 */
    syscall
    test rax, rax
    js 87f                            /* the fork refused */
    jz 76f                            /* rax == 0: the exec child */
    /* parent: fresh wstatus mmap AFTER the fork (the CoW rule,
       every cycle - mode 1's measured lesson) */
    mov eax, 9                        /* mmap(0, 4096, RW, 0x22) */
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov r10d, 0x22
    syscall
    cmp rax, 0x1000
    jl 88f                            /* the wstatus mmap failed */
    mov r14, rax
751: mov eax, 61                       /* wait4(-1, ws, 0, 0) - the
                                          BLOCKING reap; orphan
                                          reparents arrive on the
                                          same arm */
    mov rdi, -1
    mov rsi, r14
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, -10                      /* ECHILD: drained (should not
                                          happen with the service
                                          running, but the loop does
                                          not assume it) */
    je 750b                           /* refork immediately */
    cmp rax, 3
    jl 89f                            /* an errno that is not ECHILD */
    /* the reaped wstatus: any value - a crashed service
       restarts; the count only gates the marker */
    inc r13d
    cmp r13d, 1
    jne 750b                          /* the marker fires once */
    mov eax, 1                        /* write(1, msg, len) - the
                                          product-up marker */
    mov edi, 1
    mov rsi, 0x00403700
    mov edx, 68
    syscall
    jmp 750b                          /* forever - the product loop */
76: /* the exec child: build "/bin/sh" + argv at 0x403740..
       (PAST the marker string, 0x403700+46) */
    mov rax, 0x0068732f6e69622f       /* "/bin/sh\0" */
    mov qword ptr [0x00403740], rax
    mov qword ptr [0x00403780], 0x00403740 /* argv[0] -> path */
    mov qword ptr [0x00403788], 0     /* argv[1] = NULL */
    mov eax, 59                       /* execve(path, argv, NULL) */
    mov rdi, 0x00403740
    mov rsi, 0x00403780
    xor edx, edx
    syscall                           /* never returns on success */
    /* execve refused - the child dies NAMING the errno; the
       parent sees the wstatus and respawns (50 + |errno|) */
    mov rdi, 50
    sub rdi, rax
    mov eax, 231
    syscall

    /* -- mode 3's own failure exits (87..89) -- */
87: mov eax, 231
    mov edi, 87                       /* mode 3: a service fork
                                          refused */
    syscall
88: mov eax, 231
    mov edi, 88                       /* mode 3: a wstatus mmap
                                          failed */
    syscall
89: mov eax, 231
    mov edi, 89                       /* mode 3: a wait4 errno that is
                                          not ECHILD */
    syscall

    /* == R4 (the product-runtime round): mode 4 - the PRODUCT
       TABLE supervisor. Mode 2 walked a ServiceTable ONCE under
       budgets and exited (the E2-3/E4-1 PROOF shape); mode 3 ran a
       single hardcoded service forever (R1's product shape). This
       mode is the two joined: the table's topologically-ordered
       services (the kernel writes the walk order into the data page
       at spawn - the DEPENDENCY DAG discipline), each forked from
       its own /bin path, reaped, RESTARTED, the whole table cycled
       FOREVER. The budget field is honored as the minimum-verified-
       runs FLOOR, not a ceiling: a product service runs until the
       machine stops. The restart backoff (E3-1b's 50 ms pacing)
       rides between runs; a nonzero wstatus still restarts (a
       crashed service is the supervisor's JOB). The cycle marker
       prints once (the first completed cycle), so a live product
       log stays readable. Orphans ride the same wait4(-1).
       exit_group NEVER runs on the success path (failure exits
       90..94 name themselves).
       REGISTER DISCIPLINE (the round's own lesson, found live):
       SYSRET loads RFLAGS into R11 on every syscall return - r11 is
       NOT preserved across syscalls in this kernel (r10 IS restored
       from the frame on the plain path, but the PARKED resume paths
       are free to differ). Mode 4 therefore keeps ALL loop state in
       CALLEE-SAVED registers only - rbx (the record cursor), r12
       (the run counter), r13 (the budget floor), r14 (the wstatus
       page), r15 (the services-remaining count) - and re-reads the
       count/records from the data page at every rewind. The cycle
       counter lives in the data page at 0x7ff (the marker gate)
       rather than a register. Data-page layout mirrors mode 2:
       mode byte at 0, count at +1, the records at +2.. (the E4-1
       wire, stride 134), the exec marshal area at 0x600, the
       nanosleep req/rem at 0x700, the marker string at 0x760, the
       cycle counter byte at 0x7ff. */
77: /* == the forever TABLE cycle (770: the rewind target) == */
770: movzx eax, byte ptr [0x00403001]  /* the service count */
    test eax, eax
    jz 90f                            /* an empty table is malformed */
    cmp eax, 8
    ja 90f                            /* beyond MAX_SERVICES */
    mov r15d, eax                     /* r15 (callee-saved): services
                                          remaining this cycle */
    mov ebx, 0x00403002               /* rbx (callee-saved): record 0 */
771: /* == one service (rbx at its record) == */
    xor r12d, r12d                 /* r12: verified runs this cycle */
    movzx r13d, byte ptr [rbx]        /* r13: the budget FLOOR */
    /* marshal the path to the exec area (mode 2's exact lesson:
       SOURCE is the record, DEST is 0x403600) */
    lea rsi, [rbx + 2]
    mov rdi, 0x00403600
    mov rcx, 128
    rep movsb
772: /* == one run: fork the service == */
    /* R8 (boot latency): the LAST service of the FIRST cycle prints
       the services-up marker the moment it is FORKED — "up" means the
       spawn path completed, not "one full cycle later" (the old spot
       sat behind two 50 ms pacing sleeps + the shell's idle budget:
       a 1.7 s marker for services that were live at 0.08 s). The
       0x7ff counter gates it to once per boot exactly like the old
       778 block did. Cycles >= 2 and any restart keep the old 778
       behavior (that path never fires again: the counter is at 2+). */
    cmp r15d, 1
    jne 578f
    cmp byte ptr [0x004037ff], 0
    jne 578f
    mov eax, 1                        /* write(1, marker, 83) — the
                                          services-up marker, from the
                                          data page the kernel filled
                                          at spawn (every blob
                                          message's contract). G2/B4:
                                          the marker grew to 83 bytes
                                          (three services: pkg, sh,
                                          keepalive) — 0x760+83 =
                                          0x7b3, clear of the 0x7ff
                                          cycle counter. */
    mov edi, 1
    mov rsi, 0x00403760
    mov edx, 83
    syscall
    /* the raw write return lives at 0x4037b8 (clear of the 0x7b3
     * marker end) — the kernel prints the verdict line below once
     * per boot from the data page; the audit hunt's last probe. */
    mov qword ptr [0x004037b8], rax
578: mov eax, 57                       /* fork() - nr 57 */
    syscall
    test rax, rax
    js 91f                            /* the fork refused */
    jz 78f                            /* rax == 0: the exec child */
    /* the wstatus target: a fresh mmap AFTER the fork (the CoW rule,
       every run) */
    mov eax, 9                        /* mmap(0, 4096, RW, 0x22) */
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov r10d, 0x22
    syscall
    cmp rax, 0x1000
    jl 92f                            /* the wstatus mmap failed */
    mov r14, rax                      /* r14 (callee-saved): the page */
773: mov eax, 61                       /* wait4(-1, ws, 0, 0) - the
                                          BLOCKING reap; orphans arrive
                                          on the same arm */
    mov rdi, -1
    mov rsi, r14
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, -10                      /* ECHILD: drained */
    je 774f
    cmp rax, 3
    jl 93f                            /* an errno that is not ECHILD */
    jmp 773b                          /* reap until ECHILD */
774: cmp dword ptr [r14], 0           /* the run's wstatus */
    jne 775f                         /* nonzero: the service crashed -
                                          restart it (never fatal) */
    inc r12d                          /* one more VERIFIED run */
    cmp r12d, r13d
    jl 776f                           /* the budget FLOOR is not met yet */
775: /* the floor is met (or the run crashed): pace, then ADVANCE -
       the table's OTHER services get their turns; the cycle wraps
       back here through 770 (a product service runs until the
       machine stops - the WRAPPER is the restart policy) */
    mov qword ptr [0x00403700], 0     /* tv_sec = 0 */
    mov rax, 50000000
    mov qword ptr [0x00403708], rax   /* tv_nsec = 50 ms (E3-1b) */
    mov eax, 35                       /* nanosleep(&req, &rem) */
    mov rdi, 0x00403700
    mov rsi, 0x00403710
    syscall
    jmp 777f                          /* the SERVICE-ADVANCE arm */
776: /* the floor is not met: pace, then the next run */
    mov qword ptr [0x00403700], 0
    mov rax, 50000000
    mov qword ptr [0x00403708], rax
    mov eax, 35
    mov rdi, 0x00403700
    mov rsi, 0x00403710
    syscall
    jmp 772b

    /* == the SERVICE-ADVANCE arm: rbx sits at the record just
       completed (callee-saved: it survived every syscall above) == */
777: add ebx, 134                     /* the next record (the E4-1
                                          wire: budget 1 + path_len 1
                                          + path 128 + deps 4) */
    dec r15d                          /* one fewer service left this
                                          cycle */
    jz 778f                          /* the table's END: the cycle
                                          completed */
    jmp 771b                          /* the next service in the
                                          walk order */
778: /* == one TABLE cycle complete: the marker block is retired —
          R8 moved the services-up print to the fork of the LAST
          service (label 772; see its comment). The counter gate
          lives there now; this block only counts the cycle. == */
    inc byte ptr [0x004037ff]
779: jmp 770b                         /* the FOREVER table cycle:
                                          rewind to the table head
                                          and run every service again */
78: /* the exec child: argv[0] at the marshalled path (data+0x600) */
    mov qword ptr [0x00403680], 0x00403600 /* argv[0] -> the path */
    mov qword ptr [0x00403688], 0          /* argv[1] = NULL */
    mov eax, 59                       /* execve(path, argv, NULL) */
    mov rdi, 0x00403600
    mov rsi, 0x00403680
    xor edx, edx
    syscall                           /* never returns on success */
    /* execve refused - die NAMING the errno: 50 + |errno|; the
       parent sees the wstatus and restarts the service */
    mov rdi, 50
    sub rdi, rax
    mov eax, 231
    syscall

    /* -- mode 4's own failure exits (90..93), defined AFTER the mode-4
       body so its forward refs (90f..93f) resolve -- */
90: mov eax, 231
    mov edi, 90                       /* mode 4: the table is malformed */
    syscall
91: mov eax, 231
    mov edi, 91                       /* mode 4: a service fork refused */
    syscall
92: mov eax, 231
    mov edi, 92                       /* mode 4: a wstatus mmap failed */
    syscall
93: mov eax, 231
    mov edi, 93                       /* mode 4: a wait4 errno != ECHILD */
    syscall

"#,
);
