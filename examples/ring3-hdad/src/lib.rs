//! Ring-3 AUDIO DRIVER DOMAIN (P3-2, ADR-0040): the Intel HD Audio
//! controller (ich9, 8086:293e) driven at CPL=3 — the first audio driver
//! in the tree, written at ring 3 from the start. Every register access
//! is a `SYS_DEVREG` message to the ring-0 device core; the driver code
//! cannot even NAME a register outside its registered BAR0 window: the
//! probe of an UNREGISTERED region and the probe of the first offset
//! PAST the window must both come back refused — the window probe
//! counted by the core.
//!
//! The driver does what a real HDA driver does, in the real order:
//! controller reset (CRST 0 -> 1), the codec-present bitmap, the CORB /
//! RIRB pair on its OWN page, the codec walk over the verb ring (vendor
//! id, node counts, widget types, the pin's connection list), the DAC
//! bound to stream 4 (channel id + stream format, both read back), the
//! output pin enabled, the output stream descriptor 4 (OUT0) reset,
//! formatted, pointed at a 2-entry BDL on its OWN page with a DMA
//! position buffer, RUN, and the engine's LPIB watched until it has
//! wrapped the ring eight times — the codec's timer is pulling the
//! samples out of the domain's two buffer pages. Then stop, and the
//! rings go quiet.
//!
//! Invariants (the flat-blob contract): position-dependent code at the
//! layout's code base, one data page at 0x403000 plus two sample pages
//! at 0x404000 / 0x405000:
//!
//! ```text
//! 0x403000  CORB      (256 × 4 B; the device reads rp+1 first — verb k
//!                       sits at +4k, the write pointer IS the verb count)
//! 0x403400  RIRB      (response k at +0x400 + 8k; the live area is the
//!                       first 64 entries, one verb one response)
//! 0x403600  BDL       (2 × 16 B: buf0 pa / 4096 / 0, buf1 pa / 4096 / 0)
//! 0x403700  DPL       (the DMA position buffer, 8 B per stream; OUT0 = +0x720)
//! 0x403800  u64 page_pa        (kernel-patched)
//! 0x403808  u64 buf0_pa        (kernel-patched)
//! 0x403810  u64 buf1_pa        (kernel-patched)
//! 0x403818  u64 window_len     (kernel-patched: the registered BAR0 length)
//! 0x403820  u64 handshake      (report: 1 = the CORB/RIRB pair answered)
//! 0x403828  u64 vendor_id      (report: the codec's VENDOR_ID)
//! 0x403830  u64 root_nodes     (report: root NODE_COUNT)
//! 0x403838  u64 afg_nodes      (report: AFG NODE_COUNT)
//! 0x403840  u64 widget_types   (report: WCAP type nibbles, nid 2 | 3<<8 | 4<<16 | 5<<24)
//! 0x403848  u64 pin_conn       (report: the output pin's connection list entry 0)
//! 0x403850  u64 gcap           (report: GCAP)
//! 0x403858  u64 statests       (report: STATESTS before the clear)
//! 0x403860  u64 conv_rb        (report: GET_CONV on the DAC)
//! 0x403868  u64 fmt_rb         (report: GET_STREAM_FORMAT on the DAC)
//! 0x403870  u64 amp_rb         (report: GET_AMP_GAIN_MUTE, left/output)
//! 0x403878  u64 passes         (report: the LPIB wraps seen)
//! 0x403880  u64 lpib_samples   (report: the last four pre-wrap positions, 4 × 16 bits)
//! 0x403888  u64 dpib_last      (report: the position buffer's OUT0 dword, from the page)
//! 0x403890  u64 progress       (report: the last completed step)
//! 0x403898  u64 last_reg       (report: the last register read at a failure)
//! 0x4038A0  u64 refused_probe  (report: 2 = both containment probes refused)
//! 0x4038A8  u64 stopped        (report: 1 = the stream stopped cleanly)
//! 0x4038B0  u64 rirb_wp        (report: RIRBWP at the end = the verbs answered)
//! 0x4038B8  u64 pinctl_rb      (report: GET_PIN_WIDGET_CONTROL on the output pin)
//! 0x4038C0  u64 ftype          (report: the AFG's FUNCTION_TYPE)
//! 0x4038C8  u64 cfg_default    (report: the output pin's config default)
//! ```
//!
//! The sample pages: 16-bit stereo at 48 kHz, identical left/right —
//! page 0 a 1.5-kHz square (period 32 frames: 16 × +8000, 16 × −8000),
//! page 1 a 3-kHz square (period 16: 8/8). One ring = 2048 frames.
//!
//! Register widths: the core serves 1/2/4/8-byte reads and 2/4/8-byte
//! writes; the model dispatches by the access's START address, and a
//! 1-byte read is synthesized from the dword at `off & !3` — so the
//! byte registers above a dword's low byte (VMAJ at 0x03, the STS bytes)
//! would read back WRONG through the core. This driver reads no 1-byte
//! register: GCAP at 0x00 is the controller witness, and the byte-sized
//! CORBCTL / RIRBCTL are written with 2-byte stores whose high byte the
//! model masks off.
//!
//! Exit codes: 0 = every check passed; 8 = the unregistered-region probe
//! was SERVED (a kernel bug); 15 = the past-the-window probe was SERVED
//! (a kernel bug); 9 = no controller behind the window; 10 = a register
//! write refused; 11 = a verb never answered; 12 = root NODE_COUNT
//! mismatch; 13 = AFG NODE_COUNT mismatch; 14 = a widget type mismatch;
//! 16 = the output pin does not connect to the DAC; 17 = a DAC read-back
//! mismatch; 18 = the pin control read-back mismatch; 19 = the stream
//! never reported FIFO ready; 20 = the stream never started; 21 = the
//! engine never wrapped the ring eight times; 22 = the stream never
//! stopped; 23 = no codec present at cad 0.
#![no_std]

use core::arch::global_asm;

global_asm!(
    r#"
    .section .text.ring3,"ax"
    .globl _ring3_start
_ring3_start:
    /* The SYS_DEVREG message shape: rdi=op (0 read, 1 write),
     * rsi=off, rdx=len, r10=val, r8=region; rax=33. The reply: the value
     * in rax (DATA — all-ones is a genuine read again), the STATUS
     * in r10 (0 served, 1 refused — ADR-0076). The
     * macros clobber rax/rcx/r11 + the argument registers only; rbx,
     * r9, r12..r15 survive every call. */
.macro devreg_read off, len, region
    xor edi, edi
    mov rsi, \off
    mov edx, \len
    mov r8d, \region
    mov eax, 33
    syscall
.endm
.macro devreg_write off, len, region, val
    mov edi, 1
    mov rsi, \off
    mov edx, \len
    mov r10, \val
    mov r8d, \region
    mov eax, 33
    syscall
.endm
.macro chk_refused
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    jne fail_refused
.endm
    /* ONE codec verb through the CORB/RIRB pair. r15 = the verbs issued
     * so far — the CORB write pointer AND (once answered) the RIRB
     * write pointer: the device fetches at CORB + 4*(rp+1) and writes
     * the response at RIRB + 8*wp, synchronously inside the CORBWP
     * store. The response dword lands in rax. Clobbers rax/rcx/r11/r13. */
.macro verb v
    mov rax, 0x403004
    lea rax, [rax + r15*4]
    mov dword ptr [rax], \v
    inc r15
    devreg_write 0x48, 2, 0, r15      /* CORBWP: the engine runs the ring */
    mov r13, 0x100000
1:  devreg_read 0x58, 2, 0            /* RIRBWP */
    cmp eax, r15d
    je 2f
    dec r13
    jnz 1b
    jmp fail_verb
2:  mov rcx, 0x403400
    mov eax, [rcx + r15*8]            /* MY page: the response, no syscall */
.endm

    /* step 1: the boot info — the data page's pa (rbx), the two sample
     * pages' pas (r14, r12). */
    mov rbx, [0x403800]
    mov r14, [0x403808]
    mov r12, [0x403810]
    mov qword ptr [0x403890], 1

    /* step 2: the containment probes. (a) region 1 is NOT registered for
     * this domain: the core must refuse (-1). (b) The first offset PAST
     * the registered BAR0 window: refused AND counted. A serve on either
     * is a kernel bug (exit 8 / 15). */
    devreg_read 0, 4, 1
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    je fail_probe
    mov qword ptr [0x4038A0], 1
    mov rsi, [0x403818]
    xor edi, edi
    mov edx, 4
    mov r8d, 0
    mov eax, 33
    syscall
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    je fail_probe_window
    mov qword ptr [0x4038A0], 2
    mov qword ptr [0x403890], 2

    /* step 3: GCAP (a 2-byte read at 0) — a nonzero value means a
     * controller answers behind the window. */
    devreg_read 0x00, 2, 0
    mov qword ptr [0x403850], rax
    test eax, eax
    jz fail_gcap
    mov qword ptr [0x403890], 3

    /* step 4: the controller reset — CRST=0 resets every register (and
     * re-raises the codec-present bits), CRST=1 brings it back. */
    devreg_write 0x08, 4, 0, 0
    chk_refused
    devreg_write 0x08, 4, 0, 1
    chk_refused
    devreg_read 0x08, 4, 0
    mov qword ptr [0x403898], rax
    test eax, 1
    jz fail_gcap

    /* step 5: STATESTS — bit 0 = a codec at cad 0; write 1 to clear. */
    devreg_read 0x0E, 2, 0
    mov qword ptr [0x403858], rax
    mov qword ptr [0x403898], rax
    test eax, 1
    jz fail_statests
    devreg_write 0x0E, 2, 0, 0xFFFF
    chk_refused

    /* step 6: the CORB at the page start, the RIRB at page + 0x400 —
     * both on MY page (upper dwords 0: it lives under 4 GiB). The
     * write pointers start at 0: the first verb sits at CORB + 4, the
     * first response at RIRB + 8. CORBCTL / RIRBCTL are byte registers
     * written with 2-byte stores (the model masks the high byte). */
    devreg_write 0x40, 4, 0, rbx
    chk_refused
    devreg_write 0x44, 4, 0, 0
    chk_refused
    devreg_write 0x48, 2, 0, 0
    chk_refused
    devreg_write 0x4A, 2, 0, 0
    chk_refused
    devreg_write 0x4C, 2, 0, 2         /* CORBCTL.RUN */
    chk_refused
    lea rax, [rbx + 0x400]
    devreg_write 0x50, 4, 0, rax
    chk_refused
    devreg_write 0x54, 4, 0, 0
    chk_refused
    devreg_write 0x58, 2, 0, 0x8000    /* RIRBWP reset (bit 15) */
    chk_refused
    devreg_write 0x5A, 2, 0, 0xFF      /* RINTCNT: never reached */
    chk_refused
    devreg_write 0x5C, 2, 0, 2         /* RIRBCTL.DMA_EN */
    chk_refused
    xor r15, r15
    mov qword ptr [0x403890], 4

    /* step 7: the codec walk at cad 0. A verb word is nid<<20 |
     * verb<<8 | payload. The root node's count gates the walk; the
     * widget types are accumulated in r9 (a syscall survivor). */
    verb 0x000F0000                    /* PARAMETERS(nid 0, VENDOR_ID) */
    mov qword ptr [0x403828], rax
    verb 0x000F0004                    /* PARAMETERS(nid 0, NODE_COUNT) */
    mov qword ptr [0x403830], rax
    cmp eax, 0x00010001
    jne fail_root
    mov qword ptr [0x403820], 1        /* report: the pair answered */
    verb 0x001F0005                    /* PARAMETERS(nid 1, FUNCTION_TYPE) */
    mov qword ptr [0x4038C0], rax
    verb 0x001F0004                    /* PARAMETERS(nid 1, NODE_COUNT) */
    mov qword ptr [0x403838], rax
    cmp eax, 0x00020004                /* start node 2, four nodes */
    jne fail_afg
    xor r9d, r9d
    verb 0x002F0009                    /* AUDIO_WIDGET_CAP nid 2 */
    mov qword ptr [0x403898], rax
    shr eax, 20
    and eax, 0xF
    jnz fail_widget                    /* 0 = audio out (the DAC) */
    verb 0x003F0009                    /* nid 3 */
    mov qword ptr [0x403898], rax
    shr eax, 20
    and eax, 0xF
    cmp eax, 4
    jne fail_widget                    /* 4 = pin complex */
    or r9d, 0x400
    verb 0x004F0009                    /* nid 4 */
    mov qword ptr [0x403898], rax
    shr eax, 20
    and eax, 0xF
    cmp eax, 1
    jne fail_widget                    /* 1 = audio in (the ADC) */
    or r9d, 0x10000
    verb 0x005F0009                    /* nid 5 */
    mov qword ptr [0x403898], rax
    shr eax, 20
    and eax, 0xF
    cmp eax, 4
    jne fail_widget
    or r9d, 0x4000000
    mov qword ptr [0x403840], r9
    verb 0x003F0200                    /* GET_CONNECT_LIST(nid 3, idx 0) */
    mov qword ptr [0x403898], rax
    cmp eax, 2                         /* the output pin listens to the DAC */
    jne fail_conn
    mov qword ptr [0x403848], rax
    verb 0x003F1C00                    /* GET_CONFIG_DEFAULT(nid 3) */
    mov qword ptr [0x4038C8], rax
    mov qword ptr [0x403890], 5

    /* step 8: the DAC (nid 2) on stream 4 / channel 0, 48 kHz 16-bit
     * stereo — both read back. The gain stays at the codec's default
     * (unity): the read-back must show it unmuted. The output pin
     * enabled. */
    verb 0x00270640                    /* SET_CHANNEL_STREAMID(nid 2): 4/0 */
    verb 0x00220011                    /* SET_STREAM_FORMAT(nid 2): 0x0011 */
    verb 0x002F0600                    /* GET_CONV */
    mov qword ptr [0x403860], rax
    cmp eax, 0x40
    jne fail_conv
    verb 0x002A0000                    /* GET_STREAM_FORMAT */
    mov qword ptr [0x403868], rax
    cmp eax, 0x11
    jne fail_conv
    verb 0x002BA000                    /* GET_AMP_GAIN_MUTE: output, left */
    mov qword ptr [0x403870], rax
    test eax, 0x80
    jnz fail_conv                      /* muted */
    verb 0x00370740                    /* SET_PIN_WIDGET_CONTROL(nid 3): OUT_EN */
    verb 0x003F0700                    /* GET_PIN_WIDGET_CONTROL */
    mov qword ptr [0x4038B8], rax
    test eax, 0x40
    jz fail_pin
    mov qword ptr [0x403890], 6

    /* step 9: the output stream descriptor 4 (OUT0 at 0x100): reset
     * (SRST raises FIFO_READY), the stream tag, the ring geometry, the
     * BDL and the position buffer on MY page. */
    devreg_write 0x100, 4, 0, 1        /* SRST */
    chk_refused
    devreg_read 0x100, 4, 0
    mov qword ptr [0x403898], rax
    and eax, 0x20000001
    cmp eax, 0x20000001                /* FIFO_READY | SRST */
    jne fail_srst
    devreg_write 0x100, 4, 0, 0
    chk_refused
    devreg_read 0x100, 4, 0
    mov qword ptr [0x403898], rax
    and eax, 0x20000003
    cmp eax, 0x20000000                /* ready, out of reset, not running */
    jne fail_srst
    devreg_write 0x100, 4, 0, 0x00400000   /* stream tag 4 */
    chk_refused
    devreg_write 0x108, 4, 0, 8192         /* CBL: two pages */
    chk_refused
    devreg_write 0x10C, 2, 0, 1            /* LVI: two entries */
    chk_refused
    devreg_write 0x112, 2, 0, 0x0011       /* 48 kHz, 16-bit, 2 ch */
    chk_refused
    lea rax, [rbx + 0x600]
    devreg_write 0x118, 4, 0, rax          /* BDLP lower */
    chk_refused
    devreg_write 0x11C, 4, 0, 0
    chk_refused
    lea rax, [rbx + 0x700]
    or rax, 1
    devreg_write 0x70, 4, 0, rax           /* DPLBASE: enabled */
    chk_refused
    devreg_write 0x74, 4, 0, 0
    chk_refused
    mov qword ptr [0x403600], r14          /* entry 0: page 0 */
    mov dword ptr [0x403608], 4096
    mov dword ptr [0x40360C], 0
    mov qword ptr [0x403610], r12          /* entry 1: page 1 */
    mov dword ptr [0x403618], 4096
    mov dword ptr [0x40361C], 0

    /* step 10: the samples. +8000 = 0x1f40, -8000 = 0xe0c0, the same
     * on both channels — a stereo frame is the qword 0x1f401f40. Page 0:
     * 32 periods of 16 high + 16 low frames (8 qwords each half). Page
     * 1: 64 periods of 8 + 8 (4 qwords each half). */
    mov rax, 0x1F401F401F401F40
    mov rdx, 0xE0C0E0C0E0C0E0C0
    mov rdi, 0x404000
    mov r13, 32
.Lp0:
    mov rcx, 8
.Lp0h:
    mov [rdi], rax
    add rdi, 8
    dec rcx
    jnz .Lp0h
    mov rcx, 8
.Lp0l:
    mov [rdi], rdx
    add rdi, 8
    dec rcx
    jnz .Lp0l
    dec r13
    jnz .Lp0
    mov rdi, 0x405000
    mov r13, 64
.Lp1:
    mov rcx, 4
.Lp1h:
    mov [rdi], rax
    add rdi, 8
    dec rcx
    jnz .Lp1h
    mov rcx, 4
.Lp1l:
    mov [rdi], rdx
    add rdi, 8
    dec rcx
    jnz .Lp1l
    dec r13
    jnz .Lp1
    mov qword ptr [0x403890], 7

    /* step 11: RUN. Then the engine's LPIB (r12 = the previous value)
     * is polled about once a millisecond until it has wrapped the ring
     * eight times (r9 = the wraps, r14 = the last position before each
     * of the LAST FOUR, packed 4 × 16 bits, r13 = the poll budget). The
     * wraps are the proof the codec is pulling: nothing else advances
     * LPIB. Eight, not four: the host's voice keeps a tail in its mix
     * buffer when the stream stops, so the WAV it writes is a PREFIX
     * of what the DMA moved — eight wraps leave >= 4 full cycles in it. */
    devreg_write 0x100, 4, 0, 0x00400002
    chk_refused
    devreg_read 0x100, 4, 0
    mov qword ptr [0x403898], rax
    test eax, 2
    jz fail_start
    xor r12d, r12d
    xor r9d, r9d
    xor r14d, r14d
    mov r13, 20000
.Lpoll:
    mov rcx, 0x8000
.Ldelay:
    pause
    dec rcx
    jnz .Ldelay
    devreg_read 0x104, 4, 0            /* LPIB */
    mov qword ptr [0x403898], rax
    cmp rax, r12
    jae .Lnowrap
    inc r9
    shl r14, 16
    or r14, r12
    cmp r9d, 8
    jae .Ldone
.Lnowrap:
    mov r12, rax
    dec r13
    jnz .Lpoll
    jmp fail_xfer
.Ldone:
    devreg_write 0x100, 4, 0, 0x00400000   /* RUN = 0 */
    chk_refused
    devreg_read 0x100, 4, 0
    test eax, 2
    jnz fail_stop
    mov qword ptr [0x403878], r9
    mov qword ptr [0x403880], r14
    mov eax, [0x403720]                /* the DPIB: the controller's own write */
    mov qword ptr [0x403888], rax
    devreg_read 0x58, 2, 0
    mov qword ptr [0x4038B0], rax
    mov qword ptr [0x4038A8], 1
    mov qword ptr [0x403890], 8

    /* step 12: the controller quiet — position buffer off, the rings
     * off — and the clean exit (the kernel verifies the reports; the
     * host verifies the WAV QEMU wrote against the sample pattern). */
    devreg_write 0x70, 4, 0, 0
    chk_refused
    devreg_write 0x5C, 2, 0, 0
    chk_refused
    devreg_write 0x4C, 2, 0, 0
    chk_refused
    mov eax, 63                       /* SYS_EXIT */
    xor edi, edi
    syscall

fail_probe:
    mov qword ptr [0x403890], 90
    mov eax, 63
    mov edi, 8
    syscall
fail_probe_window:
    mov qword ptr [0x403890], 91
    mov eax, 63
    mov edi, 15
    syscall
fail_gcap:
    mov qword ptr [0x403890], 92
    mov eax, 63
    mov edi, 9
    syscall
fail_refused:
    mov qword ptr [0x403890], 93
    mov eax, 63
    mov edi, 10
    syscall
fail_statests:
    mov qword ptr [0x403890], 94
    mov eax, 63
    mov edi, 23
    syscall
fail_verb:
    mov qword ptr [0x403890], 95
    mov eax, 63
    mov edi, 11
    syscall
fail_root:
    mov qword ptr [0x403890], 96
    mov eax, 63
    mov edi, 12
    syscall
fail_afg:
    mov qword ptr [0x403890], 97
    mov eax, 63
    mov edi, 13
    syscall
fail_widget:
    mov qword ptr [0x403890], 98
    mov eax, 63
    mov edi, 14
    syscall
fail_conn:
    mov qword ptr [0x403890], 99
    mov eax, 63
    mov edi, 16
    syscall
fail_conv:
    mov qword ptr [0x403890], 100
    mov eax, 63
    mov edi, 17
    syscall
fail_pin:
    mov qword ptr [0x403890], 101
    mov eax, 63
    mov edi, 18
    syscall
fail_srst:
    mov qword ptr [0x403890], 102
    mov eax, 63
    mov edi, 19
    syscall
fail_start:
    mov qword ptr [0x403890], 103
    mov eax, 63
    mov edi, 20
    syscall
fail_xfer:
    mov qword ptr [0x403890], 104
    mov eax, 63
    mov edi, 21
    syscall
fail_stop:
    mov qword ptr [0x403890], 105
    mov eax, 63
    mov edi, 22
    syscall
"#,
);
