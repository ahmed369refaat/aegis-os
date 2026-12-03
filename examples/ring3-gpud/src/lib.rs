//! P3-3 (ADR-0041): virtio-gpu as a RING-3 DRIVER DOMAIN — the first
//! display/GPU driver in the tree, written at ring 3 from the start.
//!
//! A flat blob (CPL=3, the driver profile: SYS_DEVREG + SYS_EXIT only)
//! that drives QEMU's `virtio-gpu-pci` the way a real driver does,
//! with every register access a devreg message into one of the FOUR
//! registered windows (modern virtio-pci: common config, notify,
//! ISR, device config) and with every buffer the device touches a
//! page the broker mapped for THIS domain:
//!
//!   1. the two containment probes (an UNREGISTERED region read must
//!      refuse; region 0 at offset == the window's length must refuse
//!      AND be counted) — exit 8 / 15 when either is served;
//!   2. the modern negotiation over the common config: reset, the
//!      device's high feature word (VERSION_1 | ACCESS_PLATFORM), the
//!      driver's echo, ACK|DRIVER, FEATURES_OK read back — exit 16/17;
//!   3. the control queue (queue 0) shrunk to 8, its descriptor /
//!      available / used rings on the domain's own data page, enabled
//!      — exit 18; DRIVER_OK read back — exit 19;
//!   4. the device config (window 3): num_scanouts (+8), num_capsets
//!      (+12) — exit 23 when there is no scanout;
//!   5. EIGHT commands, one at a time, each a chain [command][entries]
//!      [response] with the response polled on the used ring — exit 20
//!      when no completion lands, exit 21 on a wrong response type:
//!        GET_DISPLAY_INFO (scanout 0's mode — exit 22 if disabled or
//!          smaller than 64x64), RESOURCE_CREATE_2D (resource 1,
//!          B8G8R8A8, 64x64), RESOURCE_ATTACH_BACKING (resource 1, the
//!          domain's four pixel pages), SET_SCANOUT (0 <- resource 1,
//!          rect 0,0,64,64), TRANSFER_TO_HOST_2D (the whole rect from
//!          offset 0), RESOURCE_FLUSH, RESOURCE_DETACH_BACKING (the
//!          device lets go of the pixel pages; the host keeps the
//!          transferred image on the scanout);
//!   6. the pixels themselves: a 64x64 B8G8R8A8 image whose pixel
//!      (x, y) is palette[((x >> 3) + (y >> 3)) & 3] — an 8x8-cell
//!      four-color checker (red, green, blue, white); the domain
//!      re-reads its first and last pixel — exit 24;
//!   7. exit 0. The kernel verifies the report block; the HOST dumps
//!      the scanout over QMP (`screendump` on the device) and
//!      `scripts/check_gpu.py` compares every pixel with the formula.
//!
//! Data page (0x403000): +0x000 the page's own pa, +0x008 the notify
//! multiplier, +0x010 px_pa[4], +0x030 window_len (the common-config
//! window's length). Report: +0x038 status, +0x040 num_scanouts,
//! +0x048 pmode_enabled, +0x050 pmode_w, +0x058 pmode_h, +0x060
//! used_idx, +0x068 progress, +0x070 last_reg, +0x078 probe (2),
//! +0x080 first pixel, +0x088 last pixel, +0x090 num_capsets.
//! Rings: +0x100 desc[8], +0x180 avail, +0x1C0 used, +0x240 the
//! command, +0x2C0 the backing entries, +0x400 the response (1024 B,
//! the descriptor's length — never 4096: it stays inside the page),
//! +0x900 types[8], +0x920 lens[8], +0x940 palette[4].
//! Pixel pages: 0x40D000..0x410FFF (64*64*4 = 16384 B).

#![no_std]

core::arch::global_asm!(
    r#"
    .section .text.ring3
    .intel_syntax noprefix
    .code64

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

    /* ONE control-queue command: \type in the 24-byte header at
     * 0x403240 (the caller placed the body right after it), \clen
     * bytes of command in descriptor 0, the 1024-byte response in the
     * LAST descriptor (writable), and — with \with_entries — the four
     * 16-byte backing entries at 0x4032C0 in descriptor 1. r15 = the
     * commands issued so far = the avail AND the used index. On return
     * rax = the response type. Clobbers rax/rcx/rdx/rsi/rdi/r8/r10/
     * r11/r13. */
    .macro gpu_cmd type, clen, with_entries
        mov dword ptr [0x403240], \type
        mov dword ptr [0x403244], 0
        mov qword ptr [0x403248], 0
        mov qword ptr [0x403250], 0
        lea rax, [rbx + 0x240]
        mov [0x403100], rax
        mov dword ptr [0x403108], \clen
        mov word ptr [0x40310C], 1
.if \with_entries
        mov word ptr [0x40310E], 2
        lea rax, [rbx + 0x2C0]
        mov [0x403120], rax
        mov dword ptr [0x403128], 64
        mov word ptr [0x40312C], 1
        mov word ptr [0x40312E], 1
.else
        mov word ptr [0x40310E], 1
.endif
        lea rax, [rbx + 0x400]
        mov [0x403110], rax
        mov dword ptr [0x403118], 1024
        mov word ptr [0x40311C], 2
        mov word ptr [0x40311E], 0
        mov dword ptr [0x403400], 0x7EDCBEEF
        mov rax, r15
        and eax, 7
        mov ecx, 0x403184
        mov word ptr [rcx + rax*2], 0
        lea rax, [r15 + 1]
        mov [0x403182], ax
        inc r15
        mov edi, 1
        mov rsi, r12
        mov edx, 2
        xor r10d, r10d
        mov r8d, 1
        mov eax, 33
        syscall
        test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
        jne fail_refused
        mov r13, 0x4000000
1:
        pause
        movzx eax, word ptr [0x4031C2]
        cmp rax, r15
        je 2f
        dec r13
        jnz 1b
        jmp fail_cmd
2:
        mov rdx, r15
        dec rdx
        and edx, 7
        mov ecx, [0x4031C8 + rdx*8]
        mov [0x403920 + rdx*4], ecx
        mov eax, [0x403400]
        mov [0x403900 + rdx*4], eax
        mov [0x403070], rax
    .endm

    /* rbx = the data page's pa, r12 = the notify offset (bytes),
     * r15 = the commands issued, r13 = the poll budget, r14 = the
     * negotiated high feature word. */
    mov rbx, [0x403000]
    mov r12, [0x403008]
    mov qword ptr [0x403068], 1

    /* step 2: the containment probes */
    devreg_read 0, 4, 4
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    je fail_probe
    mov qword ptr [0x403078], 1
    mov rsi, [0x403030]
    xor edi, edi
    mov edx, 4
    xor r8d, r8d
    mov eax, 33
    syscall
    test r10, 1          /* P1-4: STATUS rides r10; rax is DATA */
    je fail_probe_window
    mov qword ptr [0x403078], 2
    mov qword ptr [0x403068], 2

    /* step 3: the modern negotiation over the common config */
    devreg_write 0x14, 4, 0, 0
    devreg_write 0x00, 4, 0, 0
    devreg_read 0x04, 4, 0
    devreg_write 0x00, 4, 0, 1
    devreg_read 0x04, 4, 0
    and eax, 3
    jz fail_nego
    mov r14d, eax
    devreg_write 0x14, 4, 0, 7
    devreg_write 0x08, 4, 0, 0
    devreg_write 0x0C, 4, 0, 0
    devreg_write 0x08, 4, 0, 1
    devreg_write 0x0C, 4, 0, r14
    devreg_write 0x14, 4, 0, 15
    devreg_read 0x14, 4, 0
    test eax, 8
    jz fail_nego
    mov qword ptr [0x403068], 3

    /* step 4: the control queue (0), shrunk to 8 */
    devreg_write 0x16, 2, 0, 0
    devreg_write 0x18, 2, 0, 8
    devreg_read 0x18, 2, 0
    cmp eax, 8
    jne fail_qsize
    devreg_read 0x1E, 2, 0
    imul rax, r12
    mov r12, rax
    lea rax, [rbx + 0x100]
    devreg_write 0x20, 8, 0, rax
    lea rax, [rbx + 0x180]
    devreg_write 0x28, 8, 0, rax
    lea rax, [rbx + 0x1C0]
    devreg_write 0x30, 8, 0, rax
    devreg_write 0x1C, 2, 0, 1
    chk_refused
    mov qword ptr [0x403180], 0
    mov qword ptr [0x403188], 0
    mov qword ptr [0x403190], 0
    mov ecx, 9
    mov edi, 0x4031C0
    xor eax, eax
.Lzr:
    mov [rdi], rax
    add rdi, 8
    dec ecx
    jnz .Lzr
    devreg_write 0x14, 4, 0, 15
    devreg_read 0x14, 4, 0
    mov [0x403038], rax
    cmp eax, 15
    jne fail_status
    mov qword ptr [0x403068], 4
    xor r15, r15

    /* step 5: the device config */
    devreg_read 8, 4, 3
    mov [0x403040], rax
    test eax, eax
    jz fail_scanouts
    devreg_read 12, 4, 3
    mov [0x403090], rax

    /* command 1: GET_DISPLAY_INFO — scanout 0's mode */
    gpu_cmd 0x0100, 24, 0
    cmp eax, 0x1101
    jne fail_resp
    mov eax, [0x403428]
    mov [0x403048], rax
    test eax, eax
    jz fail_dpy
    mov eax, [0x403420]
    mov [0x403050], rax
    cmp eax, 64
    jb fail_dpy
    mov eax, [0x403424]
    mov [0x403058], rax
    cmp eax, 64
    jb fail_dpy
    mov qword ptr [0x403068], 5

    /* command 2: RESOURCE_CREATE_2D resource 1, B8G8R8A8, 64x64 */
    mov dword ptr [0x403258], 1
    mov dword ptr [0x40325C], 1
    mov dword ptr [0x403260], 64
    mov dword ptr [0x403264], 64
    gpu_cmd 0x0101, 40, 0
    cmp eax, 0x1100
    jne fail_resp

    /* command 3: RESOURCE_ATTACH_BACKING resource 1, the four pixel pages */
    mov rax, [0x403010]
    mov [0x4032C0], rax
    mov dword ptr [0x4032C8], 4096
    mov dword ptr [0x4032CC], 0
    mov rax, [0x403018]
    mov [0x4032D0], rax
    mov dword ptr [0x4032D8], 4096
    mov dword ptr [0x4032DC], 0
    mov rax, [0x403020]
    mov [0x4032E0], rax
    mov dword ptr [0x4032E8], 4096
    mov dword ptr [0x4032EC], 0
    mov rax, [0x403028]
    mov [0x4032F0], rax
    mov dword ptr [0x4032F8], 4096
    mov dword ptr [0x4032FC], 0
    mov dword ptr [0x403258], 1
    mov dword ptr [0x40325C], 4
    gpu_cmd 0x0106, 32, 1
    cmp eax, 0x1100
    jne fail_resp

    /* command 4: SET_SCANOUT 0 <- resource 1, rect 0,0,64,64 */
    mov dword ptr [0x403258], 0
    mov dword ptr [0x40325C], 0
    mov dword ptr [0x403260], 64
    mov dword ptr [0x403264], 64
    mov dword ptr [0x403268], 0
    mov dword ptr [0x40326C], 1
    gpu_cmd 0x0103, 48, 0
    cmp eax, 0x1100
    jne fail_resp
    mov qword ptr [0x403068], 6

    /* the pixels: an 8x8-cell four-color checker over 64x64 */
    mov eax, 0xFFFF0000
    mov [0x403940], eax
    mov eax, 0xFF00FF00
    mov [0x403944], eax
    mov eax, 0xFF0000FF
    mov [0x403948], eax
    mov eax, 0xFFFFFFFF
    mov [0x40394C], eax
    mov edi, 0x40D000
    xor ecx, ecx
.Lgy:
    xor edx, edx
.Lgx:
    mov rax, rdx
    shr rax, 3
    mov r8, rcx
    shr r8, 3
    add eax, r8d
    and eax, 3
    mov eax, [0x403940 + rax*4]
    stosd
    inc rdx
    cmp rdx, 64
    jb .Lgx
    inc rcx
    cmp rcx, 64
    jb .Lgy
    mov eax, [0x40D000]
    mov [0x403080], rax
    cmp eax, 0xFFFF0000
    jne fail_pixel
    mov eax, [0x410FFC]
    mov [0x403088], rax
    cmp eax, 0xFF0000FF
    jne fail_pixel
    mov qword ptr [0x403068], 7

    /* command 5: TRANSFER_TO_HOST_2D resource 1, rect 0,0,64,64, offset 0 */
    mov dword ptr [0x403258], 0
    mov dword ptr [0x40325C], 0
    mov dword ptr [0x403260], 64
    mov dword ptr [0x403264], 64
    mov qword ptr [0x403268], 0
    mov dword ptr [0x403270], 1
    gpu_cmd 0x0105, 56, 0
    cmp eax, 0x1100
    jne fail_resp

    /* command 6: RESOURCE_FLUSH resource 1, rect 0,0,64,64 */
    mov dword ptr [0x403258], 0
    mov dword ptr [0x40325C], 0
    mov dword ptr [0x403260], 64
    mov dword ptr [0x403264], 64
    mov dword ptr [0x403268], 1
    mov dword ptr [0x40326C], 0
    gpu_cmd 0x0104, 48, 0
    cmp eax, 0x1100
    jne fail_resp
    mov qword ptr [0x403068], 8

    /* command 7: RESOURCE_DETACH_BACKING resource 1 — the device lets
     * go of the domain's pixel pages (the host keeps the image on the
     * scanout; the screendump after the teardown proves it) */
    mov dword ptr [0x403258], 1
    mov dword ptr [0x40325C], 0
    gpu_cmd 0x0107, 32, 0
    cmp eax, 0x1100
    jne fail_resp
    mov [0x403060], r15
    mov qword ptr [0x403068], 9

    mov eax, 63
    xor edi, edi
    syscall

fail_refused:
    mov eax, 63
    mov edi, 10
    syscall
fail_probe:
    mov eax, 63
    mov edi, 8
    syscall
fail_probe_window:
    mov eax, 63
    mov edi, 15
    syscall
fail_nego:
    mov eax, 63
    mov edi, 16
    syscall
fail_qsize:
    mov eax, 63
    mov edi, 18
    syscall
fail_status:
    mov eax, 63
    mov edi, 19
    syscall
fail_cmd:
    mov eax, 63
    mov edi, 20
    syscall
fail_resp:
    mov eax, 63
    mov edi, 21
    syscall
fail_dpy:
    mov eax, 63
    mov edi, 22
    syscall
fail_scanouts:
    mov eax, 63
    mov edi, 23
    syscall
fail_pixel:
    mov eax, 63
    mov edi, 24
    syscall
    "#
);
