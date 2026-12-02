# ADR-0067: R10-B — the FULL shell command set (كل أوامر الشيل)

- Status: Accepted (R10-B — the user's own work order: "حط كل اوامر
  الشيل متسبش حاجة" — every command, nothing left out)

## The set (34 commands)

echo ls cat mkdir rmdir rm cp mv touch stat head tail wc du tree pwd
cd ps kill whoami hostname uname env date uptime sleep free clear
true false history version help shutdown poweroff halt reboot exit

The M3 shell carried 9; this round closes the gap between "a demo"
and "a shell a human can actually use". Every command is
byte-honest (no core::fmt in the cage budget), every syscall
answer is checked, and a failed command exits 97 loudly.

## The honest subset rules (stated in `help`, never silently fake)

- head/tail take BYTES (the v1 file slice's honest unit — the
  help text says so).
- du/tree walk ONE level (the v1 depth).
- ps prints THIS process + /proc/self (v1's procfs carries only
  /proc/self — a fabricated table would be a lie the lane could
  not check).
- free prints the honest no-accounting answer (v1 keeps no
  per-domain memory query; the quota is a spawn-time fact).
- halt/reboot/poweroff are all THE ONE clean stop (a real reboot
  cycle needs the BIOS handoff UEFI brings in v2).
- date prints CLOCK_MONOTONIC since boot (no RTC in v1).

## The cage

The command set outgrew the M3 one-page cage: sh.ld's text region
widens to [0x400000, 0x406000) — five pages, still inside the
CANONICAL contract's cage_end (STACK_BASE - 4096 = 0x407000), the
data at 0x406000, bss tail at 0x406800. The exec arm's cage check
enforces the same bound it always did.

Backspace (0x7f/0x08) now erases the last byte — the GUI plane
shows the correction a real terminal does.

Lane proof: 35 EXTRA_GREPS on --verify-shell — one per command
(the session file scripts/shell-session.txt exercises all 34 plus
the pwd round-trips).
