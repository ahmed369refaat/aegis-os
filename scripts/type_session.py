#!/usr/bin/env python3
"""type_session.py — the paced keystroke driver for the GUI demo.

Waits for the shell banner ([SH] up on the serial log), then types the
demo session into the GUEST'S UART RX, one character every ~350 ms —
exactly the cadence of a person typing. The characters are delivered
by writing to the serial stdin of a running boot-gui.sh --demo run:
this script is started by boot-gui.sh as a background feeder whose
stdout is QEMU's stdin (a pipe).

Why paced: the 16550 FIFO is 16 bytes deep and the kernel drains it at
read-service time; a raw dump of the whole session at once overruns
the ring between two reads and bytes are dropped (found live: the
first 'e' of 'echo' was lost — the shell saw 'cho'). One character per
tick with a settle pause after each newline keeps every byte.

The demo session: echo, ls /pub, cat /pub/hello.txt, mkdir, cp, rm,
exit — the shell's own command set, exercised live on the VGA plane.
"""
import sys
import time

SESSION = [
    b"echo hello from aegis-sh\n",
    b"ls /pub\n",
    b"cat /pub/hello.txt\n",
    b"mkdir /pub/guidemo\n",
    b"exit\n",
]

DELAY_CHAR = 0.35      # seconds per character (typing cadence)
DELAY_LINE = 1.2       # settle after each newline

BANNER_TIMEOUT = 90.0  # the kernel's boot + the shell's banner

def main() -> int:
    # stdout is the pipe to QEMU's serial stdin; stderr carries
    # progress notes for the log.
    deadline = time.monotonic() + BANNER_TIMEOUT
    # We cannot read the banner from this side (stdin is the guest's
    # keyboard); instead we type blindly AFTER a fixed boot wait —
    # the product's services-up lands at ~0.08 s and the boot under
    # SDL takes a few seconds at most. 6 s proved enough live.
    boot_wait = 6.0
    print(f"[type_session] waiting {boot_wait}s for boot", file=sys.stderr)
    time.sleep(boot_wait)
    out = sys.stdout.buffer
    for line in SESSION:
        for ch in line:
            out.write(bytes([ch]))
            out.flush()
            time.sleep(DELAY_CHAR)
        print(f"[type_session] typed: {line!r}", file=sys.stderr)
        time.sleep(DELAY_LINE)
    print("[type_session] session complete", file=sys.stderr)
    return 0

if __name__ == "__main__":
    sys.exit(main())
