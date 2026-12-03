#!/usr/bin/env python3
"""type_session_user.py — the USER-trial session for the recorded video.

A session a real first-time user would type on their first contact with
AegisOS: identity and system commands (all succeed in product mode),
then the user BUILDS their own workspace (mkdir/touch/ls/stat/tree),
verifies the machine (ps/uptime/date/version), and leaves the shell
open-ended (no exit — the console waits for the operator, R9's rule).

Paced like a person: ~350 ms per character, settle after each newline —
the 16550 FIFO (16 B) is never overrun (type_session.py's discipline).
"""
import sys
import time

SESSION = [
    b"help\n",
    b"whoami\n",
    b"uname\n",
    b"pwd\n",
    b"mkdir /tmp/work\n",
    b"touch /tmp/work/first.txt\n",
    b"ls /tmp\n",
    b"tree /tmp\n",
    b"stat /tmp/work/first.txt\n",
    b"echo aegis works - the user trial is live\n",
    b"uptime\n",
    b"version\n",
]

DELAY_CHAR = 0.22      # seconds per character (brisk operator)
DELAY_LINE = 1.2        # settle after each newline (answer prints)
BOOT_WAIT = 6.0        # boot + services-up (~0.08 s) + SDL settle

def main() -> int:
    print(f"[type_session_user] waiting {BOOT_WAIT}s for boot", file=sys.stderr)
    time.sleep(BOOT_WAIT)
    out = sys.stdout.buffer
    for line in SESSION:
        for ch in line:
            out.write(bytes([ch]))
            out.flush()
            time.sleep(DELAY_CHAR)
        print(f"[type_session_user] typed: {line!r}", file=sys.stderr)
        time.sleep(DELAY_LINE)
    print("[type_session_user] session complete — console left OPEN for the operator", file=sys.stderr)
    return 0

if __name__ == "__main__":
    sys.exit(main())
