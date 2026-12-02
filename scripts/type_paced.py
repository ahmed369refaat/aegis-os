#!/usr/bin/env python3
"""type_paced.py — the gated, paced keystroke feeder for verify-shell.

Reads a session file (one command per line, the scripts/shell-session.txt
shape) and writes it to stdout one CHARACTER every ~120 ms, holding 300 ms
after each newline — the cadence of a person typing. stdout is QEMU's
serial stdin (boot.sh wires `< <(python3 scripts/type_paced.py ...)`).

Gated: waits (polling the lane's serial LOG file) for the shell's
banner line '[SH] up' BEFORE typing anything. The proof walk before the
shell takes ~tens of seconds and its early ring-0 readers consume
whatever arrives on the serial line — bytes typed during the boot are
boot noise, never session commands (the M1 shell's FIFO flush made the
same call). Found live in this sandbox: without the gate the session
landed mid-boot, the first command tore into 'aegis-sh', the shell
answered 97 (unknown command) and init died 197; with a ~25 s gate the
same session runs clean end-to-end.

Paced: the guest's 16550 RX FIFO is 16 bytes deep and the kernel drains
it at read-service time; a raw dump of the whole session at once
overruns the FIFO between two reads and bytes drop (found live twice:
'cho' for 'echo'; see also scripts/type_session.py's docstring for the
GUI lane's identical lesson). One line in flight at a time is far under
the FIFO depth, so no byte can drop.

Usage: type_paced.py SESSION_FILE LOG_FILE [CHAR_DELAY_MS [LINE_SETTLE_MS]]
LOG_FILE: the lane's serial log (boot.sh's $LOG); the gate polls it.
"""
import sys
import time

BANNER = b"[SH] up"
GATE_POLL_S = 0.1
GATE_TIMEOUT_S = 900.0

def wait_for_banner(log_path: str) -> None:
    """Poll LOG_PATH until the shell banner appears (or timeout)."""
    deadline = time.monotonic() + GATE_TIMEOUT_S
    while time.monotonic() < deadline:
        try:
            with open(log_path, "rb") as f:
                if BANNER in f.read():
                    return
        except FileNotFoundError:
            pass
        time.sleep(GATE_POLL_S)
    sys.stderr.write("type_paced: no shell banner in %s; typing anyway\n" % log_path)

def main() -> int:
    if len(sys.argv) < 3:
        sys.stderr.write(
            "usage: type_paced.py SESSION_FILE LOG_FILE [CHAR_DELAY_MS [LINE_SETTLE_MS]]\n"
        )
        return 2
    path = sys.argv[1]
    log_path = sys.argv[2]
    char_ms = float(sys.argv[3]) if len(sys.argv) > 3 else 120.0
    settle_ms = float(sys.argv[4]) if len(sys.argv) > 4 else 300.0

    wait_for_banner(log_path)

    with open(path, "rb") as f:
        data = f.read()
    out = sys.stdout.buffer
    for ch in data:
        out.write(bytes([ch]))
        out.flush()
        # The newline gets the settle pause (a person stops at Enter);
        # every other keystroke gets the typing cadence.
        if ch == 0x0A:
            time.sleep(settle_ms / 1000.0)
        else:
            time.sleep(char_ms / 1000.0)
    # Hold stdin open a moment so QEMU never sees EOF before the last
    # command's newline is consumed (EOF closes the serial backend).
    time.sleep(5.0)
    return 0

if __name__ == "__main__":
    sys.exit(main())
