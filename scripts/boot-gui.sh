#!/bin/bash
# boot-gui.sh — R8: the INTERACTIVE product runner.
#
# Boots the PRODUCT image (PID 1 + /bin/pkg + /bin/sh, services-up at
# ~0.08 s) with a graphical window and LIVE keyboard typing: what you
# type on your keyboard lands in the guest's UART RX (the kernel's
# console-in ring — sys_read(0) drains it), the shell echoes it on
# the VGA text console, and answers on the same plane.
#
# Usage:
#   ./boot-gui.sh              interactive: your keyboard = the console
#   ./boot-gui.sh --demo       auto-session: a scripted set of shell
#                              commands is typed for you (echo/ls/cat/
#                              mkdir/cp/rm/exit), 1 key every ~350 ms
#   ./boot-gui.sh --record DIR  like --demo, and also records an MP4 +
#                              screenshots into DIR (used for the
#                              saved demo in download/)
#
# The environment (QEMU + SDL + the X server) is provided by
# tools/env.sh + the qemu-root tree; on a headless host it needs a
# running X server (Xvfb :99 is started automatically if $DISPLAY is
# empty). This script is OUTSIDE the verify-lane contract on purpose:
# it never greps, never fails a lane — it exists so a human can use
# the machine.
set -uo pipefail
cd "$(dirname "$0")/.."   # repo root (scripts/ → repo root)

QEMU_ROOT=/home/z/my-project/tools/qemu-root
QEMU="$QEMU_ROOT/usr/bin/qemu-system-x86_64"
export LD_LIBRARY_PATH="$QEMU_ROOT/usr/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu"
export QEMU_MODULE_DIR="$QEMU_ROOT/usr/lib/x86_64-linux-gnu/qemu"

IMAGE=target/aegis-boot-product.elf
DISK=target/sdisk0.img
[ -f "$IMAGE" ] || { echo "FATAL: $IMAGE missing — run ./boot.sh --build-only first"; exit 1; }
[ -f "$DISK" ] || { echo "FATAL: $DISK missing — run scripts/mkext2.py first"; exit 1; }

MODE=interactive
DEMO_DIR=""
case "${1:-}" in
  --demo)   MODE=demo ;;
  --record) MODE=demo; DEMO_DIR="${2:?--record needs a directory}" ;;
  *) : ;;
esac

# Headless host: bring up Xvfb on :99 and point DISPLAY at it.
if [ -z "${DISPLAY:-}" ]; then
  if ! pgrep -f "Xvfb :99" >/dev/null 2>&1; then
    nohup Xvfb :99 -screen 0 1024x768x24 >/tmp/xvfb-gui.log 2>&1 &
    sleep 1.5
  fi
  export DISPLAY=:99
  echo "[gui] headless host: using Xvfb :99 (window + typing live on it)"
fi

# The typed session for --demo/--record: paced by the driver below.
DRIVER_PID=""
if [ "$MODE" = demo ]; then
  python3 scripts/type_session.py &
  DRIVER_PID=$!
fi

echo "[gui] booting $IMAGE (SDL window on $DISPLAY) — type on your keyboard; the shell echoes and answers."

timeout 180 "$QEMU" \
  -L "$QEMU_ROOT/usr/share/qemu" \
  -machine pc -cpu max -m 128M \
  -drive id=sd0,if=none,format=raw,file="$DISK" \
  -device ahci,id=ahci0 -device ide-hd,drive=sd0,bus=ahci0.0 \
  -kernel "$IMAGE" \
  -display sdl \
  -serial stdio \
  -no-reboot < /dev/tty > /dev/null 2>&1 &

QEMU_PID=$!
wait $QEMU_PID 2>/dev/null
[ -n "$DRIVER_PID" ] && kill $DRIVER_PID 2>/dev/null
echo "[gui] done"
