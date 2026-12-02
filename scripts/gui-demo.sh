#!/bin/bash
# gui-demo.sh — one clean, RECORDED interactive GUI session:
# boot the product image on an SDL window (Xvfb), type the demo
# session through the REAL keyboard path (xdotool XTEST events into
# the focused QEMU window), screenshot after each answer, and record
# the whole screen as an MP4. Everything is paced; nothing greps.
set -uo pipefail
cd /home/z/my-project/r7

QEMU_ROOT=/home/z/my-project/tools/qemu-root
export LD_LIBRARY_PATH="$QEMU_ROOT/usr/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu"
export QEMU_MODULE_DIR="$QEMU_ROOT/usr/lib/x86_64-linux-gnu/qemu"
export PATH="$QEMU_ROOT/usr/bin:$PATH"
QEMU="$QEMU_ROOT/usr/bin/qemu-system-x86_64"
DISPLAY=${DISPLAY:-:99}
export DISPLAY

OUT=${1:-/tmp/gui-demo}; mkdir -p "$OUT"
SERIAL=$OUT/serial.log

# fresh disk copy (re-runs must not fight the write lock)
rm -f /tmp/sdisk-gui.img; cp target/sdisk0.img /tmp/sdisk-gui.img

echo "[gui-demo] starting QEMU (SDL on $DISPLAY)"
timeout 120 "$QEMU" \
  -L "$QEMU_ROOT/usr/share/qemu" \
  -machine pc -cpu max -m 128M \
  -drive id=sd0,if=none,format=raw,file=/tmp/sdisk-gui.img \
  -device ahci,id=ahci0 -device ide-hd,drive=sd0,bus=ahci0.0 \
  -kernel target/aegis-boot-product.elf \
  -display sdl -serial file:"$SERIAL" -no-reboot &
QPID=$!

# start the screen recorder now (boot included in the video)
ffmpeg -y -f x11grab -framerate 10 -video_size 800x600 -i "$DISPLAY" \
  -c:v libx264 -pix_fmt yuv420p "$OUT/session.mp4" >"$OUT/ffmpeg.log" 2>&1 &
FPID=$!

# wait for the shell banner
for i in $(seq 60); do grep -aq "\[SH\] up" "$SERIAL" 2>/dev/null && break; sleep 1; done
grep -aq "\[SH\] up" "$SERIAL" || { echo "[gui-demo] no shell banner"; kill $QPID $FPID; exit 1; }
echo "[gui-demo] shell up — typing the session"

WID=$(xdotool search --onlyvisible --name "QEMU" | head -1)
xdotool windowfocus "$WID"

shot() { ffmpeg -y -f x11grab -video_size 800x600 -i "$DISPLAY" -frames:v 1 "$OUT/$1" >/dev/null 2>&1; }
type_cmd() {  # type_cmd <label> <text...>
  local label=$1; shift
  xdotool type --delay 350 "$*"
  sleep 0.3; xdotool key Return
  sleep 4           # let the shell print its answer
  shot "$label"
  echo "[gui-demo] $label done"
}

type_cmd 01-boot "echo hello from aegis-sh"
type_cmd 02-ls "ls /pub"
type_cmd 03-cat "cat /pub/hello.txt"
type_cmd 04-mkdir "mkdir /pub/guidemo"
shot 05-idle
sleep 2

echo "[gui-demo] closing"
kill $QPID $FPID 2>/dev/null
wait $QPID 2>/dev/null
echo "[gui-demo] done — artifacts in $OUT"
