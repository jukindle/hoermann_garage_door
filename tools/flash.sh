#!/usr/bin/env bash
# Copies a UF2 image onto a Pico that is in BOOTSEL mode (drive "RPI-RP2").
# Needs no root and no udev rule, unlike picotool.
#
#   tools/flash.sh bench      build and flash the bench build
#   tools/flash.sh release    build and flash the release build (BOOTSEL held)
#
# bench:   if a bench build is already running, it is asked over USB serial to
#          reboot into the bootloader. Otherwise hold BOOTSEL while plugging in.
# release: the release build has no USB, so BOOTSEL must be held while plugging in.
set -euo pipefail
cd "$(dirname "$0")/.."
ENV="pico_${1:?usage: flash.sh bench|release}"
PIO="${PIO:-$(command -v pio || echo "$HOME/.platformio/penv/bin/pio")}"
PY="$(dirname "$PIO")/python"

"$PIO" run -e "$ENV"
UF2=".pio/build/$ENV/firmware.uf2"

find_drive() { lsblk -rno NAME,LABEL | awk '$2=="RPI-RP2"{print "/dev/"$1; exit}'; }

if [ -z "$(find_drive)" ]; then
  PORT="$(ls /dev/serial/by-id/usb-Raspberry_Pi_Pico* 2>/dev/null | head -1 || true)"
  if [ -n "$PORT" ]; then
    echo "Asking the running firmware on $PORT to enter the bootloader (1200 baud touch)..."
    "$PY" -c "import serial,sys,time; s=serial.Serial(sys.argv[1],1200); s.dtr=False; time.sleep(0.2); s.close()" "$PORT" || true
  fi
fi

echo "Waiting for the RPI-RP2 drive (hold BOOTSEL while plugging in if it does not appear)..."
for _ in $(seq 1 120); do
  DEV="$(find_drive)"
  [ -n "$DEV" ] && break
  sleep 0.5
done
[ -n "${DEV:-}" ] || { echo "No RPI-RP2 drive found." >&2; exit 1; }

MP=""
for _ in $(seq 1 20); do
  MP="$(lsblk -rno MOUNTPOINT "$DEV" | head -1)"
  [ -n "$MP" ] && break
  udisksctl mount -b "$DEV" >/dev/null 2>&1 || true
  sleep 0.5
done
[ -n "$MP" ] || { echo "Could not mount $DEV." >&2; exit 1; }

cp "$UF2" "$MP/"
sync
echo "Flashed $UF2 via $MP. The Pico restarts by itself."
