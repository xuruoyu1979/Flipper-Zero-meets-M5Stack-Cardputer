#!/usr/bin/env python3
"""Flash the Cardputer ADV application slot without touching the board.

The ESP32-S3 exposes the ROM bootloader over its USB-Serial-JTAG peripheral,
and esptool can request a reset into that bootloader even while the firmware is
running (`--before usb_reset`). Combined with `--after watchdog_reset`, which
boots the image again from the ROM stub, the whole cycle is cable-free - no
G0, no RESET button, no replugging.

Usage (inside the ESP-IDF environment, so esptool.py is on PATH):

    python3 tools/usb_flash.py                     # build_cardputer_adv/furi_esp32.bin
    python3 tools/usb_flash.py path/to/app.bin
    python3 tools/usb_flash.py --no-reboot         # leave the chip in the bootloader
    python3 tools/usb_flash.py --only-reboot       # just start the current image
"""

import argparse
import glob
import os
import subprocess
import sys

DEFAULT_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "build_cardputer_adv",
    "furi_esp32.bin",
)
APP_ADDR = "0x170000"
# Size of the "flippe" partition on the device (see the partition table at
# 0x8000). An image that overflows it is still written, but the bootloader then
# refuses to start it and the Launcher reboots forever - so refuse here.
APP_SLOT_SIZE = 0x340000


def find_port():
    ports = sorted(glob.glob("/dev/ttyACM*"))
    return ports[0] if ports else "/dev/ttyACM0"


def esptool(port, before, after, args):
    cmd = [
        "esptool.py",
        "--chip",
        "esp32s3",
        "-p",
        port,
        "--before",
        before,
        "--after",
        after,
    ] + args
    print("$ " + " ".join(cmd), flush=True)
    return subprocess.call(cmd)


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("image", nargs="?", default=DEFAULT_BIN)
    ap.add_argument("--port", default=None)
    ap.add_argument("--no-reboot", action="store_true", help="leave the chip in the bootloader")
    ap.add_argument("--only-reboot", action="store_true", help="start the image already flashed")
    args = ap.parse_args()

    port = args.port or find_port()
    after = "no_reset" if args.no_reboot else "watchdog_reset"

    if args.only_reboot:
        return esptool(port, "usb_reset", "no_reset", ["run"])

    if not os.path.exists(args.image):
        sys.exit(f"image not found: {args.image}")

    size = os.path.getsize(args.image)
    if size > APP_SLOT_SIZE:
        sys.exit(
            f"image is {size} bytes but the flippe partition is only "
            f"{APP_SLOT_SIZE} bytes (over by {size - APP_SLOT_SIZE}). "
            "Shrink the build (remove diagnostics) - writing it would make the "
            "device reboot into the Launcher forever."
        )

    print(
        f"port {port}, image {args.image} ({size} bytes, "
        f"{APP_SLOT_SIZE - size} bytes of slot left)",
        flush=True,
    )
    rc = esptool(port, "usb_reset", after, ["write_flash", APP_ADDR, args.image])
    if rc == 0:
        print("done", flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main() or 0)
