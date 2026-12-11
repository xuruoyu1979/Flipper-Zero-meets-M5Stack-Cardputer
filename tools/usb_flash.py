#!/usr/bin/env python3
"""Flash the Flipper application slot without touching the USB cable.

The ESP32-S3 can only be flashed from the ROM download mode, normally entered
by holding G0 while plugging the cable in. That is hard on the connector, so
the firmware now exposes a software trigger: it watches the CDC interface for
the line "!flash" and resets into the ROM bootloader when it sees it.

Usage (inside the ESP-IDF environment, so esptool.py is on PATH):

    python3 tools/usb_flash.py                 # build_cardputer_adv/furi_esp32.bin
    python3 tools/usb_flash.py path/to/app.bin
    python3 tools/usb_flash.py --no-reboot     # stay in the bootloader after writing
    python3 tools/usb_flash.py --only-reboot   # just boot the current image

After writing, the image is started with `--after watchdog_reset`: the ROM
stub triggers a watchdog reset, which works even though the board's reset line
is not wired to the USB connector. No replugging anywhere in the cycle.
"""

import argparse
import os
import subprocess
import sys
import time

try:
    import serial
except ImportError:
    sys.exit("pyserial is required: pip install pyserial")

DEFAULT_PORT = "/dev/ttyACM0"
APP_ADDR = "0x170000"
DEFAULT_BIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "build_cardputer_adv",
    "furi_esp32.bin",
)


def send_flash_request(port):
    print(f"[1/3] asking {port} to reboot into the ROM bootloader")
    with serial.Serial(port, 115200, timeout=1, dsrdtr=False, rtscts=False) as ser:
        ser.write(b"!flash\n")
        ser.flush()
        time.sleep(0.5)
    # The USB peripheral disappears while the chip resets.
    deadline = time.time() + 15
    while os.path.exists(port) and time.time() < deadline:
        time.sleep(0.1)
    time.sleep(1.0)


def wait_for_port(port, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(port):
            return True
        time.sleep(0.2)
    return False


def run_esptool(port, args):
    cmd = ["esptool.py", "--chip", "esp32s3", "-p", port] + args
    print("      " + " ".join(cmd))
    return subprocess.call(cmd)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", nargs="?", default=DEFAULT_BIN)
    ap.add_argument("--port", default=DEFAULT_PORT)
    ap.add_argument("--no-reboot", action="store_true", help="leave the chip in the bootloader")
    ap.add_argument("--only-reboot", action="store_true", help="boot the image already flashed")
    args = ap.parse_args()

    if not args.only_reboot:
        if not os.path.exists(args.image):
            sys.exit(f"image not found: {args.image}")
        if os.path.exists(args.port):
            send_flash_request(args.port)
        else:
            print("[1/3] port already gone, assuming the bootloader is active")

        if not wait_for_port(args.port):
            sys.exit(f"{args.port} did not come back; is the cable connected?")

        size = os.path.getsize(args.image)
        print(f"[2/3] writing {size} bytes at {APP_ADDR}")
        after = ["--after", "no_reset" if args.no_reboot else "watchdog_reset"]
        rc = run_esptool(
            args.port,
            ["--before", "no_reset"] + after + ["write_flash", APP_ADDR, args.image],
        )
        if rc != 0:
            sys.exit(rc)
    else:
        if not wait_for_port(args.port):
            sys.exit(f"{args.port} not found")

    if args.no_reboot:
        print("[3/3] done, chip left in the bootloader")
        return

    print("[3/3] booting the firmware")

    rc = run_esptool(args.port, ["--before", "no_reset", "--after", "watchdog_reset", "run"])
    if rc != 0:
        sys.exit(rc)
    print("done")


if __name__ == "__main__":
    main()
