#!/usr/bin/env python3
"""Capture the Cardputer ADV serial log, following the port across reboots.

The ESP32-S3 re-enumerates its USB CDC interface on every reset, and the
device name can change (ttyACM0 -> ttyACM1). A capture bound to one name loses
exactly the interesting part - the panic output right before a crash. This
tool rescans /dev/ttyACM* whenever the current port goes away and keeps
appending to the same file, marking the port switches.

Usage:
    python3 tools/nfc_serial_log.py /tmp/le.log --seconds 240
"""

import argparse
import glob
import time

import serial


def pick_port():
    for dev in sorted(glob.glob("/dev/ttyACM*")):
        try:
            port = serial.Serial(dev, 115200, timeout=0.4, dsrdtr=False, rtscts=False)
            return dev, port
        except Exception:
            continue
    return None, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("output")
    ap.add_argument("--seconds", type=float, default=240)
    args = ap.parse_args()

    deadline = time.time() + args.seconds
    current, ser = None, None

    with open(args.output, "wb") as out:
        while time.time() < deadline:
            if ser is None:
                dev, ser = pick_port()
                if ser is None:
                    time.sleep(0.2)
                    continue
                current = dev
                out.write(f"\n=== port {dev} ===\n".encode())
                out.flush()

            try:
                data = ser.read(4096)
            except Exception:
                try:
                    ser.close()
                except Exception:
                    pass
                ser = None
                continue

            if data:
                out.write(data)
                out.flush()

        if ser is not None:
            ser.close()


if __name__ == "__main__":
    main()
