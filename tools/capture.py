"""tools/capture.py -- sniff the bus and log frames to a candump-style file.

    python tools/capture.py --seconds 5 --out capture.log
Each line: <timestamp> <arb_id_hex> <dlc> <data_hex>
"""
import argparse, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from canlab_common import open_bus, KNOWN_IDS  # noqa: E402


def capture(seconds, out):
    bus = open_bus()
    end = time.time() + seconds
    n = 0
    with open(out, "w") as fh:
        while time.time() < end:
            m = bus.recv(timeout=0.5)
            if not m:
                continue
            data = m.data.hex()
            fh.write(f"{m.timestamp:.6f} {m.arbitration_id:03X} {m.dlc} {data}\n")
            n += 1
    bus.shutdown()
    print(f"[capture] wrote {n} frames to {out}")
    return n


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=5)
    ap.add_argument("--out", default="capture.log")
    a = ap.parse_args()
    capture(a.seconds, a.out)
