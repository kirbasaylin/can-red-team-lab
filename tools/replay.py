"""tools/replay.py -- replay a capture file back onto the bus.

    python tools/replay.py capture.log [--loop]
Demonstrates that a bus with no message authentication accepts recorded frames
verbatim (the basis of the replay attack in attacks/replay_attack.py).
"""
import argparse, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from canlab_common import open_bus, frame  # noqa: E402


def load(path):
    frames = []
    for line in open(path):
        parts = line.split()
        if len(parts) < 3:
            continue
        ts, arb, _dlc = parts[0], parts[1], parts[2]
        data = bytes.fromhex(parts[3]) if len(parts) > 3 else b""
        frames.append((float(ts), int(arb, 16), data))
    return frames


def replay(path, loop=False, respect_timing=True):
    frames = load(path)
    bus = open_bus()
    sent = 0
    try:
        while True:
            prev = None
            for ts, arb, data in frames:
                if respect_timing and prev is not None:
                    time.sleep(min(max(ts - prev, 0), 0.2))
                prev = ts
                bus.send(frame(arb, data))
                sent += 1
            if not loop:
                break
    finally:
        bus.shutdown()
    print(f"[replay] sent {sent} frames from {path}")
    return sent


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("capture")
    ap.add_argument("--loop", action="store_true")
    a = ap.parse_args()
    replay(a.capture, a.loop)
