"""tools/fuzzer.py -- naive CAN fuzzer over IDs and payloads.

    python tools/fuzzer.py --count 200 [--ids 0x200-0x2FF]
Sends randomized frames and watches for anomalous responses / state changes.
Intended against the emulator only; a fuzzer on a real bus can be dangerous,
which is exactly the kind of safety point the write-up makes.
"""
import argparse, os, random, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from canlab_common import open_bus, frame  # noqa: E402


def parse_range(s):
    lo, hi = s.split("-")
    return int(lo, 16), int(hi, 16)


def fuzz(count, id_range):
    lo, hi = id_range
    bus = open_bus()
    responses = 0
    for _ in range(count):
        arb = random.randint(lo, hi)
        data = bytes(random.randint(0, 255) for _ in range(random.randint(1, 8)))
        bus.send(frame(arb, data))
        r = bus.recv(timeout=0.02)
        if r is not None:
            responses += 1
        time.sleep(0.002)
    bus.shutdown()
    print(f"[fuzzer] sent {count} frames in {lo:#05x}-{hi:#05x}; "
          f"{responses} responses observed")
    return responses


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=200)
    ap.add_argument("--ids", default="0x700-0x7FF")
    a = ap.parse_args()
    fuzz(a.count, parse_range(a.ids))
