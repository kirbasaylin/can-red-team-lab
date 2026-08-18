"""tools/arbid_discovery.py -- passively enumerate active arbitration IDs.

    python tools/arbid_discovery.py --seconds 3
Reports each observed ID, frame count, and a best-effort label. Baselining the
normal ID set is the first step of both recon and the defensive allowlist.
"""
import argparse, os, sys, time
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from canlab_common import open_bus, KNOWN_IDS  # noqa: E402


def discover(seconds):
    bus = open_bus()
    seen = Counter()
    end = time.time() + seconds
    while time.time() < end:
        m = bus.recv(timeout=0.5)
        if m:
            seen[m.arbitration_id] += 1
    bus.shutdown()
    for arb, count in sorted(seen.items()):
        label = KNOWN_IDS.get(arb, "unknown")
        print(f"  0x{arb:03X}  x{count:<5}  {label}")
    print(f"[discovery] {len(seen)} distinct arbitration IDs in {seconds}s")
    return dict(seen)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=3)
    a = ap.parse_args()
    discover(a.seconds)
