"""
defense/monitor.py -- intrusion-detection for the CAN bus.

Two complementary defenses against the attacks in ../attacks:

1. Cadence / frequency anomaly detection. Each broadcast ID has an expected
   period; a spoof or replay that out-paces the real ECU shows up as an
   abnormally short inter-arrival time for that ID. This catches the injection
   without needing to change the ECUs.

2. Message authentication (the real fix). ecu_with_auth-style senders append a
   truncated HMAC over (id, counter, payload); verify_frame() rejects any frame
   with a bad or missing tag, which stops both spoofing and replay (the counter
   defeats replay). This is a lab-scale stand-in for AUTOSAR SecOC.

Run as a live monitor:
    python defense/monitor.py --seconds 5
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import struct
import sys
import time
from collections import defaultdict, deque

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from canlab_common import (  # noqa: E402
    ID_DOORS, ID_LIGHTS, ID_RPM, ID_SPEED, open_bus,
)

# Expected broadcast period (seconds) per ID, from baselining a clean capture.
EXPECTED_PERIOD = {
    ID_SPEED: 0.05, ID_RPM: 0.05, ID_DOORS: 0.05, ID_LIGHTS: 0.05,
}
# Flag as anomalous if frames arrive faster than this fraction of expected.
CADENCE_TOLERANCE = 0.4

# --- message authentication (SecOC-style) --------------------------------
_MAC_KEY = b"lab-shared-ecu-key-change-me"


def sign_frame(arb_id: int, counter: int, payload: bytes) -> bytes:
    """Return payload || counter(2) || truncated-HMAC(3)."""
    mac = hmac.new(
        _MAC_KEY, struct.pack(">HH", arb_id, counter) + payload, hashlib.sha256
    ).digest()[:3]
    return payload + struct.pack(">H", counter) + mac


def verify_frame(arb_id: int, framed: bytes, last_counter: int) -> bool:
    """Verify a signed frame and enforce a monotonic counter (anti-replay)."""
    if len(framed) < 5:
        return False
    payload, counter_b, mac = framed[:-5], framed[-5:-3], framed[-3:]
    counter = struct.unpack(">H", counter_b)[0]
    if counter <= last_counter:          # replayed / stale
        return False
    expected = hmac.new(
        _MAC_KEY, struct.pack(">HH", arb_id, counter) + payload, hashlib.sha256
    ).digest()[:3]
    return hmac.compare_digest(mac, expected)


class CadenceMonitor:
    def __init__(self):
        self.last_seen = {}
        self.alerts = []
        self.counts = defaultdict(int)

    def observe(self, arb_id: int, ts: float):
        self.counts[arb_id] += 1
        period = EXPECTED_PERIOD.get(arb_id)
        if period and arb_id in self.last_seen:
            gap = ts - self.last_seen[arb_id]
            if gap < period * CADENCE_TOLERANCE:
                self.alerts.append(
                    (arb_id, gap, f"0x{arb_id:03X} arrived in {gap*1000:.1f}ms "
                                  f"(expected ~{period*1000:.0f}ms) -- injection?")
                )
        self.last_seen[arb_id] = ts


def run(seconds: float):
    bus = open_bus()
    mon = CadenceMonitor()
    end = time.time() + seconds
    while time.time() < end:
        m = bus.recv(timeout=0.5)
        if m:
            mon.observe(m.arbitration_id, m.timestamp or time.time())
    bus.shutdown()
    for _id, _gap, text in mon.alerts[:20]:
        print("  [ALERT]", text)
    print(f"[monitor] {len(mon.alerts)} cadence anomalies over {seconds}s")
    return mon


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=5)
    a = ap.parse_args()
    run(a.seconds)
