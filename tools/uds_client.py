"""
tools/uds_client.py -- minimal UDS (ISO 14229) client for diagnostic testing.

Exercises the emulator's diagnostic server: enter sessions, request a seed,
compute+send the key (security access), and read/write data by identifier.
This is the "diagnostic-session testing" capability, and it doubles as the
harness the security audit uses to prove the weak security-access flow.

    python tools/uds_client.py --vin          # read VIN (no security)
    python tools/uds_client.py --unlock       # full security-access handshake
"""
from __future__ import annotations

import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from canlab_common import ID_UDS_REQUEST, ID_UDS_RESPONSE, open_bus, frame  # noqa: E402

POS = 0x40
NEG = 0x7F


class UdsClient:
    def __init__(self, bus=None):
        self.bus = bus or open_bus()
        self._own = bus is None

    def _request(self, payload: bytes, timeout=1.0):
        self.bus.send(frame(ID_UDS_REQUEST, payload.ljust(8, b"\x00")[:8]))
        # read until we see a response on the UDS response ID
        import time
        end = time.time() + timeout
        while time.time() < end:
            m = self.bus.recv(timeout=timeout)
            if m and m.arbitration_id == ID_UDS_RESPONSE:
                return bytes(m.data)
        return None

    def diagnostic_session(self, session: int):
        r = self._request(bytes([0x10, session]))
        return r is not None and r[0] == 0x10 + POS

    def read_data_by_id(self, did: int):
        r = self._request(bytes([0x22]) + struct.pack(">H", did))
        if r and r[0] == 0x22 + POS:
            return r[3:].rstrip(b"\x00")
        return None

    def write_data_by_id(self, did: int, value: bytes):
        r = self._request(bytes([0x2E]) + struct.pack(">H", did) + value)
        return r is not None and r[0] == 0x2E + POS

    def security_access(self):
        """Full seed/key handshake. Returns True if unlocked."""
        seed_resp = self._request(bytes([0x27, 0x01]))
        if not seed_resp or seed_resp[0] != 0x27 + POS:
            return False
        seed = struct.unpack(">H", seed_resp[2:4])[0]
        # The emulator's (deliberately trivial) key algorithm: seed XOR 0xFFFF
        key = seed ^ 0xFFFF
        key_resp = self._request(bytes([0x27, 0x02]) + struct.pack(">H", key))
        return key_resp is not None and key_resp[0] == 0x27 + POS

    def close(self):
        if self._own:
            self.bus.shutdown()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vin", action="store_true")
    ap.add_argument("--unlock", action="store_true")
    ap.add_argument("--read-secret", action="store_true")
    a = ap.parse_args()
    c = UdsClient()
    try:
        if a.vin:
            print("VIN:", c.read_data_by_id(0xF190))
        if a.unlock:
            print("security access unlocked:", c.security_access())
        if a.read_secret:
            ok = c.security_access()
            print("unlocked:", ok, "secret DID:", c.read_data_by_id(0x0201))
        if not (a.vin or a.unlock or a.read_secret):
            print("entered extended session:", c.diagnostic_session(0x03))
    finally:
        c.close()


if __name__ == "__main__":
    main()
