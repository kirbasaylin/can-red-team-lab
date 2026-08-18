"""
ecu/ecu_emulator.py -- a small emulated vehicle on the CAN bus.

Broadcasts periodic telemetry (speed, RPM, doors, lights) and answers a subset
of UDS (ISO 14229) diagnostic requests, including a deliberately weak "unlock"
security-access flow so the diagnostic-testing tools have something to probe.

This is the intentionally-vulnerable *target* of the lab -- the automotive
analogue of a deliberately-broken web app. It only ever touches the configured
CAN bus (virtual by default).

Run standalone:
    python ecu/ecu_emulator.py        # Ctrl-C to stop
Or embed in tests via Ecu(...) in a thread.
"""
from __future__ import annotations

import os
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from canlab_common import (  # noqa: E402
    ID_DOORS, ID_LIGHTS, ID_RPM, ID_SPEED,
    ID_UDS_REQUEST, ID_UDS_RESPONSE, open_bus, frame,
)

# UDS service IDs (subset)
UDS_DIAGNOSTIC_SESSION_CONTROL = 0x10
UDS_ECU_RESET = 0x11
UDS_SECURITY_ACCESS = 0x27
UDS_READ_DATA_BY_ID = 0x22
UDS_WRITE_DATA_BY_ID = 0x2E
UDS_POSITIVE_OFFSET = 0x40
UDS_NEGATIVE_RESPONSE = 0x7F

SESSION_DEFAULT = 0x01
SESSION_EXTENDED = 0x03


class Ecu:
    def __init__(self):
        self.bus = open_bus(receive_own_messages=False)
        self.running = False
        self.speed = 0            # km/h
        self.rpm = 800            # idle
        self.doors_locked = True
        self.lights_on = False
        # Diagnostic state (the interesting, attackable part)
        self.session = SESSION_DEFAULT
        self.security_unlocked = False
        self._seed = 0x0000
        self._threads = []

    # ---- lifecycle ------------------------------------------------------
    def start(self):
        self.running = True
        self._threads = [
            threading.Thread(target=self._broadcast_loop, daemon=True),
            threading.Thread(target=self._diagnostic_loop, daemon=True),
        ]
        for t in self._threads:
            t.start()

    def stop(self):
        self.running = False
        for t in self._threads:
            t.join(timeout=1)
        self.bus.shutdown()

    # ---- periodic telemetry --------------------------------------------
    def _broadcast_loop(self):
        tick = 0
        while self.running:
            # simple driving model so captures look alive
            self.rpm = 800 + (self.speed * 35)
            self.bus.send(frame(ID_SPEED, struct.pack(">H", self.speed) + b"\x00" * 6))
            self.bus.send(frame(ID_RPM, struct.pack(">H", self.rpm) + b"\x00" * 6))
            self.bus.send(frame(ID_DOORS, bytes([0x01 if self.doors_locked else 0x00])))
            self.bus.send(frame(ID_LIGHTS, bytes([0x01 if self.lights_on else 0x00])))
            if tick % 20 == 0:
                self.speed = (self.speed + 5) % 120
            tick += 1
            time.sleep(0.05)

    # ---- UDS diagnostic server -----------------------------------------
    def _diagnostic_loop(self):
        while self.running:
            msg = self.bus.recv(timeout=0.2)
            if not msg or msg.arbitration_id != ID_UDS_REQUEST:
                continue
            self._handle_uds(bytes(msg.data))

    def _send_uds(self, payload: bytes):
        # pad to 8 bytes as most simple CAN-UDS transports expect
        self.bus.send(frame(ID_UDS_RESPONSE, payload.ljust(8, b"\x00")[:8]))

    def _nack(self, sid: int, code: int):
        self._send_uds(bytes([UDS_NEGATIVE_RESPONSE, sid, code]))

    def _handle_uds(self, data: bytes):
        if not data:
            return
        sid = data[0]

        if sid == UDS_DIAGNOSTIC_SESSION_CONTROL:
            self.session = data[1] if len(data) > 1 else SESSION_DEFAULT
            self._send_uds(bytes([sid + UDS_POSITIVE_OFFSET, self.session]))

        elif sid == UDS_SECURITY_ACCESS:
            self._handle_security_access(data)

        elif sid == UDS_READ_DATA_BY_ID:
            did = struct.unpack(">H", data[1:3])[0] if len(data) >= 3 else 0
            # WEAKNESS: sensitive DID readable without security in extended session
            if did == 0xF190:  # VIN
                self._send_uds(bytes([sid + UDS_POSITIVE_OFFSET]) +
                               data[1:3] + b"1HGCM")
            elif did == 0x0201:  # "secret" calibration -> should need security
                if self.security_unlocked:
                    self._send_uds(bytes([sid + UDS_POSITIVE_OFFSET]) +
                                   data[1:3] + b"\xca\xfe")
                else:
                    self._nack(sid, 0x33)  # securityAccessDenied
            else:
                self._nack(sid, 0x31)  # requestOutOfRange

        elif sid == UDS_WRITE_DATA_BY_ID:
            # WEAKNESS: write allowed in extended session without security access
            if self.session == SESSION_EXTENDED:
                self._send_uds(bytes([sid + UDS_POSITIVE_OFFSET]) + data[1:3])
            else:
                self._nack(sid, 0x33)

        elif sid == UDS_ECU_RESET:
            self._send_uds(bytes([sid + UDS_POSITIVE_OFFSET, 0x01]))
            self.security_unlocked = False
            self.session = SESSION_DEFAULT

        else:
            self._nack(sid, 0x11)  # serviceNotSupported

    def _handle_security_access(self, data: bytes):
        sub = data[1] if len(data) > 1 else 0
        if sub == 0x01:  # requestSeed
            self._seed = 0x1234  # WEAKNESS: constant seed, no entropy
            self._send_uds(bytes([UDS_SECURITY_ACCESS + UDS_POSITIVE_OFFSET, 0x01])
                           + struct.pack(">H", self._seed))
        elif sub == 0x02:  # sendKey
            key = struct.unpack(">H", data[2:4])[0] if len(data) >= 4 else 0
            # WEAKNESS: trivial key algorithm (seed XOR 0xFFFF)
            if key == (self._seed ^ 0xFFFF):
                self.security_unlocked = True
                self._send_uds(bytes([UDS_SECURITY_ACCESS + UDS_POSITIVE_OFFSET, 0x02]))
            else:
                self._nack(UDS_SECURITY_ACCESS, 0x35)  # invalidKey
        else:
            self._nack(UDS_SECURITY_ACCESS, 0x12)


def main():
    ecu = Ecu()
    ecu.start()
    print(f"[ecu] emulated vehicle online on {os.environ.get('CANLAB_CHANNEL', 'canlab')}")
    print("[ecu] broadcasting speed/rpm/doors/lights; UDS server on 0x7E0/0x7E8")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[ecu] shutting down")
        ecu.stop()


if __name__ == "__main__":
    main()
