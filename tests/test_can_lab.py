"""
Regression tests for the CAN red-team lab. Runs entirely on the in-process
virtual bus: an Ecu is started in a thread, tools/attacks/defenses run against
it, and we assert both that attacks work AND that the defenses catch/stop them.
"""
import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ecu.ecu_emulator import Ecu  # noqa: E402
from tools.uds_client import UdsClient  # noqa: E402
from tools import arbid_discovery  # noqa: E402
from attacks.spoof_attack import spoof  # noqa: E402
from defense.monitor import CadenceMonitor, sign_frame, verify_frame  # noqa: E402
from canlab_common import open_bus, ID_SPEED  # noqa: E402


@pytest.fixture()
def ecu():
    e = Ecu()
    e.start()
    time.sleep(0.3)
    yield e
    e.stop()
    time.sleep(0.1)


def test_arbid_discovery_finds_broadcasts(ecu):
    ids = arbid_discovery.discover(1.0)
    assert ID_SPEED in ids
    assert len(ids) >= 4


def test_uds_vin_readable_without_security(ecu):
    c = UdsClient()
    try:
        assert c.read_data_by_id(0xF190) == b"1HGCM"
    finally:
        c.close()


def test_uds_security_access_unlock(ecu):
    c = UdsClient()
    try:
        assert c.security_access() is True
        # secret DID only returns after the seed/key handshake
        assert c.read_data_by_id(0x0201) == b"\xca\xfe"
    finally:
        c.close()


def test_spoof_is_detected_by_cadence_monitor(ecu):
    mon = CadenceMonitor()
    bus = open_bus()
    stop = time.time() + 2.0

    def watch():
        while time.time() < stop:
            m = bus.recv(timeout=0.3)
            if m:
                mon.observe(m.arbitration_id, m.timestamp or time.time())

    t = threading.Thread(target=watch)
    t.start()
    time.sleep(0.3)
    spoof(240, 1.2)  # inject forged speed faster than the ECU cadence
    t.join()
    bus.shutdown()
    assert len(mon.alerts) > 0  # injection produced cadence anomalies


def test_message_auth_stops_spoof_and_replay():
    """Signed frames with a monotonic counter defeat both spoofing and replay."""
    payload = b"\x00\x3c\x00\x00\x00\x00"  # speed=60
    signed = sign_frame(ID_SPEED, counter=5, payload=payload)

    # genuine, fresh frame verifies
    assert verify_frame(ID_SPEED, signed, last_counter=4) is True
    # replay of the same frame (counter not advanced) is rejected
    assert verify_frame(ID_SPEED, signed, last_counter=5) is False
    # a spoof without a valid tag is rejected
    forged = payload + b"\x00\x06" + b"\x00\x00\x00"
    assert verify_frame(ID_SPEED, forged, last_counter=5) is False
    # tampering with the payload invalidates the tag
    tampered = bytearray(signed)
    tampered[0] ^= 0xFF
    assert verify_frame(ID_SPEED, bytes(tampered), last_counter=4) is False
