"""
Shared helpers: one place to decide which CAN backend the lab talks to.

Default is python-can's in-process 'virtual' bus so the whole lab (emulator,
tools, attacks, defense, tests) runs with no kernel modules and no root. Point
it at a real SocketCAN virtual interface by setting env vars:

    export CANLAB_INTERFACE=socketcan
    export CANLAB_CHANNEL=vcan0        # created by scripts/setup_vcan.sh

Every module imports open_bus() from here, so switching backends is one change.
"""
from __future__ import annotations

import os

import can

INTERFACE = os.environ.get("CANLAB_INTERFACE", "virtual")
CHANNEL = os.environ.get("CANLAB_CHANNEL", "canlab")

# --- arbitration-ID map for the emulated vehicle -------------------------
# (deliberately small and documented; a real bus has hundreds of IDs)
ID_SPEED = 0x244        # wheel/vehicle speed broadcast
ID_RPM = 0x201          # engine RPM broadcast
ID_DOORS = 0x19B        # door/lock status
ID_LIGHTS = 0x188       # exterior lights
ID_UDS_REQUEST = 0x7E0  # diagnostic request (tester -> ECU)
ID_UDS_RESPONSE = 0x7E8 # diagnostic response (ECU -> tester)

KNOWN_IDS = {
    ID_SPEED: "vehicle_speed",
    ID_RPM: "engine_rpm",
    ID_DOORS: "door_status",
    ID_LIGHTS: "exterior_lights",
    ID_UDS_REQUEST: "uds_request",
    ID_UDS_RESPONSE: "uds_response",
}


def open_bus(receive_own_messages: bool = False) -> can.BusABC:
    """Open the lab bus with the configured backend."""
    return can.Bus(
        interface=INTERFACE,
        channel=CHANNEL,
        receive_own_messages=receive_own_messages,
    )


def frame(arb_id: int, data: bytes) -> can.Message:
    return can.Message(
        arbitration_id=arb_id, data=data, is_extended_id=False
    )
