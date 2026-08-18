# Vehicle CAN Red-Team Lab

**Stack:** C++ · Python · CAN · ARM · SocketCAN · Linux
**Timeline:** Jan 2026 – Apr 2026

An automotive CAN-bus penetration-testing lab built around an **emulated
vehicle**. It provides ECU emulation, traffic capture, replay, fuzzing,
arbitration-ID discovery, and UDS diagnostic-session testing against an
intentionally weak diagnostic server — then closes the loop with defenses
(cadence-based intrusion detection and SecOC-style message authentication) and
regression tests that prove the attacks are caught.

> ⚠️ **Scope & ethics.** The target is an emulated ECU that lives entirely on a
> CAN bus you create — by default python-can's in-process *virtual* bus (no
> kernel modules, no root), optionally a Linux SocketCAN `vcan0`. Nothing here
> talks to a real vehicle. CAN fuzzing/injection on a real car is dangerous and
> illegal without authorization; this lab exists to learn the protocol and its
> defenses safely. See the fuzzer note below.

---

## What it does

| Capability | Component |
|---|---|
| ECU emulation (telemetry + UDS server) | `ecu/ecu_emulator.py` |
| Traffic capture (candump-style log) | `tools/capture.py` |
| Message replay | `tools/replay.py`, C++ `cpp/can_send.cpp` |
| Arbitration-ID discovery | `tools/arbid_discovery.py` |
| CAN fuzzing | `tools/fuzzer.py` |
| Diagnostic-session / security-access testing | `tools/uds_client.py` |
| Spoofing & replay attacks | `attacks/spoof_attack.py`, `attacks/replay_attack.py` |
| Intrusion detection + message auth (defense) | `defense/monitor.py` |

## The intentionally-vulnerable target

`ecu/ecu_emulator.py` broadcasts speed/RPM/door/light frames and runs a small
UDS (ISO 14229) server with deliberately weak diagnostics, mirroring real-world
findings:

- **No message authentication** on the bus → spoofing and replay both work.
- **Constant security-access seed** (`0x1234`) and a **trivial key algorithm**
  (`seed XOR 0xFFFF`) → security access is bypassable.
- **Write-data-by-identifier allowed in an extended session without security
  access** → unsafe diagnostic access.

Each of these is exercised by a tool and then addressed by a defense.

## Quick start (virtual bus, no root)

```bash
pip install -r requirements.txt

# Terminal 1 — bring the emulated vehicle online
python ecu/ecu_emulator.py

# Terminal 2 — recon, diagnostics, attack
python tools/arbid_discovery.py --seconds 3       # enumerate live IDs
python tools/capture.py --seconds 5 --out cap.log # record traffic
python tools/uds_client.py --unlock               # weak security-access handshake
python attacks/spoof_attack.py --speed 240        # forge the speed reading

# Terminal 3 — watch the defense catch it
python defense/monitor.py --seconds 6             # cadence anomaly alerts
```

## Running against a real SocketCAN interface

```bash
sudo scripts/setup_vcan.sh vcan0        # create + bring up vcan0
export CANLAB_INTERFACE=socketcan
export CANLAB_CHANNEL=vcan0
make cpp && ./cpp/can_send vcan0 244 00 3c 00 00 00 00   # raw C++ inject
candump vcan0                            # from can-utils, to observe
```

Every Python module reads the backend from `canlab_common.open_bus()`, so the
same code runs on the virtual bus or on `vcan0` with only the two env vars
changed.

## Defense: from detection to prevention

`defense/monitor.py` implements two layers:

1. **Cadence/frequency IDS.** Each broadcast ID has an expected period; a spoof
   or replay that out-paces the real ECU trips an anomaly alert. Non-invasive —
   it needs no ECU changes and catches the injection in the test suite.
2. **Message authentication (the real fix).** `sign_frame()` appends a counter
   and a truncated HMAC over `(id, counter, payload)`; `verify_frame()` rejects
   any frame with a bad tag and enforces a monotonic counter, defeating **both**
   spoofing (no valid tag) and replay (stale counter). This is a lab-scale
   stand-in for AUTOSAR **SecOC**.

The regression suite asserts the spoof is detected and that signing stops both
spoofing and replay.

## Tests

```bash
make test        # 5 tests: discovery, UDS VIN, security-access, spoof-detect, msg-auth
```

They run on the virtual bus, so CI needs no special privileges (see
`.github/workflows/ci.yml`).

## Reverse-engineering & firmware note

The RE half of the resume bullet — recovering CAN state machines and diagnostic
logic from firmware — maps onto this lab as follows: the emulator's UDS state
machine (session → security access → read/write) is the kind of logic you'd
recover from a stripped ECU image in Ghidra, then model and attack. Extending
the emulator with a firmware-style flash-download (UDS 0x34/0x36/0x37) routine
and reversing it is a natural next exercise.

## ARM note

ECUs are overwhelmingly ARM (Cortex-M / -R). The tooling here is
architecture-independent (it speaks CAN, not machine code); the ARM angle shows
up when reversing real ECU firmware images, which is covered in the RE lab in
the companion repository.

## License

MIT — see [LICENSE](LICENSE).
