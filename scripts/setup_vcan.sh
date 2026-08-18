#!/usr/bin/env bash
# Create a virtual SocketCAN interface (vcan0) for running the lab against a
# real kernel CAN stack instead of the in-process python-can virtual bus.
# Requires Linux + root (the container used for CI uses the virtual backend).
set -euo pipefail

IFACE="${1:-vcan0}"

sudo modprobe vcan
if ! ip link show "$IFACE" >/dev/null 2>&1; then
    sudo ip link add dev "$IFACE" type vcan
fi
sudo ip link set up "$IFACE"
echo "[setup] $IFACE is up. Use it with:"
echo "  export CANLAB_INTERFACE=socketcan"
echo "  export CANLAB_CHANNEL=$IFACE"
echo "Inspect traffic with: candump $IFACE   (from can-utils)"
