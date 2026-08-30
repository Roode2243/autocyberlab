#!/usr/bin/env bash
# Setup virtual CAN interfaces for autocyberlab (Multi-bus topology: vcan0 and vcan1).
# Usage: sudo ./setup_vcan.sh

set -euo pipefail

modprobe vcan

# Domain 1: vcan0 (Body / OBD / Diagnostic)
ip link add dev vcan0 type vcan 2>/dev/null || true
ip link set up vcan0

# Domain 2: vcan1 (Powertrain / Chassis)
ip link add dev vcan1 type vcan 2>/dev/null || true
ip link set up vcan1

echo "Virtual CAN network ready:"
ip -details link show vcan0 | grep "vcan"
ip -details link show vcan1 | grep "vcan"

