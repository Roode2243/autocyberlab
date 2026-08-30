#!/usr/bin/env bash
# Setup virtual CAN interface for autocyberlab.
# Usage: sudo ./setup_vcan.sh

set -euo pipefail

modprobe vcan
ip link add dev vcan0 type vcan 2>/dev/null || true
ip link set up vcan0

echo "vcan0 is up"
ip -details link show vcan0
