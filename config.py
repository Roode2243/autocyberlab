"""
Shared configuration for autocyberlab.

All scripts import bus parameters, arbitration IDs, and timing
constants from here so that a single change propagates everywhere.
"""

# ── CAN Bus ──────────────────────────────────────────────────────────
CHANNEL = 'vcan0'
INTERFACE = 'socketcan'

# ── VEHICLE_STATUS message (ID 0x100) ───────────────────────────────
VEHICLE_STATUS_ID = 0x100
VEHICLE_STATUS_PERIOD_S = 0.1          # 100 ms — realistic powertrain rate
VEHICLE_STATUS_TIMEOUT_S = 0.5         # dashboard watchdog: 5× the period

# ── UDS addressing ──────────────────────────────────────────────────
UDS_REQUEST_ID = 0x700
UDS_RESPONSE_ID = 0x708

# ── DBC path ────────────────────────────────────────────────────────
DBC_PATH = 'dbc/vehicle.dbc'
