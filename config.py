"""
Shared configuration for autocyberlab.

All scripts import bus parameters, arbitration IDs, and timing
constants from here so that a single change propagates everywhere.
"""

# ── CAN Buses (Multi-Domain Network Topology) ───────────────────────
CHANNEL = 'vcan0'                      # Default / Body / Infotainment / OBD Bus
CHANNEL_BODY = 'vcan0'                 # Public / Diagnostic / Infotainment domain
CHANNEL_POWERTRAIN = 'vcan1'           # Protected Powertrain & Chassis domain
INTERFACE = 'socketcan'


# ── VEHICLE_STATUS message (ID 0x100) ───────────────────────────────
VEHICLE_STATUS_ID = 0x100
VEHICLE_STATUS_PERIOD_S = 0.1          # 100 ms — realistic powertrain rate
VEHICLE_STATUS_TIMEOUT_S = 0.5         # dashboard watchdog: 5× the period

# ── SecOC (Secure Onboard Communication) ────────────────────────────
# 128-bit pre-shared symmetric key for HMAC-SHA256 (AUTOSAR SecOC profile)
SECOC_KEY = b'AutoCyberLab128!'
SECOC_FRESHNESS_MAX = 255              # 8-bit wrapping freshness counter

# ── UDS addressing & security ───────────────────────────────────────
UDS_REQUEST_ID = 0x700
UDS_RESPONSE_ID = 0x708
UDS_VIN = "WAUZZZ8V1KA123456"          # Full 17-character ISO 3779 compliant VIN
UDS_SEED_MASK = 0x5A3C                 # SecurityAccess (0x27) algorithm constant: Key = (Seed ^ MASK) + 0x1111 & 0xFFFF

# ── DBC path ────────────────────────────────────────────────────────
DBC_PATH = 'dbc/vehicle.dbc'

