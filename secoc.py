"""
Secure Onboard Communication (SecOC) module for autocyberlab.

Implements AUTOSAR SecOC profile using HMAC-SHA256 with 32-bit truncation
and an 8-bit monotonic freshness counter.

Frame Layout (8 bytes for ID 0x100 VEHICLE_STATUS):
    Byte 0:    Speed (0-255 km/h)
    Byte 1-2:  Engine RPM (16-bit little-endian)
    Byte 3:    Freshness Counter (0-255, wrapping with window validation)
    Byte 4-7:  Authenticator (4-byte truncated HMAC-SHA256)

Data Authenticated:
    ArbID (2 bytes, big-endian) || Freshness (1 byte) || Payload (Bytes 0-2)

Architectural Design Notes & Trade-offs:
    1. Freshness Counter Width (8-bit vs. AUTOSAR FVM):
       In this lab implementation, an 8-bit monotonic counter is transmitted directly
       in Byte 3. At a 100ms message cycle, an 8-bit counter wraps every 25.6 seconds.
       The modular forward-progress check ((freshness - last) & 0xFF in 1..127) prevents
       immediate replay, but a frame recorded in a prior epoch could theoretically be
       replayed during the matching window in a subsequent epoch if network conditions align.
       Production AUTOSAR SecOC deployments address this using Freshness Value Management (FVM)
       with 64-bit freshness values (combining a Master Trip/Reset Counter, Reset Counter,
       Message Counter, and periodic Freshness Synchronization Messages) where only the least
       significant bits (LSBs) are transmitted on the bus.

    2. State Volatility & ECU Reboots:
       `last_freshness` is tracked in volatile memory (initialized to None upon ECU boot).
       The first received message is accepted to establish the initial synchronization baseline.
       In automotive ECUs, persistence across power cycles and synchronization handshakes
       (e.g., SecOC Sync Messages / Non-Volatile Memory) mitigate post-reset replay windows.

References:
    - AUTOSAR Specification of Secure Onboard Communication (SecOC) R22-11.
    - NIST SP 800-38F / RFC 2104 (HMAC).
"""

import hashlib
import hmac
import struct
import can

from config import SECOC_KEY, VEHICLE_STATUS_ID


def compute_mac(key: bytes, arb_id: int, freshness: int, payload: bytes) -> bytes:
    """
    Compute 4-byte truncated HMAC-SHA256 for a CAN message.

    Args:
        key: Pre-shared secret key (bytes).
        arb_id: CAN arbitration ID (integer).
        freshness: Freshness value counter (0-255).
        payload: Unprotected payload data bytes (e.g. speed and RPM).

    Returns:
        4-byte truncated MAC (bytes).
    """
    auth_data = struct.pack(">H", arb_id) + bytes([freshness & 0xFF]) + payload
    full_digest = hmac.new(key, auth_data, hashlib.sha256).digest()
    return full_digest[:4]


def build_authenticated_message(
    speed: int,
    rpm: int,
    freshness: int,
    arb_id: int = VEHICLE_STATUS_ID,
    key: bytes = SECOC_KEY
) -> can.Message:
    """
    Build a CAN message protected with SecOC (freshness counter + 4-byte MAC).
    """
    payload = bytes([
        speed & 0xFF,
        rpm & 0xFF,
        (rpm >> 8) & 0xFF
    ])
    mac = compute_mac(key, arb_id, freshness, payload)

    data = [
        payload[0],
        payload[1],
        payload[2],
        freshness & 0xFF,
        mac[0],
        mac[1],
        mac[2],
        mac[3]
    ]

    return can.Message(
        arbitration_id=arb_id,
        data=data,
        is_extended_id=False
    )


def verify_message(
    msg_data: bytes | bytearray | list[int],
    arb_id: int = VEHICLE_STATUS_ID,
    last_freshness: int | None = None,
    key: bytes = SECOC_KEY
) -> tuple[bool, str, int]:
    """
    Verify SecOC integrity, authenticity, and freshness of a received frame.

    Args:
        msg_data: 8-byte CAN frame data.
        arb_id: CAN arbitration ID.
        last_freshness: Last accepted freshness counter value (or None).
        key: Pre-shared secret key.

    Returns:
        (is_valid: bool, status_reason: str, freshness: int)
        status_reason is one of: "OK", "INVALID_LENGTH", "REPLAY_DETECTED", "MAC_INVALID"
    """
    if len(msg_data) < 8:
        return False, "INVALID_LENGTH", 0

    payload = bytes(msg_data[0:3])
    freshness = msg_data[3]
    rx_mac = bytes(msg_data[4:8])

    # Freshness Check: Monotonic increase (allowing for 8-bit wrap-around within window of 127)
    if last_freshness is not None:
        delta = (freshness - last_freshness) & 0xFF
        # Valid delta is between 1 and 127 (forward progress)
        if delta == 0 or delta > 127:
            return False, "REPLAY_DETECTED", freshness

    # MAC Verification
    expected_mac = compute_mac(key, arb_id, freshness, payload)
    if not hmac.compare_digest(rx_mac, expected_mac):
        return False, "MAC_INVALID", freshness

    return True, "OK", freshness
