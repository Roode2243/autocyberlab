"""
UDS Diagnostic Tester Client with ISO-TP Support.

Capabilities:
    1. Read full 17-character VIN (DID 0xF190) via multi-frame ISO-TP.
    2. Execute SecurityAccess (0x27) Seed-Key unlock procedure.
    3. Change diagnostic sessions (0x10).
    4. Write protected calibration data (0x2E).
    5. Handle and decode Negative Response Codes (NRCs).

Usage:
    python uds_tester.py --action read-vin
    python uds_tester.py --action security-unlock
    python uds_tester.py --action write-calib
    python uds_tester.py --action all
"""

import argparse
import time
import can
import isotp

from config import (
    CHANNEL, INTERFACE,
    UDS_REQUEST_ID, UDS_RESPONSE_ID,
    UDS_SEED_MASK
)
from uds_ecu import calculate_key

# NRC Description map
NRC_MAP = {
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x22: "conditionsNotCorrect",
    0x24: "requestSequenceError",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceedNumberOfAttempts"
}


class UdsClient:
    def __init__(self, bus: can.BusABC, tx_id: int = UDS_REQUEST_ID, rx_id: int = UDS_RESPONSE_ID):
        self.bus = bus
        self.address = isotp.Address(
            isotp.AddressingMode.Normal_11bits,
            rxid=rx_id,
            txid=tx_id
        )
        self.stack = isotp.CanStack(
            bus=self.bus,
            address=self.address,
            params={'stmin': 5, 'blocksize': 8}
        )

    def send_recv(self, req: bytes, timeout_s: float = 2.0) -> bytes | None:
        """Send UDS request and wait for ISO-TP response."""
        self.stack.send(req)
        start = time.time()
        while time.time() - start < timeout_s:
            self.stack.process()
            if self.stack.available():
                return self.stack.recv()
            time.sleep(0.005)
        return None

    def read_vin(self):
        print("\n--- [1] Reading Full VIN (DID 0xF190 via ISO-TP) ---")
        rsp = self.send_recv(bytes([0x22, 0xF1, 0x90]))
        if rsp is None:
            print("❌ No response (timed out)")
            return

        if rsp[0] == 0x7F:
            nrc = rsp[2] if len(rsp) > 2 else 0
            print(f"❌ NRC received: 0x{nrc:02X} ({NRC_MAP.get(nrc, 'unknown')})")
        elif len(rsp) >= 3 and rsp[0] == 0x62:
            did = (rsp[1] << 8) | rsp[2]
            vin_data = rsp[3:].decode('ascii', errors='replace')
            print(f"✅ Positive Response: DID=0x{did:04X}")
            print(f"   VIN ({len(rsp)-3} chars): {vin_data}")
        else:
            print(f"Response: {rsp.hex()}")

    def unlock_security(self) -> bool:
        print("\n--- [2] Executing SecurityAccess (0x27 Seed-Key) ---")

        # Step 1: Request Seed (0x27 0x01)
        print("Step 1: Requesting Seed (0x27 0x01)...")
        rsp = self.send_recv(bytes([0x27, 0x01]))
        if rsp is None:
            print("❌ RequestSeed timed out")
            return False

        if rsp[0] == 0x7F:
            nrc = rsp[2] if len(rsp) > 2 else 0
            print(f"❌ RequestSeed failed: NRC 0x{nrc:02X} ({NRC_MAP.get(nrc, 'unknown')})")
            return False

        if len(rsp) < 4 or rsp[0] != 0x67 or rsp[1] != 0x01:
            print(f"❌ Unexpected seed response: {rsp.hex()}")
            return False

        seed = (rsp[2] << 8) | rsp[3]
        print(f"   Received Seed: 0x{seed:04X}")

        if seed == 0x0000:
            print("   Security is ALREADY UNLOCKED.")
            return True

        # Step 2: Compute Key
        key = calculate_key(seed, UDS_SEED_MASK)
        print(f"Step 2: Computed Key using algorithm: 0x{key:04X}")

        # Step 3: Send Key (0x27 0x02)
        key_bytes = key.to_bytes(2, 'big')
        print(f"Step 3: Sending Key (0x27 0x02 0x{key_bytes.hex().upper()})...")
        rsp = self.send_recv(bytes([0x27, 0x02, key_bytes[0], key_bytes[1]]))

        if rsp and rsp[0] == 0x67 and rsp[1] == 0x02:
            print("✅ SecurityAccess GRANTED! ECU unlocked ✅")
            return True
        elif rsp and rsp[0] == 0x7F:
            nrc = rsp[2] if len(rsp) > 2 else 0
            print(f"❌ SendKey rejected: NRC 0x{nrc:02X} ({NRC_MAP.get(nrc, 'unknown')})")
            return False
        else:
            print(f"❌ Unexpected response: {rsp.hex() if rsp else 'None'}")
            return False

    def write_calibration(self):
        print("\n--- [3] Writing Protected Calibration Data (DID 0x0105) ---")
        calib_payload = bytes([0x2E, 0x01, 0x05, 0xAA, 0xBB, 0xCC, 0xDD])
        rsp = self.send_recv(calib_payload)

        if rsp and rsp[0] == 0x6E:
            print("✅ Calibration Write Successful!")
        elif rsp and rsp[0] == 0x7F:
            nrc = rsp[2] if len(rsp) > 2 else 0
            print(f"❌ Write rejected: NRC 0x{nrc:02X} ({NRC_MAP.get(nrc, 'unknown')})")
        else:
            print(f"❌ Write failed: {rsp.hex() if rsp else 'None'}")


def run(channel=CHANNEL, interface=INTERFACE, action='all'):
    bus = can.interface.Bus(channel=channel, interface=interface)
    client = UdsClient(bus)

    print(f"UDS Tester Client connected on {interface}:{channel}")

    try:
        if action in ('read-vin', 'all'):
            client.read_vin()

        if action in ('security-unlock', 'all'):
            unlocked = client.unlock_security()

        if action in ('write-calib', 'all'):
            client.write_calibration()

    finally:
        bus.shutdown()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='UDS Diagnostic Client Tester with ISO-TP & SecurityAccess')
    parser.add_argument('--channel', default=CHANNEL)
    parser.add_argument('--interface', default=INTERFACE)
    parser.add_argument('--action', choices=['read-vin', 'security-unlock', 'write-calib', 'all'], default='all')
    args = parser.parse_args()

    run(channel=args.channel, interface=args.interface, action=args.action)