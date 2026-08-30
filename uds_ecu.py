"""
UDS (Unified Diagnostic Services - ISO 14229) ECU Simulator with ISO-TP (ISO 15765-2).

Supported Services:
    - 0x10: DiagnosticSessionControl (Default, Programming, Extended)
    - 0x11: ECUReset (HardReset, SoftReset)
    - 0x22: ReadDataByIdentifier:
            * 0xF190: Full 17-char VIN (ISO 3779 via ISO-TP multi-frame)
            * 0xF186: Active Diagnostic Session
            * 0x0100: Vehicle Speed & RPM
    - 0x27: SecurityAccess (RequestSeed 0x01, SendKey 0x02)
    - 0x2E: WriteDataByIdentifier (0x0105 Calibration - requires SecurityAccess)
    - 0x3E: TesterPresent

Negative Response Codes (NRCs):
    - 0x11: serviceNotSupported
    - 0x12: subFunctionNotSupported
    - 0x13: incorrectMessageLengthOrInvalidFormat
    - 0x24: requestSequenceError
    - 0x31: requestOutOfRange
    - 0x33: securityAccessDenied
    - 0x35: invalidKey
"""

import argparse
import random
import time
import can
import isotp

from config import (
    CHANNEL, INTERFACE,
    UDS_REQUEST_ID, UDS_RESPONSE_ID,
    UDS_VIN, UDS_SEED_MASK
)

# ── NRC Constants ───────────────────────────────────────────────────
NRC_SERVICE_NOT_SUPPORTED = 0x11
NRC_SUBFUNCTION_NOT_SUPPORTED = 0x12
NRC_INCORRECT_MESSAGE_LENGTH = 0x13
NRC_REQUEST_SEQUENCE_ERROR = 0x24
NRC_REQUEST_OUT_OF_RANGE = 0x31
NRC_SECURITY_ACCESS_DENIED = 0x33
NRC_INVALID_KEY = 0x35

# ── Session Types ───────────────────────────────────────────────────
SESSION_DEFAULT = 0x01
SESSION_PROGRAMMING = 0x02
SESSION_EXTENDED = 0x03


def calculate_key(seed: int, mask: int = UDS_SEED_MASK) -> int:
    """SecurityAccess key derivation algorithm: (seed ^ mask) + 0x1111 & 0xFFFF."""
    return ((seed ^ mask) + 0x1111) & 0xFFFF


class UdsEcuServer:
    def __init__(self, bus: can.BusABC, rx_id: int = UDS_REQUEST_ID, tx_id: int = UDS_RESPONSE_ID):
        self.bus = bus
        self.rx_id = rx_id
        self.tx_id = tx_id

        # Setup ISO-TP stack
        self.address = isotp.Address(
            isotp.AddressingMode.Normal_11bits,
            rxid=self.rx_id,
            txid=self.tx_id
        )
        self.stack = isotp.CanStack(
            bus=self.bus,
            address=self.address,
            params={
                'stmin': 5,      # Separation time between consecutive frames (ms)
                'blocksize': 8   # Number of consecutive frames before flow control
            }
        )

        # ECU Internal State
        self.session = SESSION_DEFAULT
        self.security_unlocked = False
        self.active_seed = None
        self.calibration_data = bytearray([0x00, 0x10, 0x20, 0x30])

    def process_request(self, payload: bytes) -> bytes:
        """Process UDS request payload and return response bytes."""
        if not payload:
            return bytes([0x7F, 0x00, NRC_INCORRECT_MESSAGE_LENGTH])

        sid = payload[0]

        # ── 0x10: DiagnosticSessionControl ──────────────────────────
        if sid == 0x10:
            if len(payload) < 2:
                return bytes([0x7F, sid, NRC_INCORRECT_MESSAGE_LENGTH])
            subfunc = payload[1] & 0x7F  # mask suppressPosRspMsgIndicationBit

            if subfunc in (SESSION_DEFAULT, SESSION_PROGRAMMING, SESSION_EXTENDED):
                self.session = subfunc
                if subfunc == SESSION_DEFAULT:
                    self.security_unlocked = False
                print(f"[UDS] Session switched to: 0x{subfunc:02X}")
                # P2 server max = 50ms (0x0032), P2* server max = 5000ms (0x01F4)
                return bytes([0x50, subfunc, 0x00, 0x32, 0x01, 0xF4])
            else:
                return bytes([0x7F, sid, NRC_SUBFUNCTION_NOT_SUPPORTED])

        # ── 0x11: ECUReset ──────────────────────────────────────────
        elif sid == 0x11:
            if len(payload) < 2:
                return bytes([0x7F, sid, NRC_INCORRECT_MESSAGE_LENGTH])
            reset_type = payload[1] & 0x7F
            if reset_type in (0x01, 0x03):  # HardReset, SoftReset
                self.session = SESSION_DEFAULT
                self.security_unlocked = False
                self.active_seed = None
                print(f"[UDS] ECU Reset performed (type 0x{reset_type:02X})")
                return bytes([0x51, reset_type])
            return bytes([0x7F, sid, NRC_SUBFUNCTION_NOT_SUPPORTED])

        # ── 0x27: SecurityAccess ────────────────────────────────────
        elif sid == 0x27:
            if len(payload) < 2:
                return bytes([0x7F, sid, NRC_INCORRECT_MESSAGE_LENGTH])
            subfunc = payload[1]

            # Subfunction 0x01: RequestSeed
            if subfunc == 0x01:
                if self.security_unlocked:
                    print("[UDS] SecurityAccess: Already unlocked, returning 0x0000 seed")
                    return bytes([0x67, 0x01, 0x00, 0x00])

                self.active_seed = random.randint(0x1000, 0xEFFF)
                seed_bytes = self.active_seed.to_bytes(2, 'big')
                print(f"[UDS] SecurityAccess: Generated Seed = 0x{self.active_seed:04X}")
                return bytes([0x67, 0x01, seed_bytes[0], seed_bytes[1]])

            # Subfunction 0x02: SendKey
            elif subfunc == 0x02:
                if self.active_seed is None:
                    print("[UDS] SecurityAccess: SendKey without RequestSeed!")
                    return bytes([0x7F, sid, NRC_REQUEST_SEQUENCE_ERROR])

                if len(payload) < 4:
                    return bytes([0x7F, sid, NRC_INCORRECT_MESSAGE_LENGTH])

                rx_key = (payload[2] << 8) | payload[3]
                expected_key = calculate_key(self.active_seed)

                if rx_key == expected_key:
                    self.security_unlocked = True
                    self.active_seed = None
                    print(f"[UDS] SecurityAccess: Key 0x{rx_key:04X} CORRECT — Security UNLOCKED ✅")
                    return bytes([0x67, 0x02])
                else:
                    self.active_seed = None  # Invalidate seed on failure
                    print(f"[UDS] SecurityAccess: Invalid key 0x{rx_key:04X} (expected 0x{expected_key:04X}) ❌")
                    return bytes([0x7F, sid, NRC_INVALID_KEY])

            return bytes([0x7F, sid, NRC_SUBFUNCTION_NOT_SUPPORTED])

        # ── 0x22: ReadDataByIdentifier ──────────────────────────────
        elif sid == 0x22:
            if len(payload) < 3:
                return bytes([0x7F, sid, NRC_INCORRECT_MESSAGE_LENGTH])

            did = (payload[1] << 8) | payload[2]
            print(f"[UDS] ReadDID request: 0x{did:04X}")

            # DID 0xF190: Full 17-character VIN (ISO 3779)
            if did == 0xF190:
                vin_bytes = UDS_VIN.encode('ascii')
                rsp = bytes([0x62, 0xF1, 0x90]) + vin_bytes
                print(f"[UDS] Sending full VIN ({len(vin_bytes)} bytes) via ISO-TP: {UDS_VIN}")
                return rsp

            # DID 0xF186: Active Session DID
            elif did == 0xF186:
                return bytes([0x62, 0xF1, 0x86, self.session])

            # DID 0x0100: Vehicle Speed & RPM snapshot
            elif did == 0x0100:
                return bytes([0x62, 0x01, 0x00, 0x50, 0x88, 0x13])

            else:
                print(f"[UDS] Unknown DID: 0x{did:04X}")
                return bytes([0x7F, sid, NRC_REQUEST_OUT_OF_RANGE])

        # ── 0x2E: WriteDataByIdentifier ─────────────────────────────
        elif sid == 0x2E:
            if len(payload) < 3:
                return bytes([0x7F, sid, NRC_INCORRECT_MESSAGE_LENGTH])

            did = (payload[1] << 8) | payload[2]

            # Calibration DID requires security access
            if did == 0x0105:
                if not self.security_unlocked:
                    print("[UDS] WriteDID 0x0105 rejected: SecurityAccess required!")
                    return bytes([0x7F, sid, NRC_SECURITY_ACCESS_DENIED])

                self.calibration_data = bytearray(payload[3:])
                print(f"[UDS] WriteDID 0x0105 SUCCESS: {self.calibration_data.hex()}")
                return bytes([0x6E, 0x01, 0x05])

            return bytes([0x7F, sid, NRC_REQUEST_OUT_OF_RANGE])

        # ── 0x3E: TesterPresent ─────────────────────────────────────
        elif sid == 0x3E:
            if len(payload) < 2:
                return bytes([0x7F, sid, NRC_INCORRECT_MESSAGE_LENGTH])
            subfunc = payload[1] & 0x7F
            return bytes([0x7E, subfunc])

        # ── Unsupported Service ─────────────────────────────────────
        else:
            print(f"[UDS] Unsupported SID: 0x{sid:02X}")
            return bytes([0x7F, sid, NRC_SERVICE_NOT_SUPPORTED])

    def spin_once(self):
        """Service the ISO-TP stack and handle incoming messages."""
        self.stack.process()

        if self.stack.available():
            req_payload = self.stack.recv()
            if req_payload:
                rsp_payload = self.process_request(req_payload)
                self.stack.send(rsp_payload)


def run(channel=CHANNEL, interface=INTERFACE):
    bus = can.interface.Bus(channel=channel, interface=interface)
    server = UdsEcuServer(bus)

    print(f"UDS ECU Server running on {interface}:{channel}")
    print(f"  RxID: {hex(UDS_REQUEST_ID)} | TxID: {hex(UDS_RESPONSE_ID)}")
    print(f"  Services: 0x10 (Session), 0x11 (Reset), 0x22 (ReadDID), 0x27 (SecAccess), 0x2E (WriteDID), 0x3E (TesterPresent)")
    print(f"  ISO-TP: Enabled (Full 17-char VIN supported)")
    print("-" * 65)

    try:
        while True:
            server.spin_once()
            time.sleep(0.005)
    except KeyboardInterrupt:
        print("\nUDS ECU Server stopped.")
    finally:
        bus.shutdown()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='UDS ECU Server Simulator with ISO-TP and SecurityAccess')
    parser.add_argument('--channel', default=CHANNEL)
    parser.add_argument('--interface', default=INTERFACE)
    args = parser.parse_args()

    run(channel=args.channel, interface=args.interface)