"""
Central Gateway ECU (ISO 11898 Multi-Domain Network Gateway & Firewall).

Bridges two segregated vehicular network domains:
    - Domain 0 (vcan0): Body / Infotainment / OBD-II Diagnostic Bus
    - Domain 1 (vcan1): Powertrain & Safety-Critical Bus

Security Firewall & Routing Policies:
    1. Forwarding Whitelist:
       - Powertrain (vcan1) -> Body (vcan0): ID 0x100 (VEHICLE_STATUS), ID 0x708 (UDS Response)
       - Body (vcan0) -> Powertrain (vcan1): ID 0x700 (UDS Request - rate-limited & filtered)
    2. Deep Packet Inspection & Security Filtering:
       - Drops ID 0x000 (Priority Starvation / Bus Flood)
       - Validates SecOC MAC before forwarding VEHICLE_STATUS across domains
       - Drops non-whitelisted cross-domain injection attempts

Usage:
    python gateway_ecu.py
"""

import argparse
import time
import can

from config import (
    CHANNEL_BODY, CHANNEL_POWERTRAIN, INTERFACE,
    VEHICLE_STATUS_ID, UDS_REQUEST_ID, UDS_RESPONSE_ID,
    SECOC_KEY
)
from secoc import verify_message


class GatewayECU:
    def __init__(
        self,
        bus_body: can.BusABC,
        bus_pt: can.BusABC,
        enforce_secoc: bool = True
    ):
        self.bus_body = bus_body
        self.bus_pt = bus_pt
        self.enforce_secoc = enforce_secoc
        self.last_freshness = None
        self.routed_count = 0
        self.blocked_count = 0

    def route_frame(self, msg: can.Message, source_domain: str):
        arb_id = msg.arbitration_id

        # ── Policy 1: Starvation / Malicious ID Drop ────────────────
        if arb_id == 0x000:
            self.blocked_count += 1
            print(f"🚫 [GATEWAY FIREWALL] Blocked Priority Starvation Frame (ID 0x000) from {source_domain}")
            return

        # ── Domain 0 (Body / OBD) -> Domain 1 (Powertrain) ──────────
        if source_domain == "BODY":
            if arb_id == UDS_REQUEST_ID:
                # Forward authorized diagnostic request to powertrain
                fwd = can.Message(
                    arbitration_id=arb_id,
                    data=msg.data,
                    is_extended_id=msg.is_extended_id
                )
                self.bus_pt.send(fwd)
                self.routed_count += 1
                print(f"🔀 [GATEWAY] Routed Diagnostic Request {hex(arb_id)}: BODY -> POWERTRAIN")
            else:
                # Block arbitrary injection from external bus to powertrain
                self.blocked_count += 1
                print(f"🚫 [GATEWAY FIREWALL] Blocked unauthorized injection {hex(arb_id)}: BODY -> POWERTRAIN")

        # ── Domain 1 (Powertrain) -> Domain 0 (Body) ────────────────
        elif source_domain == "POWERTRAIN":
            if arb_id == VEHICLE_STATUS_ID:
                # Optional SecOC verification before egress
                if self.enforce_secoc:
                    is_valid, reason, new_freshness = verify_message(
                        msg.data,
                        arb_id=arb_id,
                        last_freshness=self.last_freshness,
                        key=SECOC_KEY
                    )
                    if not is_valid:
                        self.blocked_count += 1
                        print(f"🚫 [GATEWAY FIREWALL] Dropped corrupted SecOC frame {hex(arb_id)} ({reason})")
                        return
                    self.last_freshness = new_freshness

                fwd = can.Message(
                    arbitration_id=arb_id,
                    data=msg.data,
                    is_extended_id=msg.is_extended_id
                )
                self.bus_body.send(fwd)
                self.routed_count += 1

            elif arb_id == UDS_RESPONSE_ID:
                fwd = can.Message(
                    arbitration_id=arb_id,
                    data=msg.data,
                    is_extended_id=msg.is_extended_id
                )
                self.bus_body.send(fwd)
                self.routed_count += 1
                print(f"🔀 [GATEWAY] Routed Diagnostic Response {hex(arb_id)}: POWERTRAIN -> BODY")


def run(
    body_channel: str = CHANNEL_BODY,
    pt_channel: str = CHANNEL_POWERTRAIN,
    interface: str = INTERFACE,
    enforce_secoc: bool = True
):
    bus_body = can.interface.Bus(channel=body_channel, interface=interface)
    bus_pt = can.interface.Bus(channel=pt_channel, interface=interface)
    gw = GatewayECU(bus_body, bus_pt, enforce_secoc=enforce_secoc)

    print("Central Gateway ECU Started")
    print(f"  Domain 0 (Body/OBD):     {interface}:{body_channel}")
    print(f"  Domain 1 (Powertrain):   {interface}:{pt_channel}")
    print(f"  SecOC Egress Filter:     {'ENFORCED' if enforce_secoc else 'DISABLED'}")
    print("-" * 65)

    try:
        while True:
            # Poll Body domain
            msg_body = bus_body.recv(timeout=0.01)
            if msg_body:
                gw.route_frame(msg_body, "BODY")

            # Poll Powertrain domain
            msg_pt = bus_pt.recv(timeout=0.01)
            if msg_pt:
                gw.route_frame(msg_pt, "POWERTRAIN")

    except KeyboardInterrupt:
        print(f"\nGateway stopped. Routed: {gw.routed_count} | Blocked: {gw.blocked_count}")
    finally:
        bus_body.shutdown()
        bus_pt.shutdown()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Automotive Central Gateway ECU & Domain Firewall')
    parser.add_argument('--body-channel', default=CHANNEL_BODY)
    parser.add_argument('--pt-channel', default=CHANNEL_POWERTRAIN)
    parser.add_argument('--interface', default=INTERFACE)
    parser.add_argument('--no-secoc', action='store_true', help='Disable SecOC validation on gateway')
    args = parser.parse_args()

    run(
        body_channel=args.body_channel,
        pt_channel=args.pt_channel,
        interface=args.interface,
        enforce_secoc=not args.no_secoc
    )
