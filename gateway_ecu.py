"""
Central Gateway ECU (ISO 11898 Multi-Domain Network Gateway & Firewall).

Bridges two segregated vehicular network domains:
    - Domain 0 (vcan0): Body / Infotainment / OBD-II Diagnostic Bus
    - Domain 1 (vcan1): Powertrain & Safety-Critical Bus

Security Firewall & Routing Policies:
    1. Forwarding Whitelist:
       - Powertrain (vcan1) -> Body (vcan0): ID 0x100 (VEHICLE_STATUS), ID 0x708 (UDS Response)
       - Body (vcan0) -> Powertrain (vcan1): ID 0x700 (UDS Request - token-bucket rate-limited)
    2. Deep Packet Inspection & Security Filtering:
       - Drops ID 0x000 (Priority Starvation / Bus Flood) across domain boundaries.
         (Note: Gateway containment isolates the destination domain; local arbitration
          starvation on the originating physical segment requires transceiver/IDS response).
       - Validates SecOC MAC before forwarding VEHICLE_STATUS across domains.
       - Enforces token-bucket rate limiting (10 req/s, burst 5) on UDS requests.
       - Drops non-whitelisted cross-domain injection attempts in both directions.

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
        enforce_secoc: bool = True,
        uds_rate_limit_hz: float = 10.0,
        uds_burst_capacity: float = 5.0
    ):
        self.bus_body = bus_body
        self.bus_pt = bus_pt
        self.enforce_secoc = enforce_secoc
        self.last_freshness = None
        self.routed_count = 0
        self.blocked_count = 0

        # Token-bucket rate limiter for UDS requests (Domain 0 -> Domain 1)
        self.uds_rate_limit_hz = uds_rate_limit_hz
        self.uds_burst_capacity = uds_burst_capacity
        self.uds_tokens = uds_burst_capacity
        self.uds_last_refill = time.time()

    def _check_uds_rate_limit(self) -> bool:
        """
        Token-bucket rate limiter to throttle UDS requests across the gateway.
        Returns True if the request is permitted, False if rate limited.
        """
        now = time.time()
        elapsed = now - self.uds_last_refill
        self.uds_last_refill = now

        # Refill tokens according to fill rate up to burst capacity
        self.uds_tokens = min(self.uds_burst_capacity, self.uds_tokens + elapsed * self.uds_rate_limit_hz)

        if self.uds_tokens >= 1.0:
            self.uds_tokens -= 1.0
            return True
        return False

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
                # Rate limit diagnostic requests traversing into the powertrain
                if not self._check_uds_rate_limit():
                    self.blocked_count += 1
                    print(f"🚫 [GATEWAY FIREWALL] Rate limit exceeded for UDS Request {hex(arb_id)}: BODY -> POWERTRAIN")
                    return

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

            else:
                # Block arbitrary injection from powertrain bus to body bus
                self.blocked_count += 1
                print(f"🚫 [GATEWAY FIREWALL] Blocked unauthorized injection {hex(arb_id)}: POWERTRAIN -> BODY")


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
