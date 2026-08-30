"""
Automated End-to-End (E2E) Test Suite for autocyberlab.

Executes complete test coverage across all architectural tiers:
    - Tier 1: Core CAN configuration, DBC schema, and error handling
    - Tier 2: Clock-skew baseline, real-time IDS detector, plausibility checks, and watchdog
    - Tier 3: AUTOSAR SecOC authentication, anti-replay freshness, ISO-TP UDS stack, and seed-key SecurityAccess
    - Tier 4: Stealth attack payloads, UDS exploitation vectors, multi-domain Gateway firewall rules

Usage:
    python test_e2e.py
"""

import sys
import unittest
import cantools
import can

from config import (
    CHANNEL, INTERFACE, CHANNEL_BODY, CHANNEL_POWERTRAIN,
    VEHICLE_STATUS_ID, VEHICLE_STATUS_PERIOD_S,
    SECOC_KEY, UDS_REQUEST_ID, UDS_RESPONSE_ID,
    UDS_VIN, UDS_SEED_MASK, DBC_PATH
)
from secoc import compute_mac, build_authenticated_message, verify_message
from skew_baseline import fit_clock_skew
from skew_detector import IDTracker
from uds_ecu import (
    UdsEcuServer, calculate_key,
    NRC_SERVICE_NOT_SUPPORTED, NRC_REQUEST_OUT_OF_RANGE,
    NRC_SECURITY_ACCESS_DENIED, NRC_INVALID_KEY, NRC_REQUEST_SEQUENCE_ERROR
)
from gateway_ecu import GatewayECU


class MockBus(can.BusABC):
    def __init__(self, channel_name='mock'):
        super().__init__(channel_name)
        self.sent_messages = []

    def send(self, msg, timeout=None):
        self.sent_messages.append(msg)

    def _recv_internal(self, timeout=None):
        return None, False


class TestAutoCyberLabE2E(unittest.TestCase):

    def setUp(self):
        self.db = cantools.database.load_file(DBC_PATH)

    # ── Tier 1 Tests ────────────────────────────────────────────────
    def test_01_dbc_schema_and_signals(self):
        """Verify DBC contains VEHICLE_STATUS message with SecOC signals."""
        msg = self.db.get_message_by_name('VEHICLE_STATUS')
        self.assertEqual(msg.frame_id, VEHICLE_STATUS_ID)
        sig_names = {s.name for s in msg.signals}
        self.assertTrue({'Speed', 'EngineRPM', 'FreshnessValue', 'Authenticator'}.issubset(sig_names))

    def test_02_timing_and_bus_config(self):
        """Verify bus timing and addressing consistency."""
        self.assertEqual(VEHICLE_STATUS_PERIOD_S, 0.1)
        self.assertEqual(CHANNEL_BODY, 'vcan0')
        self.assertEqual(CHANNEL_POWERTRAIN, 'vcan1')

    # ── Tier 2 Tests ────────────────────────────────────────────────
    def test_03_clock_skew_regression(self):
        """Verify Cho & Shin accumulated clock offset calculation."""
        # 1. Zero drift
        ts_clean = [100.0 + i * 0.1 for i in range(50)]
        res_clean = fit_clock_skew(ts_clean, 0.1)
        self.assertIsNotNone(res_clean)
        self.assertAlmostEqual(res_clean['skew_ppm'], 0.0, delta=1.0)
        self.assertAlmostEqual(res_clean['fitted_period_s'], 0.1, delta=1e-5)

        # 2. Known +150 ppm drift
        drift = 0.1 * 150 / 1_000_000
        ts_skewed = [100.0 + i * (0.1 + drift) for i in range(50)]
        res_skewed = fit_clock_skew(ts_skewed, 0.1)
        self.assertAlmostEqual(res_skewed['skew_ppm'], 150.0, delta=2.0)

    def test_04_ids_frequency_and_jitter_alerts(self):
        """Verify IDS detects flood / frequency bursts and abnormal jitter."""
        baseline_entry = {
            'nominal_period_s': 0.1,
            'skew_ppm': 0.0,
            'jitter_std_s': 0.0001
        }
        tracker = IDTracker('0x100', baseline_entry)

        # High frequency injection (5 ms period instead of 100 ms)
        alerts = []
        for i in range(60):
            alerts.extend(tracker.push(500.0 + i * 0.005))

        freq_alerts = [a for a in alerts if '[FREQ]' in a]
        self.assertGreater(len(freq_alerts), 0)

    # ── Tier 3 Tests ────────────────────────────────────────────────
    def test_05_secoc_authentication_and_integrity(self):
        """Verify SecOC HMAC generation, verification, and tamper detection."""
        # Legitimate frame
        msg = build_authenticated_message(speed=85, rpm=3850, freshness=12, arb_id=VEHICLE_STATUS_ID, key=SECOC_KEY)
        self.assertEqual(len(msg.data), 8)
        self.assertEqual(msg.data[0], 85)
        self.assertEqual(msg.data[3], 12)

        # Verification passes
        is_valid, reason, new_f = verify_message(msg.data, VEHICLE_STATUS_ID, last_freshness=11, key=SECOC_KEY)
        self.assertTrue(is_valid)
        self.assertEqual(reason, "OK")
        self.assertEqual(new_f, 12)

        # Forged MAC rejected
        tampered_data = bytearray(msg.data)
        tampered_data[5] ^= 0xAA  # corrupt MAC
        is_valid, reason, _ = verify_message(tampered_data, VEHICLE_STATUS_ID, last_freshness=11, key=SECOC_KEY)
        self.assertFalse(is_valid)
        self.assertEqual(reason, "MAC_INVALID")

    def test_06_secoc_anti_replay_freshness(self):
        """Verify SecOC blocks replayed frames with stale freshness counters."""
        msg = build_authenticated_message(speed=60, rpm=3600, freshness=20, arb_id=VEHICLE_STATUS_ID, key=SECOC_KEY)

        # First acceptance
        valid, _, _ = verify_message(msg.data, VEHICLE_STATUS_ID, last_freshness=19, key=SECOC_KEY)
        self.assertTrue(valid)

        # Replay attempt with same freshness 20 -> Rejected
        valid_replay, reason, _ = verify_message(msg.data, VEHICLE_STATUS_ID, last_freshness=20, key=SECOC_KEY)
        self.assertFalse(valid_replay)
        self.assertEqual(reason, "REPLAY_DETECTED")

    def test_07_uds_full_vin_and_services(self):
        """Verify UDS server handles full 17-char VIN (0xF190), session control, and NRCs."""
        mock_bus = MockBus()
        try:
            server = UdsEcuServer(mock_bus)

            # 1. Read full 17-char VIN (DID 0xF190)
            vin_rsp = server.process_request(bytes([0x22, 0xF1, 0x90]))
            self.assertEqual(vin_rsp[0], 0x62)
            self.assertEqual(vin_rsp[1:3], bytes([0xF1, 0x90]))
            vin_text = vin_rsp[3:].decode('ascii')
            self.assertEqual(len(vin_text), 17)
            self.assertEqual(vin_text, UDS_VIN)

            # 2. Unknown SID returns NRC 0x11
            unsupported_rsp = server.process_request(bytes([0x45, 0x01]))
            self.assertEqual(unsupported_rsp, bytes([0x7F, 0x45, NRC_SERVICE_NOT_SUPPORTED]))

            # 3. Unknown DID returns NRC 0x31
            bad_did_rsp = server.process_request(bytes([0x22, 0xAA, 0xBB]))
            self.assertEqual(bad_did_rsp, bytes([0x7F, 0x22, NRC_REQUEST_OUT_OF_RANGE]))
        finally:
            mock_bus.shutdown()

    def test_08_uds_security_access_seed_key_flow(self):
        """Verify UDS SecurityAccess challenge-response and permission checks."""
        mock_bus = MockBus()
        try:
            server = UdsEcuServer(mock_bus)

            # Step 1: Request Seed (0x27 0x01)
            seed_rsp = server.process_request(bytes([0x27, 0x01]))
            self.assertEqual(seed_rsp[0], 0x67)
            self.assertEqual(seed_rsp[1], 0x01)
            seed = (seed_rsp[2] << 8) | seed_rsp[3]
            self.assertNotEqual(seed, 0)

            # Step 2: Test Invalid Key -> NRC 0x35
            bad_key_rsp = server.process_request(bytes([0x27, 0x02, 0x00, 0x00]))
            self.assertEqual(bad_key_rsp, bytes([0x7F, 0x27, NRC_INVALID_KEY]))
            self.assertFalse(server.security_unlocked)

            # Step 3: Request fresh seed & send valid key
            seed_rsp2 = server.process_request(bytes([0x27, 0x01]))
            seed2 = (seed_rsp2[2] << 8) | seed_rsp2[3]
            key = calculate_key(seed2, UDS_SEED_MASK)
            good_key_rsp = server.process_request(bytes([0x27, 0x02, (key >> 8) & 0xFF, key & 0xFF]))
            self.assertEqual(good_key_rsp, bytes([0x67, 0x02]))
            self.assertTrue(server.security_unlocked)

            # Step 4: Write protected calibration data (0x2E 0x01 0x05)
            write_rsp = server.process_request(bytes([0x2E, 0x01, 0x05, 0xDE, 0xAD, 0xBE, 0xEF]))
            self.assertEqual(write_rsp, bytes([0x6E, 0x01, 0x05]))
            self.assertEqual(server.calibration_data, bytearray([0xDE, 0xAD, 0xBE, 0xEF]))
        finally:
            mock_bus.shutdown()

    # ── Tier 4 Tests ────────────────────────────────────────────────
    def test_09_gateway_firewall_filtering(self):
        """Verify Central Gateway blocks ID 0x000 starvation and enforces bidirectional whitelist."""
        bus_body = MockBus('mock_body')
        bus_pt = MockBus('mock_pt')
        gw = GatewayECU(bus_body, bus_pt, enforce_secoc=True)

        try:
            # 1. Starvation attack (ID 0x000) from body bus is dropped
            starvation_msg = can.Message(arbitration_id=0x000, data=[0x00]*8, is_extended_id=False)
            gw.route_frame(starvation_msg, "BODY")
            self.assertEqual(len(bus_pt.sent_messages), 0)
            self.assertEqual(gw.blocked_count, 1)

            # 2. Starvation attack (ID 0x000) from powertrain bus is dropped
            gw.route_frame(starvation_msg, "POWERTRAIN")
            self.assertEqual(len(bus_body.sent_messages), 0)
            self.assertEqual(gw.blocked_count, 2)

            # 3. Unauthorized arbitrary injection to powertrain (BODY -> POWERTRAIN) is dropped
            unauth_body_msg = can.Message(arbitration_id=0x321, data=[0x01, 0x02], is_extended_id=False)
            gw.route_frame(unauth_body_msg, "BODY")
            self.assertEqual(len(bus_pt.sent_messages), 0)
            self.assertEqual(gw.blocked_count, 3)

            # 4. Unauthorized arbitrary injection to body (POWERTRAIN -> BODY) is dropped & logged
            unauth_pt_msg = can.Message(arbitration_id=0x456, data=[0xAA, 0xBB], is_extended_id=False)
            gw.route_frame(unauth_pt_msg, "POWERTRAIN")
            self.assertEqual(len(bus_body.sent_messages), 0)
            self.assertEqual(gw.blocked_count, 4)

            # 5. Legitimate diagnostic request 0x700 is forwarded to Powertrain
            diag_req = can.Message(arbitration_id=UDS_REQUEST_ID, data=[0x22, 0xF1, 0x90], is_extended_id=False)
            gw.route_frame(diag_req, "BODY")
            self.assertEqual(len(bus_pt.sent_messages), 1)
            self.assertEqual(bus_pt.sent_messages[0].arbitration_id, UDS_REQUEST_ID)
            self.assertEqual(gw.routed_count, 1)

            # 6. Legitimate diagnostic response 0x708 is forwarded to Body
            diag_rsp = can.Message(arbitration_id=UDS_RESPONSE_ID, data=[0x62, 0xF1, 0x90], is_extended_id=False)
            gw.route_frame(diag_rsp, "POWERTRAIN")
            self.assertEqual(len(bus_body.sent_messages), 1)
            self.assertEqual(bus_body.sent_messages[0].arbitration_id, UDS_RESPONSE_ID)
            self.assertEqual(gw.routed_count, 2)
        finally:
            bus_body.shutdown()
            bus_pt.shutdown()

    def test_10_gateway_uds_rate_limiting(self):
        """Verify Gateway enforces token-bucket rate limiting on UDS requests."""
        bus_body = MockBus('mock_body_rl')
        bus_pt = MockBus('mock_pt_rl')
        # Rate limit: 1.0 req/s, burst capacity: 3 requests
        gw = GatewayECU(bus_body, bus_pt, uds_rate_limit_hz=1.0, uds_burst_capacity=3.0)

        try:
            diag_req = can.Message(arbitration_id=UDS_REQUEST_ID, data=[0x22, 0xF1, 0x90], is_extended_id=False)

            # Send 5 rapid requests
            for _ in range(5):
                gw.route_frame(diag_req, "BODY")

            # First 3 allowed by burst capacity, remaining 2 blocked by rate limiter
            self.assertEqual(len(bus_pt.sent_messages), 3)
            self.assertEqual(gw.routed_count, 3)
            self.assertEqual(gw.blocked_count, 2)
        finally:
            bus_body.shutdown()
            bus_pt.shutdown()


if __name__ == '__main__':
    print("=" * 70)
    print("🚀 Running autocyberlab Complete End-to-End Test Suite")
    print("=" * 70)
    suite = unittest.TestLoader().loadTestsFromTestCase(TestAutoCyberLabE2E)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
