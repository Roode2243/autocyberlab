"""
Real-time CAN Intrusion Detection System (IDS).

Implements the physical fingerprinting methodology of Cho & Shin (IEEE S&P 2016),
utilizing Recursive Least Squares / Offset Regression on accumulated message arrival times.

Detection layers:
    1. Clock-skew anomaly  — Compares live estimated clock skew against the baseline fingerprint.
    2. Frequency anomaly   — Flags IDs arriving faster than expected (burst / flood detection).
    3. Residual Jitter     — Flags abnormal RMS timing variance around the fitted regression line.
    4. Signal plausibility — (Enforced on receiving ECUs, e.g. dashboard_ecu.py).

Architectural Note on Simulation vs. Physical Hardware:
    On physical automotive networks, each microcontroller ECU possesses an independent crystal
    oscillator or ceramic resonator whose manufacturing tolerances and operating temperature cause
    a unique, microsecond-level hardware clock drift (typically ±10 to ±100 ppm).
    In this virtual SocketCAN environment, all ECUs execute as processes on a single Linux kernel,
    sharing the host system monotonic clock. The timing variations captured in software reflect
    Python runtime execution, OS task scheduling, and socket buffering. In offline or bench
    experiments, synthetic skew injection is utilized to simulate distinct physical crystals.

Usage:
    # First, build a baseline from clean traffic:
    python logger.py --duration 30
    python skew_baseline.py

    # Then run the detector against live traffic:
    python skew_detector.py

    # Or against a second capture (offline mode):
    python skew_detector.py --offline logs/suspect.csv
"""

import argparse
import json

import can

from config import CHANNEL, INTERFACE


# ── Detection thresholds ────────────────────────────────────────────
# Note: In production IDS deployments, thresholds are calibrated via receiver operating
# characteristic (ROC) curves to balance False Positive Rate (FPR) and True Positive Rate (TPR).
SKEW_THRESHOLD_PPM = 500.0          # |live_skew - baseline_skew| > this → alert
FREQ_THRESHOLD_MULT = 2.0           # messages arriving > 2× expected rate → alert
JITTER_THRESHOLD_MULT = 5.0         # jitter > 5× baseline jitter → alert
WINDOW_SIZE = 50                    # frames per sliding window


def load_baseline(path):
    """Load the baseline JSON produced by skew_baseline.py."""
    with open(path) as f:
        return json.load(f)


class IDTracker:
    """Sliding-window tracker for a single arbitration ID."""

    def __init__(self, arb_id, baseline_entry):
        self.arb_id = arb_id
        self.baseline = baseline_entry
        self.nominal_period = baseline_entry['nominal_period_s']
        self.baseline_skew_ppm = baseline_entry['skew_ppm']
        self.baseline_jitter = baseline_entry['jitter_std_s']

        self.timestamps = []
        self.alert_count = 0

    def push(self, t):
        """Add a timestamp and return a list of alert strings (may be empty)."""
        self.timestamps.append(t)

        # Keep only the last WINDOW_SIZE frames
        if len(self.timestamps) > WINDOW_SIZE:
            self.timestamps = self.timestamps[-WINDOW_SIZE:]

        alerts = []

        if len(self.timestamps) < 5:
            return alerts

        # ── 1. Frequency check ──────────────────────────────────────
        n = len(self.timestamps)
        deltas = [self.timestamps[k] - self.timestamps[k - 1] for k in range(1, n)]
        mean_delta = sum(deltas) / len(deltas)

        if mean_delta > 0 and self.nominal_period / mean_delta > FREQ_THRESHOLD_MULT:
            actual_hz = 1.0 / mean_delta
            expected_hz = 1.0 / self.nominal_period
            alerts.append(
                f"[FREQ]  {self.arb_id}: {actual_hz:.1f} Hz "
                f"(expected {expected_hz:.1f} Hz) — "
                f"{actual_hz/expected_hz:.1f}× over threshold"
            )

        # ── 2. Clock-skew check (Cho & Shin offset method) ─────────
        if n >= 10:
            t0 = self.timestamps[0]
            offsets = [(self.timestamps[k] - t0) - k * self.nominal_period for k in range(n)]

            x_mean = (n - 1) / 2.0
            o_mean = sum(offsets) / n

            num = sum((k - x_mean) * (offsets[k] - o_mean) for k in range(n))
            den = sum((k - x_mean) ** 2 for k in range(n))

            if den > 0:
                skew = num / den
                live_skew_ppm = (skew / self.nominal_period) * 1_000_000

                deviation = abs(live_skew_ppm - self.baseline_skew_ppm)
                if deviation > SKEW_THRESHOLD_PPM:
                    alerts.append(
                        f"[SKEW]  {self.arb_id}: live={live_skew_ppm:+.1f} ppm  "
                        f"baseline={self.baseline_skew_ppm:+.1f} ppm  "
                        f"deviation={deviation:.1f} ppm"
                    )

                # ── 3. Jitter check ────────────────────────────────
                intercept = o_mean - skew * x_mean
                residuals = [offsets[k] - (skew * k + intercept) for k in range(n)]
                jitter = (sum(r ** 2 for r in residuals) / n) ** 0.5

                if self.baseline_jitter > 0 and jitter / self.baseline_jitter > JITTER_THRESHOLD_MULT:
                    alerts.append(
                        f"[JITTER] {self.arb_id}: live={jitter*1000:.3f} ms  "
                        f"baseline={self.baseline_jitter*1000:.3f} ms  "
                        f"ratio={jitter/self.baseline_jitter:.1f}×"
                    )

        if alerts:
            self.alert_count += len(alerts)

        return alerts


def run_live(baseline, channel=CHANNEL, interface=INTERFACE):
    """Run IDS against live CAN traffic."""
    bus = can.interface.Bus(channel=channel, interface=interface)

    trackers = {}
    for arb_id, entry in baseline.items():
        trackers[int(arb_id, 16)] = IDTracker(arb_id, entry)

    total_frames = 0
    total_alerts = 0

    print(f"IDS running on {interface}:{channel}")
    print(f"  Monitoring {len(trackers)} IDs: {list(baseline.keys())}")
    print(f"  Thresholds: skew={SKEW_THRESHOLD_PPM} ppm  "
          f"freq={FREQ_THRESHOLD_MULT}×  jitter={JITTER_THRESHOLD_MULT}×")
    print(f"  Window: {WINDOW_SIZE} frames")
    print("-" * 60)

    try:
        while True:
            msg = bus.recv(timeout=1.0)
            if msg is None:
                continue

            total_frames += 1
            tracker = trackers.get(msg.arbitration_id)
            if tracker is None:
                continue

            alerts = tracker.push(msg.timestamp)
            for alert in alerts:
                total_alerts += 1
                print(f"⚠  ALERT #{total_alerts} (frame {total_frames}): {alert}")

            # Periodic status every 500 frames
            if total_frames % 500 == 0:
                print(f"  [{total_frames} frames processed, {total_alerts} alerts]")

    except KeyboardInterrupt:
        print(f"\nIDS stopped. {total_frames} frames, {total_alerts} alerts.")
    finally:
        bus.shutdown()


def run_offline(baseline, capture_path):
    """Run IDS against a CSV capture (offline analysis)."""
    import csv

    trackers = {}
    for arb_id, entry in baseline.items():
        trackers[arb_id] = IDTracker(arb_id, entry)

    total_frames = 0
    total_alerts = 0

    print(f"IDS offline analysis: {capture_path}")
    print(f"  Monitoring {len(trackers)} IDs: {list(baseline.keys())}")
    print("-" * 60)

    with open(capture_path, newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            arb_id = row['arbitration_id']
            timestamp = float(row['timestamp'])
            total_frames += 1

            tracker = trackers.get(arb_id)
            if tracker is None:
                continue

            alerts = tracker.push(timestamp)
            for alert in alerts:
                total_alerts += 1
                print(f"⚠  ALERT #{total_alerts} (frame {total_frames}): {alert}")

    print("-" * 60)
    print(f"Analysis complete. {total_frames} frames, {total_alerts} alerts.")

    if total_alerts == 0:
        print("✓ No anomalies detected — traffic matches baseline.")
    else:
        print(f"✗ {total_alerts} anomalies detected!")
        for arb_id, tracker in trackers.items():
            if tracker.alert_count > 0:
                print(f"  {arb_id}: {tracker.alert_count} alerts")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='CAN Intrusion Detection System (clock-skew + frequency)')
    parser.add_argument('--baseline', default='logs/baseline.json',
                        help='Path to baseline JSON from skew_baseline.py')
    parser.add_argument('--offline', default=None,
                        help='Path to CSV capture for offline analysis (omit for live mode)')
    parser.add_argument('--channel', default=CHANNEL)
    parser.add_argument('--interface', default=INTERFACE)
    args = parser.parse_args()

    baseline = load_baseline(args.baseline)

    if args.offline:
        run_offline(baseline, args.offline)
    else:
        run_live(baseline, args.channel, args.interface)
