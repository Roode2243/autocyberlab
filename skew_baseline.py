"""
Clock-skew baseline builder — Cho & Shin (2016) formulation.

Computes per-ID clock-skew fingerprints from a CAN capture CSV.
The accumulated clock offset for frame k is:

    O[k] = t_received[k] - k * T_nominal

A linear fit on (k, O[k]) yields:
    slope  → clock skew (dimensionless, reported in ppm)
    residuals → jitter (std of residuals)

This matches the CIDS fingerprinting approach used for intrusion detection.

Reference:
    Cho, K.-T. & Shin, K. G. (2016). Fingerprinting Electronic Control
    Units for Vehicle Intrusion Detection. USENIX Security.
"""

import argparse
import csv
import json
import statistics

from config import VEHICLE_STATUS_PERIOD_S


def load_capture(path):
    """Load a CSV capture into {arb_id: [timestamp, ...]}."""
    frames_by_id = {}
    with open(path, newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            arb_id = row['arbitration_id']
            timestamp = float(row['timestamp'])
            frames_by_id.setdefault(arb_id, []).append(timestamp)
    return frames_by_id


def fit_clock_skew(timestamps, nominal_period):
    """
    Fit clock-skew using accumulated clock offset.

    Args:
        timestamps: sorted list of reception times for a single arb-ID.
        nominal_period: expected inter-frame period (seconds).

    Returns:
        dict with skew_ppm, jitter_std_s, fitted_period_s, sample_count
        or None if too few samples.
    """
    n = len(timestamps)
    if n < 5:
        return None

    t0 = timestamps[0]

    # Accumulated clock offset: O[k] = (t[k] - t0) - k * T_nominal
    offsets = [(timestamps[k] - t0) - k * nominal_period for k in range(n)]

    # Linear regression on (k, O[k]) — slope = clock skew
    x = list(range(n))
    x_mean = (n - 1) / 2.0
    o_mean = sum(offsets) / n

    numerator = sum((k - x_mean) * (offsets[k] - o_mean) for k in range(n))
    denominator = sum((k - x_mean) ** 2 for k in range(n))

    if denominator == 0:
        return None

    skew = numerator / denominator                       # seconds/frame (dimensionless drift)
    intercept = o_mean - skew * x_mean

    # Residuals → jitter
    residuals = [offsets[k] - (skew * k + intercept) for k in range(n)]
    jitter_std = statistics.pstdev(residuals) if n > 1 else 0.0

    # Actual inter-frame period = nominal + skew
    fitted_period = nominal_period + skew

    # Inter-arrival deltas for frequency stats
    deltas = [timestamps[k] - timestamps[k - 1] for k in range(1, n)]
    mean_delta = sum(deltas) / len(deltas)
    delta_std = statistics.pstdev(deltas) if len(deltas) > 1 else 0.0

    return {
        'sample_count': n,
        'nominal_period_s': nominal_period,
        'fitted_period_s': fitted_period,
        'skew_ppm': (skew / nominal_period) * 1_000_000,
        'jitter_std_s': jitter_std,
        'mean_delta_s': mean_delta,
        'delta_std_s': delta_std,
    }


def build_baseline(capture_path, nominal_periods):
    """
    Build a per-ID baseline from a capture CSV.

    Args:
        capture_path: path to the CSV file (from logger.py).
        nominal_periods: dict mapping arb-ID string (e.g. '0x100') to
                         expected period in seconds.

    Returns:
        dict mapping arb-ID to baseline entry.
    """
    frames_by_id = load_capture(capture_path)
    baseline = {}

    for arb_id, timestamps in frames_by_id.items():
        timestamps.sort()

        nominal = nominal_periods.get(arb_id)
        if nominal is None:
            # Unknown ID — compute mean delta as a rough period estimate
            if len(timestamps) < 5:
                continue
            deltas = [timestamps[k] - timestamps[k - 1] for k in range(1, len(timestamps))]
            nominal = sum(deltas) / len(deltas)

        fit = fit_clock_skew(timestamps, nominal)
        if fit is None:
            continue

        baseline[arb_id] = fit

    return baseline


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Build per-ID clock-skew baseline from a CAN capture CSV (Cho & Shin method)'
    )
    parser.add_argument('--capture', default='logs/capture.csv')
    parser.add_argument('--output', default='logs/baseline.json')
    args = parser.parse_args()

    # Known nominal periods (add more IDs as the network grows)
    nominal_periods = {
        '0x100': VEHICLE_STATUS_PERIOD_S,      # 100 ms
    }

    baseline = build_baseline(args.capture, nominal_periods)

    with open(args.output, 'w') as f:
        json.dump(baseline, f, indent=2)

    print(f"Baseline written to {args.output}")
    for arb_id, entry in baseline.items():
        print(f"  {arb_id}: skew={entry['skew_ppm']:+.2f} ppm  "
              f"jitter={entry['jitter_std_s']*1000:.3f} ms  "
              f"period={entry['fitted_period_s']*1000:.3f} ms  "
              f"n={entry['sample_count']}")