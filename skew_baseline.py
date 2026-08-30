import argparse
import csv
import json
import statistics


def load_capture(path):
    frames_by_id = {}
    with open(path, newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            arb_id = row['arbitration_id']
            timestamp = float(row['timestamp'])
            frames_by_id.setdefault(arb_id, []).append(timestamp)
    return frames_by_id


def fit_skew(timestamps):
    n = len(timestamps)
    if n < 5:
        return None

    t0 = timestamps[0]
    x = list(range(n))
    y = [t - t0 for t in timestamps]

    x_mean = sum(x) / n
    y_mean = sum(y) / n

    numerator = sum((x[i] - x_mean) * (y[i] - y_mean) for i in range(n))
    denominator = sum((x[i] - x_mean) ** 2 for i in range(n))

    if denominator == 0:
        return None

    slope = numerator / denominator
    intercept = y_mean - slope * x_mean

    residuals = [y[i] - (slope * x[i] + intercept) for i in range(n)]
    jitter_std = statistics.pstdev(residuals) if n > 1 else 0.0

    return {
        'sample_count': n,
        'fitted_period_s': slope,
        'jitter_std_s': jitter_std
    }


def build_baseline(capture_path, nominal_periods=None):
    frames_by_id = load_capture(capture_path)
    baseline = {}

    for arb_id, timestamps in frames_by_id.items():
        timestamps.sort()
        fit = fit_skew(timestamps)
        if fit is None:
            continue

        entry = dict(fit)

        if nominal_periods and arb_id in nominal_periods:
            nominal = nominal_periods[arb_id]
            entry['nominal_period_s'] = nominal
            entry['skew_ppm'] = (fit['fitted_period_s'] - nominal) / nominal * 1_000_000

        baseline[arb_id] = entry

    return baseline


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Build per-ID clock-skew baseline from a CAN capture CSV')
    parser.add_argument('--capture', default='logs/capture.csv')
    parser.add_argument('--output', default='logs/baseline.json')
    args = parser.parse_args()

    nominal_periods = {
        '0x100': 0.100
    }

    baseline = build_baseline(args.capture, nominal_periods)

    with open(args.output, 'w') as f:
        json.dump(baseline, f, indent=2)

    print(f"Baseline written to {args.output}")
    for arb_id, entry in baseline.items():
        print(arb_id, entry)