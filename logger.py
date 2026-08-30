import argparse
import csv
import time

import can

from config import CHANNEL, INTERFACE


def run(channel=CHANNEL, bustype=INTERFACE, duration_s=30.0, output_path='logs/capture.csv'):
    bus = can.interface.Bus(channel=channel, interface=bustype)
    start_time = time.time()
    rows = []

    print(f"Logging on {bustype}:{channel} for {duration_s}s -> {output_path}")

    try:
        while time.time() - start_time < duration_s:
            msg = bus.recv(timeout=0.5)
            if msg is None:
                continue
            rows.append({
                'timestamp': msg.timestamp,
                'arbitration_id': hex(msg.arbitration_id),
                'dlc': msg.dlc,
                'data': msg.data.hex()
            })
    except KeyboardInterrupt:
        pass
    finally:
        bus.shutdown()

    with open(output_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['timestamp', 'arbitration_id', 'dlc', 'data'])
        writer.writeheader()
        writer.writerows(rows)

    print(f"Logged {len(rows)} frames to {output_path}")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Log CAN traffic with timestamps to CSV')
    parser.add_argument('--channel', default='vcan0')
    parser.add_argument('--bustype', default='socketcan')
    parser.add_argument('--duration', type=float, default=30.0)
    parser.add_argument('--output', default='logs/capture.csv')
    args = parser.parse_args()

    run(args.channel, args.bustype, args.duration, args.output)