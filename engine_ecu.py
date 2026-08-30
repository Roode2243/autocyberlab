import argparse
import time
import can

from config import CHANNEL, INTERFACE, VEHICLE_STATUS_ID, VEHICLE_STATUS_PERIOD_S
from secoc import build_authenticated_message


def run(channel=CHANNEL, interface=INTERFACE, use_secoc=True):
    bus = can.interface.Bus(channel=channel, interface=interface)

    speed = 0
    freshness = 0

    print(f"Engine ECU started (SecOC={'ENABLED' if use_secoc else 'DISABLED'})...")

    try:
        while True:
            rpm = 3000 + (speed * 10)

            if use_secoc:
                msg = build_authenticated_message(
                    speed=speed,
                    rpm=rpm,
                    freshness=freshness,
                    arb_id=VEHICLE_STATUS_ID
                )
                mac_hex = bytes(msg.data[4:8]).hex()
                print(f"Speed: {speed:3d} km/h | RPM: {rpm:5d} | Freshness: {freshness:3d} | MAC: 0x{mac_hex}")
            else:
                msg = can.Message(
                    arbitration_id=VEHICLE_STATUS_ID,
                    data=[
                        speed,
                        rpm & 0xFF,          # Low byte
                        (rpm >> 8) & 0xFF,   # High byte
                        0, 0, 0, 0, 0
                    ],
                    is_extended_id=False
                )
                print(f"Speed: {speed:3d} km/h | RPM: {rpm:5d} | (No SecOC)")

            bus.send(msg)

            speed = (speed + 5) % 256
            freshness = (freshness + 1) & 0xFF

            time.sleep(VEHICLE_STATUS_PERIOD_S)
    except KeyboardInterrupt:
        print("\nEngine ECU stopped.")
    finally:
        bus.shutdown()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Engine ECU simulator with SecOC authentication')
    parser.add_argument('--channel', default=CHANNEL)
    parser.add_argument('--interface', default=INTERFACE)
    parser.add_argument('--no-secoc', action='store_true', help='Disable SecOC MAC generation')
    args = parser.parse_args()

    run(channel=args.channel, interface=args.interface, use_secoc=not args.no_secoc)

