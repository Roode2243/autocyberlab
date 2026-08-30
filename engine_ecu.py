import can
import time

from config import CHANNEL, INTERFACE, VEHICLE_STATUS_ID, VEHICLE_STATUS_PERIOD_S

bus = can.interface.Bus(channel=CHANNEL, interface=INTERFACE)

speed = 0

try:
    while True:
        rpm = 3000 + (speed * 10)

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

        bus.send(msg)

        print(f"Speed: {speed} km/h  |  RPM: {rpm}")

        speed = (speed + 5) % 256

        time.sleep(VEHICLE_STATUS_PERIOD_S)
except KeyboardInterrupt:
    print("\nEngine ECU stopped.")
finally:
    bus.shutdown()
