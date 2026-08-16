import can
import time

bus = can.interface.Bus(channel='vcan0', interface='socketcan')

speed = 0

while True:
    rpm = 3000 + (speed * 10)

    msg = can.Message(
        arbitration_id=0x100,
        data=[
            speed,
            rpm & 0xFF,          # Low byte
            (rpm >> 8) & 0xFF,   # High byte
            0,0,0,0,0
        ],
        is_extended_id=False
    )

    bus.send(msg)

    print(f"Speed: {speed} km/h")
    print(f"RPM: {rpm}")

    speed = (speed + 5) % 256

    time.sleep(1)
