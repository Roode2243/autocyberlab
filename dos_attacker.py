import can
import time

bus = can.interface.Bus(
    channel='vcan0',
    interface='socketcan'
)

while True:

    msg = can.Message(
        arbitration_id=0x100,
        data=[0,0,0,0,0,0,0,0],
        is_extended_id=False
    )

    bus.send(msg)
    time.sleep(0.1)