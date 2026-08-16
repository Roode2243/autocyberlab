import can

bus = can.interface.Bus(
    channel='vcan0',
    interface='socketcan'
)

request = can.Message(
    arbitration_id=0x700,
    data=[
        0x22,
        0xF1,
        0x90
    ],
    is_extended_id=False
)

bus.send(request)

print("VIN request sent")

while True:

    msg = bus.recv()

    if msg.arbitration_id == 0x708:

        print("Response received:")
        print(msg)
        bus.shutdown()
        break