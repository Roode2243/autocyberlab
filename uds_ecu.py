import can

bus = can.interface.Bus(
    channel='vcan0',
    interface='socketcan'
)

VIN = "TESTVIN123456789"

print("UDS ECU started...")

while True:

    msg = bus.recv()

    if msg.arbitration_id != 0x700:
        continue

    service = msg.data[0]

    if service == 0x22:

        did_high = msg.data[1]
        did_low = msg.data[2]

        did = (did_high << 8) | did_low

        print(f"ReadDID request: {hex(did)}")

        if did == 0xF190:

            response = can.Message(
                arbitration_id=0x708,
                data=[
                    0x62,
                    0xF1,
                    0x90,
                    ord('V'),
                    ord('I'),
                    ord('N'),
                    ord('1'),
                    ord('2')
                ],
                is_extended_id=False
            )

            bus.send(response)

            print("VIN response sent")