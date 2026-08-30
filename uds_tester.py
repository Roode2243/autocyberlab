import can

from config import CHANNEL, INTERFACE, UDS_REQUEST_ID, UDS_RESPONSE_ID

bus = can.interface.Bus(channel=CHANNEL, interface=INTERFACE)

request = can.Message(
    arbitration_id=UDS_REQUEST_ID,
    data=[
        0x22,
        0xF1,
        0x90
    ],
    is_extended_id=False
)

bus.send(request)

print("VIN request sent (ReadDID 0xF190)")

try:
    while True:

        msg = bus.recv(timeout=3.0)

        if msg is None:
            print("No response — timed out.")
            break

        if msg.arbitration_id == UDS_RESPONSE_ID:

            if msg.data[0] == 0x7F:
                sid = msg.data[1]
                nrc = msg.data[2]
                print(f"Negative response: SID={hex(sid)} NRC={hex(nrc)}")
            else:
                print("Positive response received:")
                print(msg)

            break
finally:
    bus.shutdown()