import can

from config import CHANNEL, INTERFACE, UDS_REQUEST_ID, UDS_RESPONSE_ID

bus = can.interface.Bus(channel=CHANNEL, interface=INTERFACE)

VIN = "TESTVIN123456789"

# UDS Negative Response Codes
NRC_SERVICE_NOT_SUPPORTED = 0x11
NRC_REQUEST_OUT_OF_RANGE = 0x31

# Supported UDS services
SUPPORTED_SIDS = {0x22}   # ReadDataByIdentifier

print("UDS ECU started...")

try:
    while True:

        msg = bus.recv(timeout=1.0)

        if msg is None:
            continue

        if msg.arbitration_id != UDS_REQUEST_ID:
            continue

        service = msg.data[0]

        # ── Unsupported SID → NRC 0x11 ──────────────────────────────
        if service not in SUPPORTED_SIDS:
            nrc = can.Message(
                arbitration_id=UDS_RESPONSE_ID,
                data=[0x7F, service, NRC_SERVICE_NOT_SUPPORTED],
                is_extended_id=False
            )
            bus.send(nrc)
            print(f"NRC: serviceNotSupported for SID {hex(service)}")
            continue

        # ── ReadDataByIdentifier (0x22) ─────────────────────────────
        if service == 0x22:

            did_high = msg.data[1]
            did_low = msg.data[2]
            did = (did_high << 8) | did_low

            print(f"ReadDID request: {hex(did)}")

            if did == 0xF190:
                # VIN — single-frame truncated (first 5 chars)
                # TODO: implement ISO-TP for full 17-byte VIN
                response = can.Message(
                    arbitration_id=UDS_RESPONSE_ID,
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

            else:
                # Unknown DID → NRC 0x31
                nrc = can.Message(
                    arbitration_id=UDS_RESPONSE_ID,
                    data=[0x7F, service, NRC_REQUEST_OUT_OF_RANGE],
                    is_extended_id=False
                )
                bus.send(nrc)
                print(f"NRC: requestOutOfRange for DID {hex(did)}")

except KeyboardInterrupt:
    print("\nUDS ECU stopped.")
finally:
    bus.shutdown()