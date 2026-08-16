import can

bus = can.interface.Bus(channel='vcan0', interface='socketcan')

while True:
    msg = bus.recv()

    if msg.arbitration_id == 0x100:
        speed = msg.data[0]
        rpm = msg.data[1] | (msg.data[2] << 8)

        print("----- DASHBOARD -----")
        print(f"Speed: {speed} km/h")
        print(f"RPM: {rpm} rpm")