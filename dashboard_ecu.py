import can
import cantools

from config import CHANNEL, INTERFACE, DBC_PATH, VEHICLE_STATUS_TIMEOUT_S

db = cantools.database.load_file(DBC_PATH)
message = db.get_message_by_name('VEHICLE_STATUS')

bus = can.interface.Bus(channel=CHANNEL, interface=INTERFACE)

try:
    while True:
        msg = bus.recv(timeout=VEHICLE_STATUS_TIMEOUT_S)

        if msg is None:
            print("[DASHBOARD] Waiting for VEHICLE_STATUS...")
            continue

        if msg.arbitration_id != message.frame_id:
            continue

        decoded = message.decode(msg.data)

        print("----- DASHBOARD -----")
        print(f"Speed: {decoded['Speed']} km/h")
        print(f"RPM: {decoded['EngineRPM']} rpm")
except KeyboardInterrupt:
    print("\nDashboard ECU stopped.")
finally:
    bus.shutdown()