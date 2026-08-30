import time

import can
import cantools

from config import (
    CHANNEL, INTERFACE, DBC_PATH,
    VEHICLE_STATUS_TIMEOUT_S, VEHICLE_STATUS_PERIOD_S,
)

db = cantools.database.load_file(DBC_PATH)
message = db.get_message_by_name('VEHICLE_STATUS')

bus = can.interface.Bus(channel=CHANNEL, interface=INTERFACE)

# ── Plausibility limits ─────────────────────────────────────────────
MAX_SPEED_KMH = 300
MAX_RPM = 12000
MAX_SPEED_CHANGE = 50        # max km/h change per message cycle
MAX_RPM_CHANGE = 3000        # max RPM change per message cycle

# ── Watchdog ────────────────────────────────────────────────────────
WATCHDOG_TIMEOUT_S = VEHICLE_STATUS_PERIOD_S * 5    # 5 missed cycles → alert

# ── State ───────────────────────────────────────────────────────────
prev_speed = None
prev_rpm = None
last_rx_time = None
watchdog_fired = False

try:
    while True:
        msg = bus.recv(timeout=VEHICLE_STATUS_TIMEOUT_S)

        now = time.time()

        # ── Watchdog: detect silence ────────────────────────────────
        if msg is None:
            if last_rx_time is not None and not watchdog_fired:
                silent_s = now - last_rx_time
                if silent_s > WATCHDOG_TIMEOUT_S:
                    print(f"⚠  [WATCHDOG] No VEHICLE_STATUS for {silent_s:.1f}s — engine ECU may be offline!")
                    watchdog_fired = True
            else:
                print("[DASHBOARD] Waiting for VEHICLE_STATUS...")
            continue

        if msg.arbitration_id != message.frame_id:
            continue

        # Reset watchdog on valid reception
        last_rx_time = time.time()
        watchdog_fired = False

        decoded = message.decode(msg.data)
        speed = decoded['Speed']
        rpm = decoded['EngineRPM']

        # ── Plausibility: value range ───────────────────────────────
        plausible = True

        if speed > MAX_SPEED_KMH:
            print(f"⚠  [PLAUSIBILITY] Speed={speed} km/h exceeds max {MAX_SPEED_KMH} — REJECTED")
            plausible = False

        if rpm > MAX_RPM:
            print(f"⚠  [PLAUSIBILITY] RPM={rpm} exceeds max {MAX_RPM} — REJECTED")
            plausible = False

        # ── Plausibility: rate-of-change ────────────────────────────
        if prev_speed is not None:
            speed_delta = abs(speed - prev_speed)
            if speed_delta > MAX_SPEED_CHANGE:
                print(f"⚠  [PLAUSIBILITY] Speed jumped {prev_speed}→{speed} "
                      f"(Δ{speed_delta}) — exceeds max Δ{MAX_SPEED_CHANGE}")
                plausible = False

        if prev_rpm is not None:
            rpm_delta = abs(rpm - prev_rpm)
            if rpm_delta > MAX_RPM_CHANGE:
                print(f"⚠  [PLAUSIBILITY] RPM jumped {prev_rpm}→{rpm} "
                      f"(Δ{rpm_delta}) — exceeds max Δ{MAX_RPM_CHANGE}")
                plausible = False

        prev_speed = speed
        prev_rpm = rpm

        # ── Display ─────────────────────────────────────────────────
        status = "OK" if plausible else "⚠ CHECK"
        print(f"----- DASHBOARD [{status}] -----")
        print(f"Speed: {speed} km/h  |  RPM: {rpm} rpm")

except KeyboardInterrupt:
    print("\nDashboard ECU stopped.")
finally:
    bus.shutdown()