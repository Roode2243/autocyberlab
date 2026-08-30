import argparse
import time

import can
import cantools

from config import (
    CHANNEL, INTERFACE, DBC_PATH,
    VEHICLE_STATUS_TIMEOUT_S, VEHICLE_STATUS_PERIOD_S,
    SECOC_KEY
)
from secoc import verify_message

db = cantools.database.load_file(DBC_PATH)
message = db.get_message_by_name('VEHICLE_STATUS')

# ── Plausibility limits ─────────────────────────────────────────────
MAX_SPEED_KMH = 300
MAX_RPM = 12000
MAX_SPEED_CHANGE = 50        # max km/h change per message cycle
MAX_RPM_CHANGE = 3000        # max RPM change per message cycle

# ── Watchdog ────────────────────────────────────────────────────────
WATCHDOG_TIMEOUT_S = VEHICLE_STATUS_PERIOD_S * 5    # 5 missed cycles → alert


def run(channel=CHANNEL, interface=INTERFACE, require_secoc=True):
    bus = can.interface.Bus(channel=channel, interface=interface)

    prev_speed = None
    prev_rpm = None
    last_rx_time = None
    watchdog_fired = False
    last_freshness = None

    print(f"Dashboard ECU started (SecOC Verification={'ENFORCED' if require_secoc else 'DISABLED'})...")

    try:
        while True:
            msg = bus.recv(timeout=VEHICLE_STATUS_TIMEOUT_S)
            now = time.time()

            # ── Watchdog: detect silence ────────────────────────────────
            if msg is None:
                if last_rx_time is not None and not watchdog_fired:
                    silent_s = now - last_rx_time
                    if silent_s > WATCHDOG_TIMEOUT_S:
                        print(f"⚠  [WATCHDOG] No VEHICLE_STATUS for {silent_s:.1f}s — engine ECU offline!")
                        watchdog_fired = True
                else:
                    print("[DASHBOARD] Waiting for VEHICLE_STATUS...")
                continue

            if msg.arbitration_id != message.frame_id:
                continue

            # ── SecOC Verification ──────────────────────────────────────
            secoc_status = "BYPASS"
            if require_secoc:
                is_valid, reason, new_freshness = verify_message(
                    msg.data,
                    arb_id=msg.arbitration_id,
                    last_freshness=last_freshness,
                    key=SECOC_KEY
                )

                if not is_valid:
                    if reason == "MAC_INVALID":
                        print(f"🚫 [SecOC AUTH ERROR] Invalid MAC on ID {hex(msg.arbitration_id)} "
                              f"(Freshness={msg.data[3] if len(msg.data)>3 else '?'}) — FORGED FRAME DROPPED")
                    elif reason == "REPLAY_DETECTED":
                        print(f"🚫 [SecOC REPLAY ERROR] Stale Freshness={new_freshness} "
                              f"(last accepted={last_freshness}) — REPLAYED FRAME DROPPED")
                    else:
                        print(f"🚫 [SecOC ERROR] {reason} — FRAME DROPPED")
                    continue

                last_freshness = new_freshness
                secoc_status = f"SecOC OK (cnt={new_freshness})"

            # Valid frame received — reset watchdog
            last_rx_time = now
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
            print(f"----- DASHBOARD [{status} | {secoc_status}] -----")
            print(f"Speed: {speed:3d} km/h  |  RPM: {rpm:5d} rpm")

    except KeyboardInterrupt:
        print("\nDashboard ECU stopped.")
    finally:
        bus.shutdown()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Dashboard ECU with SecOC verification and plausibility filtering')
    parser.add_argument('--channel', default=CHANNEL)
    parser.add_argument('--interface', default=INTERFACE)
    parser.add_argument('--no-secoc', action='store_true', help='Disable SecOC signature requirement')
    args = parser.parse_args()

    run(channel=args.channel, interface=args.interface, require_secoc=not args.no_secoc)