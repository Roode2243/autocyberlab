# autocyberlab

A virtual automotive cybersecurity lab built on Linux `vcan0` (SocketCAN).
Simulates a minimal in-vehicle CAN network with legitimate ECUs, multiple attack scripts, traffic logging, and a clock-skew-based intrusion-detection baseline — all tied together by a TARA (Threat Analysis and Risk Assessment) document.

> **Target audience for this README:** the next AI (or human) picking up this project. Everything you need to understand the codebase is below.

---

## Architecture at a glance

```
┌──────────────┐         ┌──────────────┐
│  engine_ecu  │ ──0x100──▶ dashboard_ecu│
│  (sender)    │         │  (receiver)   │
└──────────────┘         └──────────────┘
       │       vcan0 bus        │
       ├────────────────────────┤
       │                        │
 ┌─────┴──────┐          ┌──────┴──────┐
 │  attacker  │          │   logger    │
 │  dos_atk   │          │ skew_base   │
 │  replay_atk│          └─────────────┘
 └────────────┘

 Separate UDS pair:
 ┌──────────┐  0x700/0x708  ┌──────────┐
 │ uds_tester│ ◄──────────▶ │ uds_ecu  │
 └──────────┘               └──────────┘
```

Everything runs on a single `vcan0` virtual CAN interface. No real hardware required.

---

## File-by-file breakdown

| File | Role | Key details |
|---|---|---|
| [`engine_ecu.py`](engine_ecu.py) | **Legitimate sender**. Broadcasts `VEHICLE_STATUS` (ID `0x100`) every 1 s. | Speed ramps 0→255 in steps of 5. RPM derived as `3000 + speed*10`. Data layout: `[speed, rpm_lo, rpm_hi, 0,0,0,0,0]`. |
| [`dashboard_ecu.py`](dashboard_ecu.py) | **Legitimate receiver**. Decodes `0x100` frames using the DBC file. | Depends on `cantools`. Filters on `VEHICLE_STATUS` frame ID only. |
| [`attacker_ecu.py`](attacker_ecu.py) | **Spoofing attack (TS-01)**. Injects forged `0x100` frames at 10 Hz. | Hardcoded `speed=250`, `rpm=8000`. Demonstrates lack of authentication on CAN. |
| [`dos_attacker.py`](dos_attacker.py) | **DoS / bus-flood attack**. Sends zeroed `0x100` frames at 10 Hz. | Simplest attack — overwhelms the bus with junk on the same arb-ID. |
| [`replay_attacker.py`](replay_attacker.py) | **Replay attack (TS-02)**. Captures one legitimate `0x100` frame, then retransmits it in a loop at 10 Hz. | Demonstrates lack of freshness / anti-replay protection. |
| [`logger.py`](logger.py) | **Traffic capture**. Records all CAN frames to CSV for a configurable duration. | Output: `logs/capture.csv` with columns `timestamp, arbitration_id, dlc, data`. Importable via `run()` or CLI `--channel/--bustype/--duration/--output`. |
| [`skew_baseline.py`](skew_baseline.py) | **Clock-skew IDS baseline**. Fits a linear model to inter-arrival times per arb-ID from a capture CSV. | Outputs `logs/baseline.json`. Each entry: `{sample_count, fitted_period_s, jitter_std_s, nominal_period_s?, skew_ppm?}`. Nominal period for `0x100` is hardcoded to 0.1 s. Uses ordinary least-squares on sequence-index vs. time. |
| [`uds_ecu.py`](uds_ecu.py) | **UDS server**. Listens on `0x700`, responds on `0x708`. | Implements `ReadDataByIdentifier` (SID `0x22`) for DID `0xF190` (VIN). Returns first 5 chars of VIN in a single-frame response. |
| [`uds_tester.py`](uds_tester.py) | **UDS client**. Sends a `ReadDID 0xF190` request and prints the response. | One-shot script; exits after first `0x708` reply. |
| [`dbc/vehicle.dbc`](dbc/vehicle.dbc) | **CAN database**. Defines the `VEHICLE_STATUS` message (ID 256 = `0x100`). | Signals: `Speed` (bits 0–7, unsigned, km/h), `EngineRPM` (bits 8–23, unsigned, rpm). Nodes: `ENGINE_ECU`, `DASHBOARD_ECU`. |
| [`tara.md`](tara.md) | **Threat Analysis and Risk Assessment**. Documents assets, threat scenarios, vulnerabilities, and cybersecurity goals. | TS-01: spoofing. TS-02: replay. Vulns: no auth, no freshness, ID-only trust. Goals: CG-01/02 authenticity, CG-03 anti-replay. |
| `logs/` | Output directory for `logger.py` and `skew_baseline.py`. | Currently empty. Created by capture/baseline scripts. |

---

## CAN message layout

### `VEHICLE_STATUS` — ID `0x100` (256), 8 bytes

| Byte | Bits | Signal | Unit | Range |
|------|------|--------|------|-------|
| 0 | 0–7 | Speed | km/h | 0–255 |
| 1–2 | 8–23 | EngineRPM (little-endian) | rpm | 0–65535 |
| 3–7 | — | Unused (zero-padded) | — | — |

### UDS request/response — IDs `0x700` / `0x708`

- **Request** (`0x700`): `[0x22, DID_hi, DID_lo]` — `ReadDataByIdentifier`
- **Response** (`0x708`): `[0x62, DID_hi, DID_lo, data...]` — positive response, single-frame only

---

## Prerequisites

```bash
# Linux with SocketCAN support (any modern kernel)
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan
sudo ip link set up vcan0

# Python deps
pip install python-can cantools
```

---

## How to run each scenario

All commands assume `vcan0` is up.

### 1. Normal operation

```bash
# Terminal 1 — engine broadcasts speed/RPM
python engine_ecu.py

# Terminal 2 — dashboard displays decoded values
python dashboard_ecu.py
```

### 2. Spoofing attack (TS-01)

```bash
# Start engine + dashboard as above, then in Terminal 3:
python attacker_ecu.py
# Dashboard will show Speed=250 RPM=8000 (the forged values)
```

### 3. DoS / bus flood

```bash
python dos_attacker.py
# Dashboard will show Speed=0 RPM=0 (zeroed frames overwhelm the bus)
```

### 4. Replay attack (TS-02)

```bash
# Start engine_ecu first so there's traffic to capture, then:
python replay_attacker.py
# Captures one real frame, then replays it at 10 Hz
```

### 5. UDS diagnostics

```bash
# Terminal 1
python uds_ecu.py

# Terminal 2
python uds_tester.py
# Sends ReadDID 0xF190 (VIN), prints the response
```

### 6. Traffic logging + clock-skew baseline

```bash
# Capture 30 s of traffic (engine_ecu should be running)
python logger.py --duration 30

# Build the skew baseline from the capture
python skew_baseline.py
# Outputs logs/baseline.json
```

---

## Current state & what's already done

- ✅ Virtual CAN bus setup (`vcan0`, SocketCAN)
- ✅ Legitimate ECU pair (engine → dashboard) with DBC-based decode
- ✅ Three attack scripts: spoofing, DoS, replay
- ✅ CAN traffic logger to CSV
- ✅ Clock-skew baseline builder (linear fit per arb-ID)
- ✅ Minimal UDS server/client (ReadDID for VIN)
- ✅ TARA document covering TS-01, TS-02, and cybersecurity goals

## What's not done yet / obvious next steps

- 🔲 **Real-time IDS**: Use the skew baseline to detect anomalies during live traffic (compare live-fitted period/jitter against the baseline thresholds)
- 🔲 **HMAC / SecOC**: Add message authentication to `engine_ecu` and verify in `dashboard_ecu` to satisfy CG-01 / CG-02
- 🔲 **Freshness counter / timestamp**: Anti-replay mechanism to satisfy CG-03
- 🔲 **Negative UDS responses**: The UDS ECU silently drops unsupported SIDs/DIDs — should send NRC (Negative Response Code) frames
- 🔲 **Multi-frame UDS (ISO-TP)**: Full VIN is 17 chars, current implementation only sends 5 in a single frame
- 🔲 **Automated test harness**: Script that spins up vcan, launches ECUs, runs attacks, captures logs, and validates detection — all in one go
- 🔲 **Visualization / dashboard UI**: Live plotting of speed/RPM and IDS alerts
- 🔲 **More TARA scenarios**: fuzzing, gateway bypass, diagnostic session hijacking

---

## Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| `python-can` | any recent | CAN bus interface (`can.interface.Bus`) |
| `cantools` | any recent | DBC parsing and signal decoding |

Standard library only: `argparse`, `csv`, `time`, `json`, `statistics`.

---

## Conventions & patterns for future work

- **All scripts connect to `vcan0` via `socketcan`** — change the channel/interface args if porting to real hardware or another OS.
- **Arb-ID `0x100`** is the only data-plane message so far. The DBC file is the single source of truth for signal layout.
- **`0x700` / `0x708`** are the UDS request/response pair (standard offset convention: response = request + 8).
- **`logger.py`** is importable (`from logger import run`) for scripted capture in tests.
- **`skew_baseline.py`** functions (`load_capture`, `fit_skew`, `build_baseline`) are modular and importable.
- **No `requirements.txt` or `pyproject.toml` yet** — add one when the dependency list grows.
