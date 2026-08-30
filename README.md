# autocyberlab

An automotive cybersecurity simulation environment built on Linux SocketCAN (`vcan0` and `vcan1`).
Implements an end-to-end vehicular network with legitimate ECUs, AUTOSAR SecOC cryptographic authentication, an ISO 14229/ISO 15765-2 UDS diagnostic stack, a real-time clock-skew and frequency IDS, multi-domain gateway firewall, stealth attackers, and an ISO/SAE 21434 compliant Threat Analysis and Risk Assessment (TARA).

---

## 1. Network & System Architecture

```
 ┌────────────────────────────────────────────────────────┐
 │        Domain 0: Body / OBD-II Diagnostic Bus          │
 │                       (vcan0)                          │
 └─────────────┬───────────────────────────┬──────────────┘
               │                           │
       ┌───────┴──────┐            ┌───────┴─────────────┐
       │  UDS Server  │            │ Central Gateway ECU │
       │ (0x700/0x708)│            │  & Security Filter  │
       └──────────────┘            └───────┬─────────────┘
                                           │
 ┌─────────────────────────────────────────┴──────────────┐
 │         Domain 1: Powertrain & Safety Bus              │
 │                       (vcan1)                          │
 └─────────────┬───────────────────────────┬──────────────┘
               │                           │
       ┌───────┴──────┐            ┌───────┴─────────────┐
       │  Engine ECU  │───0x100───▶│    Dashboard ECU    │
       │ (SecOC Auth) │            │ (SecOC Verify + IDS)│
       └──────────────┘            └─────────────────────┘
```

---

## 2. File & Component Catalog

| File | Component Role | Key Technical Features |
|---|---|---|
| [`config.py`](config.py) | **Central Configuration** | Centralizes bus parameters, arb IDs, SecOC 128-bit key, UDS parameters, and DBC paths. |
| [`secoc.py`](secoc.py) | **AUTOSAR SecOC Module** | HMAC-SHA256 with 32-bit truncation + 8-bit monotonic freshness counter validation. |
| [`engine_ecu.py`](engine_ecu.py) | **Powertrain Sender** | Broadcasts `VEHICLE_STATUS` (ID `0x100`) every 100 ms with SecOC MAC and freshness. |
| [`dashboard_ecu.py`](dashboard_ecu.py) | **Instrument Cluster** | Verifies SecOC authenticity, detects replay, enforces plausibility bounds, and monitors silence watchdog. |
| [`gateway_ecu.py`](gateway_ecu.py) | **Domain Gateway & Firewall** | Bridges `vcan0` and `vcan1`, filters cross-domain injections, blocks ID 0x000 starvation. |
| [`uds_ecu.py`](uds_ecu.py) | **UDS Diagnostic Server** | ISO 14229 + ISO-TP (ISO 15765-2), full 17-char VIN (0xF190), SecurityAccess (0x27 Seed-Key), and standard NRCs. |
| [`uds_tester.py`](uds_tester.py) | **UDS Diagnostic Client** | Reads multi-frame VIN, solves SecurityAccess challenge-response, and writes protected calibration. |
| [`skew_baseline.py`](skew_baseline.py) | **Clock-Skew Fingerprinter** | Cho & Shin (2016) accumulated clock offset regression + frequency statistics. |
| [`skew_detector.py`](skew_detector.py) | **Real-Time CAN IDS** | Detects clock-skew deviations, transmission rate bursts (frequency), and abnormal jitter in sliding windows. |
| [`terminal_dashboard.py`](terminal_dashboard.py) | **Live Visual Monitor** | Rich terminal dashboard displaying gauges, real-time IDS alert feed, and gateway metrics. |
| [`attacker_ecu.py`](attacker_ecu.py) | **CAN Spoofing Attacker** | Injects forged speed/RPM to demonstrate SecOC MAC rejection. |
| [`replay_attacker.py`](replay_attacker.py) | **Replay Attacker** | Captures legitimate frames and replays them to demonstrate freshness counter defense. |
| [`dos_attacker.py`](dos_attacker.py) | **Bus Flood Attacker** | High-frequency message burst to test IDS frequency alarms. |
| [`stealth_attacker.py`](stealth_attacker.py) | **Advanced Stealth Attacks** | Gradual ramp (creep attack), shadow injection, and priority starvation (ID 0x000). |
| [`uds_attacker.py`](uds_attacker.py) | **Diagnostic Exploitation** | ECU HardReset DoS, session hijacking, seed entropy brute-forcing, and service discovery fuzzing. |
| [`test_e2e.py`](test_e2e.py) | **Automated Test Suite** | 9-tier comprehensive unit and integration test runner. |
| [`tara.md`](tara.md) | **ISO 21434 TARA** | Asset catalog, SFOP damage ratings, attack potential ratings, risk matrix, goals, and traceability. |

---

## 3. Quick Start & Prerequisites

### Setup Virtual CAN Interfaces
```bash
sudo ./setup_vcan.sh
```

### Install Dependencies
```bash
pip install -r requirements.txt
```

### Run Automated End-to-End Verification
```bash
python test_e2e.py
```

---

## 4. Running the Scenarios

### Scenario A: Secure Powertrain Telemetry (AUTOSAR SecOC)
```bash
# Terminal 1: Start Engine ECU (Transmits signed telemetry at 100ms)
python engine_ecu.py

# Terminal 2: Start Dashboard ECU (Verifies SecOC and renders speed/RPM)
python dashboard_ecu.py

# Terminal 3: Try Spoofing Attack (Dashboard will drop forged frames)
python attacker_ecu.py

# Terminal 4: Try Replay Attack (Dashboard will drop replayed stale frames)
python replay_attacker.py
```

### Scenario B: Real-Time Intrusion Detection System (IDS)
```bash
# Terminal 1: Run traffic capture on normal traffic
python logger.py --duration 15

# Terminal 2: Build clock-skew baseline
python skew_baseline.py

# Terminal 3: Run live IDS detector
python skew_detector.py
```

### Scenario C: Diagnostics over CAN (ISO-TP & UDS SecurityAccess)
```bash
# Terminal 1: Start UDS Diagnostic Server
python uds_ecu.py

# Terminal 2: Run Diagnostic Client (Reads full 17-char VIN, unlocks SecurityAccess)
python uds_tester.py --action all

# Terminal 3: Run Diagnostic Attacker
python uds_attacker.py --attack bruteforce-key
```

### Scenario D: Live Terminal Dashboard Monitor
```bash
# Start the visual operations center
python terminal_dashboard.py
```

---

## 5. Defense-in-Depth Summary

1. **Cryptographic Integrity:** AUTOSAR SecOC (HMAC-SHA256 32-bit truncation).
2. **Anti-Replay Protection:** 8-bit monotonic freshness counter with forward window check.
3. **Plausibility & Safety Filter:** Signal range checks, rate-of-change limits, and watchdog timeout.
4. **Intrusion Detection:** Cho & Shin physical clock-skew fingerprinting + frequency burst detection.
5. **Diagnostic Authorization:** UDS SecurityAccess (SID 0x27) seed-key challenge-response.
6. **Network Domain Isolation:** Central Gateway ECU firewall with cross-bus whitelist routing & UDS token-bucket rate limiting.

---

## 6. Known Architectural Limitations & Engineering Trade-offs

This simulation focuses on demonstrating core automotive security mechanisms within a virtual SocketCAN environment. The following architectural simplifications and trade-offs are explicitly noted:

### A. Freshness Counter Width & Anti-Replay Scope
- **Current Design:** An 8-bit monotonic counter is transmitted in Byte 3 of `VEHICLE_STATUS`. At a 100 ms message cycle, this counter wraps every $\approx 25.6$ seconds ($256 \times 0.1\text{ s}$).
- **Security Impact:** The modular delta check $(\Delta = (F_{rx} - F_{last}) \pmod{256} \in [1, 127])$ enforces forward progress and blocks immediate replayed frames. However, an adversary capturing traffic could theoretically replay a captured frame during a matching forward window in subsequent wraparound cycles.
- **Production Standard:** Real-world AUTOSAR SecOC uses **Freshness Value Management (FVM)** with 24-bit to 64-bit freshness values (e.g. Master Trip Counter + Reset Counter + Message Counter, coupled with periodic Freshness Sync frames). In FVM, only the lowest truncated bits (LSBs) are placed on the bus while full state is tracked internally across both ECUs.

### B. Volatile In-Memory Freshness State
- **Current Design:** `last_freshness` is maintained in ECU volatile memory and initializes to `None` upon process startup, accepting the first incoming valid frame to establish the baseline.
- **Security Impact:** An adversary replaying an arbitrary captured frame immediately after an ECU reboot can have it accepted as the initial message.
- **Production Standard:** Automotive ECUs persist synchronization state across drive cycles using Non-Volatile Memory (NVM) or require secure cryptographic synchronization handshakes before accepting unauthenticated operational frames.

### C. Single-Host Simulation vs. Physical Crystal Oscillator Skew
- **Current Design:** All simulated ECUs run as separate Linux processes on a single host machine, transmitting over virtual CAN sockets (`vcan0`/`vcan1`) and sharing the host monotonic clock.
- **Measurement Context:** In physical vehicles, clock-skew IDS (Cho & Shin 2016) fingerprints independent quartz crystal oscillators ($\pm 10$ to $\pm 100\text{ ppm}$ hardware drift). In this lab environment, measured timing variance primarily reflects Python runtime execution, OS task scheduling, and kernel socket queues rather than physical hardware oscillator drift. The mathematical regression and sliding window algorithms remain identical to production IDS engines.

### D. Gateway Domain Containment vs. Physical Arbitration Starvation
- **Current Design:** The Central Gateway firewall inspects and drops dominant ID `0x000` priority-starvation frames at the inter-domain boundary (`vcan0` $\leftrightarrow$ `vcan1`).
- **Containment Boundary:** The gateway successfully isolates the adjacent domain from the attack. However, because classic CAN arbitration occurs at the physical transceiver layer, the gateway cannot prevent arbitration starvation from degrading bus traffic on the originating physical segment where the flood was launched. Mitigation at the physical segment requires bus guardians or transceiver-level rate limiting.

### E. Diagnostic Rate Limiting
- **Current Design:** The Central Gateway enforces a token-bucket rate limiter ($10\text{ requests/sec}$, burst capacity $5$) on diagnostic frames traversing from the external OBD-II/Body domain into the safety-critical Powertrain bus. Diagnostic bursts exceeding capacity are dropped and recorded in the firewall audit counter.

