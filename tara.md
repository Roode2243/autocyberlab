# Threat Analysis and Risk Assessment (TARA) — autocyberlab
**Standard Compliance:** ISO/SAE 21434:2021 (Road vehicles — Cybersecurity engineering, Clause 15)  
**Item:** In-Vehicle Powertrain & Diagnostic CAN Network with Multi-Domain Gateway

---

## 1. Item Definition & System Architecture

The Item under evaluation consists of:
- **Engine ECU:** Transmits periodic vehicle status telemetry (`VEHICLE_STATUS` ID `0x100`, 100 ms period).
- **Dashboard ECU:** Instrument cluster receiving and rendering speed and RPM.
- **Central Gateway ECU:** Dual-homed network bridge interconnecting Domain 0 (`vcan0` Body/OBD-II) and Domain 1 (`vcan1` Powertrain).
- **UDS Diagnostic Server:** Implements ISO 14229 / ISO 15765-2 diagnostic services on IDs `0x700`/`0x708`.
- **Physical Communication Channel:** Classical Controller Area Network (CAN 2.0B, 500 kbps).

```
 ┌───────────────────────┐                    ┌─────────────────────────┐
 │ Body / Diagnostic Bus │                    │  Powertrain Safety Bus  │
 │       (vcan0)         │                    │        (vcan1)          │
 └──────────┬────────────┘                    └───────────┬─────────────┘
            │                                             │
            ├───────────────┐             ┌───────────────┤
            │               │             │               │
    ┌───────┴──────┐  ┌─────┴─────────────┴─────┐  ┌──────┴──────┐
    │  UDS Server  │  │   Central Gateway ECU   │  │ Engine ECU  │
    │ (0x700/0x708)│  │    & Security Filter    │  │   (0x100)   │
    └──────────────┘  └─────────────────────────┘  └──────┬──────┘
                                                          │
                                                   ┌──────┴──────┐
                                                   │Dashboard ECU│
                                                   │   (0x100)   │
                                                   └─────────────┘
```

---

## 2. Asset Identification & Security Properties

| Asset ID | Asset Description | Security Attribute | Impact on Compromise |
|---|---|---|---|
| **AST-01** | Vehicle Speed Telemetry | Integrity, Authenticity, Freshness | Driver misinformation, erroneous braking/ACC actuation |
| **AST-02** | Engine RPM Information | Integrity, Authenticity | Driver distraction, incorrect transmission shift logic |
| **AST-03** | CAN Bus Communication Medium | Availability | Complete loss of inter-ECU telemetry and safety controls |
| **AST-04** | UDS Diagnostic Session & Calibration | Authenticity, Authorization | Unauthorized re-flashing, diagnostic lock-out, engine tuning tampering |
| **AST-05** | Vehicle Identification Number (VIN) | Integrity, Authenticity | Fraudulent vehicle identity masking, traceability loss |
| **AST-06** | SecOC Pre-Shared Symmetric Key | Confidentiality | Complete bypass of message authentication and anti-replay defenses |

---

## 3. Damage Scenarios & Impact Ratings

Impact rated on 4 dimensions: **Safety (S)**, **Financial (F)**, **Operational (O)**, **Privacy (P)**  
*Ratings:* Negligible (0), Moderate (1), Major (2), Severe (3)

| Damage ID | Description | S | F | O | P | Overall Impact |
|---|---|---|---|---|---|---|
| **DS-01** | Driver acts on false speed reading (250 km/h displayed while driving 60 km/h), causing panic braking or hazard | Severe (3) | Moderate (1) | Major (2) | Negligible (0) | **Severe (3)** |
| **DS-02** | Stale speed/RPM rendered during sudden acceleration/deceleration | Major (2) | Moderate (1) | Moderate (1) | Negligible (0) | **Major (2)** |
| **DS-03** | Bus flood / starvation halts all dashboard updates and ECU communications | Major (2) | Moderate (1) | Severe (3) | Negligible (0) | **Major (2)** |
| **DS-04** | Unauthorized ECU hard reset triggered during highway driving | Severe (3) | Major (2) | Severe (3) | Negligible (0) | **Severe (3)** |
| **DS-05** | Diagnostic security access cracked, allowing unauthorized calibration overwrite | Major (2) | Severe (3) | Severe (3) | Negligible (0) | **Severe (3)** |

---

## 4. Threat Scenarios (TS) & Attack Feasibility

Attack Feasibility evaluated according to ISO 21434 Annex G Attack Potential:
- **Elapsed Time:** < 1 day (High)
- **Specialist Expertise:** Layman (0), Proficient (1), Expert (2)
- **Knowledge of Item:** Public (0), Restricted (1), Confidential (2)
- **Window of Opportunity:** Unlimited (0), Easy (1), Moderate (2)
- **Equipment:** Standard (0), Specialized (1), Bespoke (2)

| Threat ID | Threat Scenario | Attack Vector | Vulnerability Exploited | Feasibility Rating |
|---|---|---|---|---|
| **TS-01** | **CAN Telemetry Spoofing:** Attacker injects forged `0x100` frames with speed=250 km/h | OBD-II / Direct Bus Access | Lack of message authentication on classic CAN | **High (Easy)** |
| **TS-02** | **Replay Attack:** Attacker records legitimate frames and retransmits them repeatedly | CAN Bus Eavesdropping | Lack of monotonic freshness counter / timestamps | **High (Easy)** |
| **TS-03** | **Bus Flooding DoS:** Attacker transmits frames at high frequency to congest bus | Direct Bus Injection | Broadcast nature and unmetered message queues | **High (Easy)** |
| **TS-04** | **Arbitration Priority Starvation:** Attacker injects ID `0x000` to win every bus arbitration | Direct Bus Injection | CAN dominant bit (0 > 1) arbitration mechanism | **High (Easy)** |
| **TS-05** | **Unauthorized UDS Reset & Session Hijack:** Attacker sends `0x11 0x01` or `0x10 0x02` | Diagnostic Port | Unprotected diagnostic state transitions | **High (Easy)** |
| **TS-06** | **Cross-Domain Injection:** Attacker injects from Body/Infotainment domain into Powertrain | Compromised Telematics/Infotainment | Lack of domain gateway firewall and ingress filtering | **Medium** |

---

## 5. Risk Assessment Matrix

| Threat Scenario | Impact Level | Attack Feasibility | Risk Value (1–5) | Treatment Decision |
|---|---|---|---|---|
| **TS-01: Spoofing** | Severe (3) | High | **5 (Critical)** | Mitigate (SecOC) |
| **TS-02: Replay** | Major (2) | High | **4 (High)** | Mitigate (Freshness Counter) |
| **TS-03: Bus Flood DoS** | Major (2) | High | **4 (High)** | Mitigate (IDS & Watchdog) |
| **TS-04: Arbitration Starvation** | Major (2) | High | **4 (High)** | Mitigate (Gateway Filter) |
| **TS-05: Diagnostic Abuse** | Severe (3) | High | **5 (Critical)** | Mitigate (SecurityAccess Seed-Key & NRC) |
| **TS-06: Cross-Domain Injection** | Severe (3) | Medium | **4 (High)** | Mitigate (Domain Gateway Firewall) |

---

## 6. Cybersecurity Goals (CG)

- **CG-01:** Ensure authenticity and data integrity of speed and RPM messages (`VEHICLE_STATUS`).
- **CG-02:** Prevent acceptance of replayed CAN frames across all vehicle operating cycles.
- **CG-03:** Detect anomalous bus timing, frequency bursts, and physical clock-skew deviations in real time.
- **CG-04:** Protect diagnostic services (ECU resetting, calibration write) using cryptographic challenge-response authorization.
- **CG-05:** Prevent single-domain compromises from propagating into safety-critical powertrain networks.
- **CG-06:** Provide fail-silent and plausibility-checked telemetry rendering on instrument clusters.

---

## 7. Cybersecurity Requirements (CSR)

| Requirement ID | Specification | Derived From |
|---|---|---|
| **CSR-01** | Engine ECU SHALL append a 4-byte truncated HMAC-SHA256 (AUTOSAR SecOC profile) to `VEHICLE_STATUS` messages using a 128-bit symmetric key. | CG-01 |
| **CSR-02** | Engine ECU and Dashboard ECU SHALL maintain an 8-bit monotonic freshness counter for each `VEHICLE_STATUS` transmission cycle. | CG-02 |
| **CSR-03** | Dashboard ECU SHALL discard any message failing HMAC verification or presenting stale freshness values. | CG-01, CG-02 |
| **CSR-04** | Dashboard ECU SHALL enforce signal plausibility bounds (`Speed <= 300 km/h`, `RPM <= 12000`, `ΔSpeed <= 50 km/h/cycle`) and watchdog silence alarms. | CG-06 |
| **CSR-05** | An in-vehicle IDS SHALL compute rolling clock-skew offsets (Cho & Shin formulation) and frequency rates, raising alerts upon threshold breach. | CG-03 |
| **CSR-06** | UDS Server SHALL require successful `SecurityAccess` (SID 0x27) seed-key validation before allowing sensitive DIDs (0x0105 Calibration) or protected sessions. | CG-04 |
| **CSR-07** | UDS Server SHALL respond with standard ISO 14229 Negative Response Codes (NRCs: `0x11`, `0x12`, `0x24`, `0x31`, `0x33`, `0x35`) on invalid requests. | CG-04 |
| **CSR-08** | Central Gateway ECU SHALL enforce domain separation between `vcan0` and `vcan1`, blocking ID `0x000`, dropping unauthorized cross-domain telemetry in both directions, and applying token-bucket rate limiting to UDS diagnostic requests. | CG-05 |

---

## 8. Requirements Traceability Matrix

| Requirement | Implementation Artifact | Threat Scenario Mitigated | Test / Verification Artifact |
|---|---|---|---|
| **CSR-01 (SecOC HMAC)** | [`secoc.py`](secoc.py), [`engine_ecu.py`](engine_ecu.py) | TS-01 (Spoofing) | `test_e2e.py`, [`dashboard_ecu.py`](dashboard_ecu.py) |
| **CSR-02 (Freshness Counter)** | [`secoc.py`](secoc.py), [`engine_ecu.py`](engine_ecu.py) | TS-02 (Replay) | `test_e2e.py`, [`replay_attacker.py`](replay_attacker.py) |
| **CSR-03 (SecOC Drop)** | [`dashboard_ecu.py`](dashboard_ecu.py) | TS-01, TS-02 | [`attacker_ecu.py`](attacker_ecu.py), [`replay_attacker.py`](replay_attacker.py) |
| **CSR-04 (Plausibility/Watchdog)**| [`dashboard_ecu.py`](dashboard_ecu.py) | TS-01, TS-03 | `test_e2e.py` |
| **CSR-05 (Clock-Skew & Freq IDS)**| [`skew_baseline.py`](skew_baseline.py), [`skew_detector.py`](skew_detector.py) | TS-01, TS-03 | `test_e2e.py` |
| **CSR-06 (UDS SecurityAccess)** | [`uds_ecu.py`](uds_ecu.py), [`uds_tester.py`](uds_tester.py) | TS-05 (UDS Abuse) | `test_e2e.py`, [`uds_attacker.py`](uds_attacker.py) |
| **CSR-07 (UDS NRC Compliance)** | [`uds_ecu.py`](uds_ecu.py) | TS-05 (UDS Abuse) | `test_e2e.py`, [`uds_attacker.py`](uds_attacker.py) |
| **CSR-08 (Gateway Firewall & Rate Limiting)** | [`gateway_ecu.py`](gateway_ecu.py) | TS-04, TS-06 | `test_e2e.py`, [`stealth_attacker.py`](stealth_attacker.py) |

---

## 9. Assumptions, Known Simplifications & Residual Risk

Per ISO/SAE 21434 Clause 15.6 (Risk Treatment Decision), residual risks and lab simplifications are documented below:

1. **Freshness Counter Wrapping Window (Residual Risk on TS-02):**
   - *Simplification:* An 8-bit counter wraps every 25.6 seconds at 100 ms transmission intervals.
   - *Residual Risk:* While immediate replay is fully prevented by modular window validation ($\Delta \in [1, 127]$), long-term capture-and-replay attacks across wraparound epochs remain theoretically feasible if injected exactly within a valid relative epoch offset.
   - *Target Mitigation for Production:* In series automotive applications, implement AUTOSAR Freshness Value Management (FVM) with 64-bit multi-tiered counters (Trip Counter + Message Counter + Sync frames).

2. **In-Memory Freshness State on Power Cycle:**
   - *Simplification:* Receiver initializes `last_freshness = None` in volatile RAM on startup.
   - *Residual Risk:* Replayed frame sent immediately after ECU power-on could be accepted as the first synchronization frame.
   - *Target Mitigation for Production:* Persist counter state in Non-Volatile Memory (NVM/EEPROM) or mandate cryptographic challenge-response sync on boot.

3. **Domain Isolation vs. Physical Bus Starvation (Scope of CSR-08):**
   - *Containment Scope:* Central Gateway firewall drops ID `0x000` at the bridge boundary, isolating `vcan1` (Powertrain) from floods launched on `vcan0` (Body).
   - *Residual Risk on Local Bus:* The originating bus segment (`vcan0`) remains starved due to dominant-bit arbitration at the CAN physical layer. Physical bus guardians or smart transceivers are required to protect the local segment.