# autocyberlab — Expert Review & Improvement Roadmap

> Review perspective: automotive cybersecurity engineer familiar with ISO 21434, AUTOSAR SecOC, ISO 14229 (UDS), ISO 15765 (ISO-TP), and CAN IDS research (Cho & Shin, CIDS, etc.).

The project has solid bones — a working virtual CAN bus, legitimate ECU pair, three distinct attack vectors, a traffic logger, and the beginnings of a clock-skew IDS. Below is everything that should be improved, from critical protocol bugs to stretch-goal features.

---

## 1. Critical Issues (bugs / correctness problems)

### 1.1 `engine_ecu.py` — period mismatch with skew baseline

The engine ECU sends every **1.0 s** (`time.sleep(1)`), but [skew_baseline.py](file:///home/vedu/autocyberlab/skew_baseline.py#L77-L78) hardcodes the nominal period for `0x100` as **0.1 s** (100 ms). These contradict each other. The baseline will compute a `skew_ppm` that's off by an order of magnitude because it's comparing the fitted 1.0 s period against a 0.1 s nominal.

**Fix:** Either change `engine_ecu.py` to `time.sleep(0.1)` (more realistic — 100 ms is a common vehicle-bus period), or change the nominal in `skew_baseline.py` to `1.0`. The former is better because real powertrain CAN messages broadcast at 10–100 Hz, not 1 Hz.

### 1.2 `engine_ecu.py` — no `bus.shutdown()` on exit

The bus handle is never closed. On `KeyboardInterrupt` the SocketCAN file descriptor leaks. Every other script that loops forever has the same problem.

**Fix:** Wrap the main loop in `try/finally` with `bus.shutdown()`, or use a context manager if `python-can` version supports it.

### 1.3 `uds_ecu.py` — VIN response is wrong per ISO 14229

The VIN DID `0xF190` should return 17 bytes (ISO standard VIN length). The current code stuffs only 5 ASCII chars (`V`, `I`, `N`, `1`, `2`) into a single 8-byte CAN frame alongside the 3-byte SID+DID header — that's only 5 of 17 VIN bytes. This isn't just truncated, it's **non-compliant** because:
- A real ECU would use **ISO-TP multi-frame** (First Frame + Consecutive Frames) for any response > 7 payload bytes.
- The declared `VIN` variable is 17 chars but only the first 5 are ever sent.

### 1.4 `dashboard_ecu.py` — blocking `recv()` with no timeout

`bus.recv()` has no timeout. If the engine ECU is not running, the dashboard hangs forever with no indication. Should at minimum use `bus.recv(timeout=1.0)` and print a "waiting for data..." heartbeat.

---

## 2. Defense Gaps (the lab has attacks but no countermeasures)

This is the biggest structural gap. A cybersecurity lab should demonstrate the **attack → detect → mitigate** loop. Right now only the first step exists.

### 2.1 No SecOC (Secure Onboard Communication)

This is the industry-standard countermeasure for CAN spoofing (AUTOSAR SecOC profile). The project should add:

```
engine_ecu.py                    dashboard_ecu.py
     │                                  │
     ├─ Append 4-byte truncated HMAC ──▶├─ Verify HMAC
     ├─ Increment freshness counter  ──▶├─ Check freshness monotonicity
     │                                  │
     └─ Key: pre-shared 128-bit     ───▶└─ Same key
```

**Implementation sketch:**
- Use `hmac` + `hashlib` from stdlib (no extra deps).
- Compute HMAC-SHA256 over `[arb_id || freshness_counter || payload]`, truncate to 4 bytes.
- Pack into bytes 4–7 of the CAN frame (the currently unused slots).
- Byte 3 becomes the freshness counter (8-bit, wrapping).
- Dashboard verifies MAC before trusting the signal values.

This directly satisfies **CG-01**, **CG-02**, and **CG-03** from the TARA.

### 2.2 No signal plausibility checks in the dashboard

Even without crypto, the dashboard should reject obviously impossible values:
- Speed > 300 km/h? → reject or flag.
- RPM jumps from 3000 to 8000 in one cycle? → flag rate-of-change violation.
- This is a basic **defense-in-depth** layer that real instrument clusters use.

### 2.3 No message-timeout / alive monitoring

If the engine ECU goes silent (maybe from a bus-off attack), the dashboard should detect the absence and enter a fail-safe state. Standard approach: if no `0x100` received within 3× the expected period, set signals to "invalid".

---

## 3. Attack Realism Improvements

### 3.1 `attacker_ecu.py` — too easy to detect

Constant `speed=250, rpm=8000` at 10× the legitimate rate is a textbook case. Any frequency-based IDS or even a simple value-range check catches it instantly. More realistic attacks would be:

| Attack variant | Description | Why it's harder to detect |
|---|---|---|
| **Gradual ramp** | Slowly increase speed by +1 per message, tracking the legitimate ECU's timing | Passes rate-of-change checks |
| **Shadow injection** | Send spoofed frame immediately after the legitimate one (within the same period) | Harder for frequency-based IDS since overall message count barely changes |
| **Targeted timing** | Match the legitimate ECU's exact inter-arrival time | Defeats clock-skew fingerprinting |

### 3.2 `dos_attacker.py` — doesn't exploit CAN arbitration

The current DoS sends `0x100` (same ID as engine). A more devastating attack uses **ID `0x000`** (highest priority), which wins every arbitration round and can starve all other nodes. Add this as a variant.

Also missing: **bus-off attack**. Deliberately cause CAN error frames to drive the legitimate ECU's Transmit Error Counter above 255, forcing it into bus-off state. This is a hardware-level attack but can be partially simulated by flooding error-inducing patterns.

### 3.3 `replay_attacker.py` — captures only one frame

A real replay attack captures a **sequence** (e.g., a full "unlock doors" UDS exchange) and replays the whole sequence with correct inter-frame timing. The current single-frame replay is the simplest possible version. Improvement: capture N frames over a time window, then replay them with the original relative timestamps preserved.

### 3.4 Missing attack: UDS exploitation

There's no attack script targeting the UDS stack. Real-world UDS attacks include:
- **Diagnostic session hijacking**: Send `DiagnosticSessionControl` (0x10) to switch to `extendedDiagnosticSession` or `programmingSession` without `SecurityAccess`.
- **Brute-force SecurityAccess**: If seed-key is implemented, try to crack the key derivation.
- **ECUReset abuse**: Send `0x11 0x01` (hard reset) to reboot the ECU.
- **RoutineControl abuse**: Trigger dangerous routines (e.g., actuator tests at speed).

Add a `uds_attacker.py` that demonstrates at least session hijacking.

---

## 4. IDS / Detection Improvements

### 4.1 `skew_baseline.py` — builds a baseline but never uses it for detection

The whole point of clock-skew fingerprinting is to detect when a **different transmitter** (the attacker) starts sending frames with the same ID. The project builds the baseline but has no corresponding **detector** that:
1. Takes live traffic (or a second capture).
2. Fits the skew in a sliding window.
3. Compares against the baseline.
4. Fires an alert when the deviation exceeds a threshold.

**Add `skew_detector.py`** that does exactly this.

### 4.2 Clock-skew model doesn't match the literature

The current `fit_skew()` regresses sequence-index (0, 1, 2, …) against timestamp. The slope gives the average period — that's fine for period estimation, but it's not actually measuring **clock skew** in the Cho & Shin (2016) sense.

True clock-skew fingerprinting does:
1. Compute **accumulated clock offset**: `O[k] = t_received[k] - k * T_nominal`
2. Fit a line to `(k, O[k])` → the slope is the **clock skew** (dimensionless, in ppm).
3. The residuals measure **jitter**.
4. Use **Recursive Least Squares (RLS)** for online updates instead of batch OLS.

The current code conflates "fitted_period" with "skew." Renaming + fixing the math would make the output match what automotive security papers report.

### 4.3 No frequency-based anomaly detection

Simplest IDS rule: if `0x100` arrives more frequently than expected (baseline says every 1.0 s, but suddenly we see 10 msg/s), flag it. This catches all three current attacks trivially but is still worth implementing because it's a **separate detection layer** from clock-skew.

### 4.4 No payload-based anomaly detection

Track per-signal statistics (min, max, mean, rate-of-change) during the baseline period. During detection, flag signals that deviate beyond N-sigma. This catches the spoofing attack (`speed=250` when the baseline never exceeded 255 in ramp steps of 5) and complements the timing-based methods.

---

## 5. UDS Stack Improvements

### 5.1 Add ISO-TP (ISO 15765-2)

Without ISO-TP, the UDS implementation is limited to single-frame messages (≤ 7 payload bytes). The `python-can` ecosystem has `can-isotp` which provides this. Benefits:
- VIN can be sent in full (17 bytes).
- Longer responses and requests become possible.
- Realistic multi-frame flow control.

### 5.2 Add more UDS services

| SID | Service | Why it matters |
|-----|---------|---------------|
| `0x10` | DiagnosticSessionControl | Session management is the foundation of UDS security |
| `0x27` | SecurityAccess | Seed-key authentication — the main UDS cybersecurity mechanism |
| `0x11` | ECUReset | Shows impact of unauthorized diagnostic commands |
| `0x2E` | WriteDataByIdentifier | Write-access to ECU calibration data |
| `0x31` | RoutineControl | Actuator tests, self-diagnostics |
| `0x3E` | TesterPresent | Keep-alive for diagnostic sessions |

### 5.3 Add Negative Response Codes (NRCs)

The current ECU silently drops any unsupported SID or unknown DID. Per ISO 14229 it must respond with:
- `0x7F` (negative response indicator)
- The rejected SID
- An NRC byte (e.g., `0x11` serviceNotSupported, `0x31` requestOutOfRange)

---

## 6. TARA Document Improvements

The current [tara.md](file:///home/vedu/autocyberlab/tara.md) covers the essentials but is thin compared to what ISO 21434 Clause 15 expects.

### 6.1 Missing TARA elements

| Element | Current state | What to add |
|---------|--------------|-------------|
| **Damage scenarios** | Not present | Safety impact (e.g., "driver sees false speed → wrong braking decision"), financial, operational, privacy |
| **Impact rating** | Not present | Severity levels per ISO 21434 (Negligible / Moderate / Major / Severe) for Safety, Financial, Operational, Privacy |
| **Attack feasibility** | Not present | Rate each threat scenario: elapsed time, specialist expertise, knowledge of item, window of opportunity, equipment |
| **Risk value** | Not present | Risk = f(Impact, Attack Feasibility) → risk matrix |
| **Cybersecurity requirements** | Not present | Derived from goals, e.g., "CSR-01: Engine ECU SHALL authenticate VEHICLE_STATUS using HMAC-SHA256 with a minimum key length of 128 bits" |
| **Threat scenario TS-03** | Not present | DoS / bus-flood (the `dos_attacker.py` exists but isn't in the TARA) |
| **Threat scenario TS-04** | Not present | UDS exploitation (diagnostic abuse) |
| **Threat scenario TS-05** | Not present | Bus-off attack (error handling exploitation) |

### 6.2 Missing traceability

Real TARA includes a traceability matrix:
```
TS-01 → CG-01, CG-02 → CSR-01 → Implementation (SecOC in engine_ecu.py)
```

---

## 7. Code Quality & Project Structure

### 7.1 No `requirements.txt` or `pyproject.toml`

Add:
```
python-can>=4.0
cantools>=39.0
```

### 7.2 No shared configuration

Every script hardcodes `channel='vcan0'`, `interface='socketcan'`, `arbitration_id=0x100`. Pull these into a shared `config.py` so changes propagate everywhere:

```python
# config.py
CHANNEL = 'vcan0'
INTERFACE = 'socketcan'
VEHICLE_STATUS_ID = 0x100
UDS_REQUEST_ID = 0x700
UDS_RESPONSE_ID = 0x708
```

### 7.3 No graceful shutdown in any ECU script

Every `while True` loop should handle `KeyboardInterrupt` and call `bus.shutdown()`. Currently only `logger.py` does this.

### 7.4 No `setup_vcan.sh` script

New users have to manually run `modprobe` + `ip link` commands. Add a setup script:

```bash
#!/usr/bin/env bash
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan 2>/dev/null || true
sudo ip link set up vcan0
echo "vcan0 is up"
```

### 7.5 No automated end-to-end test

The project cries out for a script that:
1. Sets up `vcan0`
2. Launches `engine_ecu.py` in the background
3. Launches `logger.py` for 10 s
4. Launches `attacker_ecu.py` for 5 s partway through
5. Runs `skew_baseline.py` on the capture
6. Asserts that the baseline shows a timing anomaly
7. Tears everything down

This would serve as both CI and a demo.

---

## 8. Missing Dimensions (stretch goals)

### 8.1 Multi-bus architecture with gateway

Real vehicles have multiple CAN buses (powertrain, body, chassis, infotainment) connected by a **gateway ECU** that filters and routes messages. Add:
- `vcan1` as a second bus
- A `gateway_ecu.py` that forwards allowed messages between buses
- Attack: bypass the gateway's filter rules

### 8.2 CAN FD support

CAN FD allows 64-byte frames and higher bitrates. The DBC and ECU scripts only use classic CAN (8 bytes). Adding CAN FD would let the project explore SecOC with full-length MACs (not truncated to 4 bytes).

### 8.3 Ethernet / DoIP

Modern vehicles use Ethernet for diagnostics (DoIP — Diagnostics over IP, ISO 13400). Adding a DoIP gateway would make the lab relevant for post-2025 vehicle architectures.

### 8.4 Live visualization

A terminal UI (using `curses` or `rich`) or a web dashboard showing:
- Real-time speed/RPM gauges
- Message frequency histogram per arb-ID
- IDS alert feed
- Attack status indicators

---

## Prioritized Roadmap

Ordered by impact and effort. Each tier builds on the previous.

### Tier 1 — Fix & Harden (< 1 day)

| # | Task | Files affected |
|---|------|---------------|
| 1 | Fix period mismatch (engine → 100 ms or baseline → 1.0 s) | `engine_ecu.py`, `skew_baseline.py` |
| 2 | Add `bus.shutdown()` / `try/finally` to all scripts | all `*_ecu.py`, `*_attacker.py` |
| 3 | Add `recv(timeout=...)` to `dashboard_ecu.py` | `dashboard_ecu.py` |
| 4 | Add UDS negative responses | `uds_ecu.py` |
| 5 | Create `config.py` with shared constants | new file + all scripts |
| 6 | Add `requirements.txt` | new file |
| 7 | Add `setup_vcan.sh` | new file |

### Tier 2 — Detect (1–2 days)

| # | Task | Files affected |
|---|------|---------------|
| 8 | Build `skew_detector.py` (live clock-skew anomaly detection) | new file |
| 9 | Add frequency-based IDS rule (messages/sec per ID) | new file or extend detector |
| 10 | Add signal plausibility checks to dashboard | `dashboard_ecu.py` |
| 11 | Add message-timeout watchdog to dashboard | `dashboard_ecu.py` |
| 12 | Fix clock-skew math to match Cho & Shin formulation | `skew_baseline.py` |

### Tier 3 — Defend (2–3 days)

| # | Task | Files affected |
|---|------|---------------|
| 13 | Implement SecOC (HMAC + freshness counter) in engine ECU | `engine_ecu.py` |
| 14 | Implement SecOC verification in dashboard ECU | `dashboard_ecu.py` |
| 15 | Update attackers to show they now fail against SecOC | `attacker_ecu.py`, `replay_attacker.py` |
| 16 | Add ISO-TP support for UDS (use `can-isotp`) | `uds_ecu.py`, `uds_tester.py` |
| 17 | Add SecurityAccess (SID 0x27) with seed-key | `uds_ecu.py` |

### Tier 4 — Expand (1 week)

| # | Task | Files affected |
|---|------|---------------|
| 18 | Add smarter attacker variants (gradual ramp, shadow injection) | new attacker scripts |
| 19 | Add `uds_attacker.py` (session hijack, brute-force seed-key) | new file |
| 20 | Expand TARA with damage scenarios, risk matrix, requirements | `tara.md` |
| 21 | Automated end-to-end test script | new file |
| 22 | Multi-bus + gateway topology | new files, `vcan1` |
| 23 | Live terminal dashboard (e.g., `rich` library) | new file |

---

## References

- Cho, K.-T., & Shin, K. G. (2016). *Fingerprinting Electronic Control Units for Vehicle Intrusion Detection.* USENIX Security.
- AUTOSAR. *Specification of Secure Onboard Communication (SecOC).* R22-11.
- ISO 21434:2021. *Road vehicles — Cybersecurity engineering.*
- ISO 14229-1:2020. *Unified Diagnostic Services (UDS) — Part 1: Application layer.*
- ISO 15765-2:2016. *Diagnostics on CAN — Part 2: Transport protocol and network layer services (ISO-TP).*
- Miller, C., & Valasek, C. (2015). *Remote Exploitation of an Unaltered Passenger Vehicle.* Black Hat USA.
