# AutoCyberLab 🚗🔐

A hands-on **automotive cybersecurity lab** for simulating ECU communication and exploring security weaknesses in in-vehicle CAN networks using Python, SocketCAN, and Linux virtual CAN (`vcan0`).

The lab models a simplified vehicle network consisting of an **Engine ECU**, **Dashboard ECU**, and attacker components connected through a virtual CAN bus. It also includes basic UDS diagnostic communication and a lightweight Threat Analysis and Risk Assessment (TARA).

> **Educational / Research Use Only:** This project is designed for learning and security experimentation in an isolated virtual CAN environment. It does not interact with a real vehicle.

---

## 🎯 Objectives

* Understand basic ECU-to-ECU communication over CAN.
* Simulate an automotive CAN network using Linux `vcan`.
* Explore common CAN security weaknesses.
* Demonstrate CAN message spoofing and replay attacks.
* Simulate CAN-bus denial-of-service traffic.
* Experiment with basic UDS diagnostic communication.
* Perform a lightweight automotive cybersecurity threat analysis.

---

## 🏗️ Lab Architecture

```text
                    Virtual CAN Bus
                       (vcan0)
                          │
          ┌───────────────┼────────────────┐
          │               │                │
          ▼               ▼                ▼
     Engine ECU      Dashboard ECU    Attacker ECU
          │               │                │
          │               │                ├── Spoofing
          │               │                ├── Replay
          │               │                └── DoS
          │
          └────────────── CAN ID 0x100 ────────────┘


                 UDS Diagnostic Channel
                          │
                 ┌────────┴────────┐
                 ▼                 ▼
              UDS ECU         UDS Tester
```

The Engine ECU generates speed and RPM information using CAN identifier `0x100`. The Dashboard ECU can consume these messages, while attacker components can inject or replay traffic on the same virtual CAN bus.

---

## 🧰 Technologies Used

* **Python**
* **python-can**
* **Linux SocketCAN**
* **Virtual CAN (`vcan0`)**
* **CAN protocol**
* **UDS diagnostics**
* **Automotive cybersecurity / TARA**

---

## 📁 Project Structure

| File                 | Description                                                                     |
| -------------------- | ------------------------------------------------------------------------------- |
| `engine_ecu.py`      | Simulates an engine ECU generating speed and RPM CAN messages.                  |
| `dashboard_ecu.py`   | Simulates a dashboard receiving and displaying vehicle data.                    |
| `attacker_ecu.py`    | Injects forged CAN messages to demonstrate spoofing.                            |
| `dos_attacker.py`    | Generates repeated CAN traffic to simulate a DoS condition.                     |
| `replay_attacker.py` | Captures a legitimate CAN frame and repeatedly retransmits it.                  |
| `uds_ecu.py`         | Simulates a basic UDS ECU responding to diagnostic requests.                    |
| `uds_tester.py`      | Sends a UDS ReadDataByIdentifier request to retrieve VIN data.                  |
| `tara.md`            | Documents the lab's threat scenarios, vulnerabilities, and cybersecurity goals. |

---

## ⚙️ Setup

### 1. Install Linux dependencies

The lab uses Linux SocketCAN and a virtual CAN interface.

Install `python-can`:

```bash
pip install python-can
```

### 2. Create the virtual CAN interface

```bash
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan
sudo ip link set up vcan0
```

Verify the interface:

```bash
ip link show vcan0
```

You should see the `vcan0` interface in an UP state.

---

# 🧪 Experiments

## 1. Normal ECU Communication

The Engine ECU generates vehicle speed and RPM information and transmits it using CAN identifier `0x100`.

Example relationship used by the simulation:

```text
RPM = 3000 + (Speed × 10)
```

The values are encoded into the CAN payload before transmission.

Run:

```bash
python3 engine_ecu.py
```

Then run the dashboard in another terminal:

```bash
python3 dashboard_ecu.py
```

This creates the baseline vehicle communication used by the security experiments.

---

## 2. CAN Message Spoofing

The attacker ECU injects forged messages using CAN identifier `0x100`.

The simulated attacker sends manipulated values such as:

```text
Speed = 250 km/h
RPM   = 8000 rpm
```

Run:

```bash
python3 attacker_ecu.py
```

The experiment demonstrates a fundamental CAN security weakness: a receiving ECU may trust a message based primarily on its CAN identifier without cryptographic authentication.

---

## 3. CAN Replay Attack

The replay attacker first waits for a legitimate frame with CAN ID `0x100`.

It then captures that frame and repeatedly retransmits it.

```bash
python3 replay_attacker.py
```

The experiment demonstrates how previously valid CAN traffic can be reused to produce stale or misleading vehicle information.

---

## 4. CAN Denial-of-Service Simulation

The DoS attacker repeatedly transmits CAN frames using identifier `0x100`.

```bash
python3 dos_attacker.py
```

This experiment is intended to demonstrate how excessive traffic can interfere with normal communication on a shared CAN bus.

---

# 🔧 UDS Diagnostic Simulation

The project also contains a basic **Unified Diagnostic Services (UDS)** simulation.

The UDS tester sends a `ReadDataByIdentifier` request:

```text
Service: 0x22
DID:     0xF190
```

The simulated ECU responds with VIN-related data.

Run the ECU:

```bash
python3 uds_ecu.py
```

Then run the tester:

```bash
python3 uds_tester.py
```

The implementation uses:

```text
Request CAN ID  → 0x700
Response CAN ID → 0x708
```

This provides a basic foundation for experimenting with automotive diagnostic communication over CAN.

---

# 🛡️ Threat Analysis and Risk Assessment

A lightweight TARA is included in [`tara.md`](tara.md).

### Assets

* Vehicle speed information
* Engine RPM information
* CAN communication channel

### Threat Scenarios

**TS-01 — CAN Spoofing**

An attacker injects forged CAN messages using identifier `0x100`.

**TS-02 — Replay Attack**

An attacker captures legitimate CAN traffic and retransmits it.

### Identified Weaknesses

* No message authentication
* No freshness protection
* Trust based primarily on CAN identifier

### Cybersecurity Goals

* Ensure authenticity of speed messages.
* Ensure authenticity of RPM messages.
* Prevent replay attacks.

---

# 🔬 Security Concepts Demonstrated

This lab provides practical exposure to:

* ECU communication
* CAN message structure
* CAN arbitration IDs
* Virtual CAN networks
* Message injection
* Message spoofing
* Replay attacks
* Denial-of-service traffic
* UDS diagnostic requests
* Automotive threat modeling
* Security requirements for in-vehicle networks

---

# 🚀 Future Improvements

Potential extensions to the lab include:

* CAN message authentication using MACs.
* Message freshness mechanisms using counters.
* Replay protection.
* Intrusion Detection System (IDS) for anomalous CAN traffic.
* CAN traffic logging and visualization.
* More UDS services and diagnostic scenarios.
* Automated attack detection.
* Security monitoring and alert generation.
* More detailed TARA methodology.
* Additional ECU simulations.

---

## 📚 References

This project is intended as a practical learning environment for exploring automotive network security concepts through isolated virtual CAN simulations.

---

## 👤 Author

**Vedant Pampattiwar**

Cybersecurity & Digital Forensics Student
SRM Institute of Science and Technology

GitHub: [@Roode2243](https://github.com/Roode2243)

---

## ⚠️ Disclaimer

This project is intended strictly for **educational, research, and authorized security-testing purposes**.

All experiments are designed to run inside an isolated virtual CAN environment and should not be used against real vehicles or systems without explicit authorization.
