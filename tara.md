# Mini TARA - Virtual CAN Network

## Item Definition

Engine ECU -> CAN Bus -> Dashboard ECU

Attacker ECU connected to same CAN Bus.

## Assets

- Vehicle Speed Information
- Engine RPM Information
- CAN Communication Channel

## Threat Scenario TS-01

CAN Spoofing Attack

Attacker injects forged CAN messages using ID 0x100.

Observed Result:
Dashboard displayed:
- Speed: 250 km/h
- RPM: 8000 rpm

## Threat Scenario TS-02

Replay Attack

Attacker records legitimate CAN traffic and retransmits it.

Observed Result:
Dashboard displayed stale information.

## Vulnerabilities

- No authentication
- No freshness protection
- Trust based solely on CAN ID

## Cybersecurity Goals

CG-01:
Ensure authenticity of speed messages.

CG-02:
Ensure authenticity of RPM messages.

CG-03:
Prevent replay attacks.