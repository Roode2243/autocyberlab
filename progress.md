# autocyberlab — Improvement Progress Tracker

## Tier 1 — Fix & Harden ✅

- [x] 1. Fix period mismatch (`engine_ecu.py` → 100 ms, `skew_baseline.py` nominal stays 0.1 s)
- [x] 2. Add `bus.shutdown()` / `try/finally` to all scripts
- [x] 3. Add `recv(timeout=...)` to `dashboard_ecu.py`
- [x] 4. Add UDS negative responses to `uds_ecu.py`
- [x] 5. Create `config.py` with shared constants
- [x] 6. Add `requirements.txt`
- [x] 7. Add `setup_vcan.sh`

## Tier 2 — Detect ✅

- [x] 8. Build `skew_detector.py` (live clock-skew anomaly detection)
- [x] 9. Add frequency-based IDS rule (messages/sec per ID)
- [x] 10. Add signal plausibility checks to dashboard
- [x] 11. Add message-timeout watchdog to dashboard
- [x] 12. Fix clock-skew math to match Cho & Shin formulation

## Tier 3 — Defend ✅

- [x] 13. Implement SecOC (HMAC + freshness counter) in engine ECU
- [x] 14. Implement SecOC verification in dashboard ECU
- [x] 15. Update attackers to show they now fail against SecOC
- [x] 16. Add ISO-TP support for UDS (`can-isotp`)
- [x] 17. Add SecurityAccess (SID 0x27) with seed-key


## Tier 4 — Expand ✅

- [x] 18. Add smarter attacker variants (gradual ramp, shadow injection, starvation) in `stealth_attacker.py`
- [x] 19. Add `uds_attacker.py` (session hijack, brute-force seed-key, reset DoS, discovery fuzzing)
- [x] 20. Expand TARA with damage scenarios, risk matrix, requirements per ISO/SAE 21434:2021 in `tara.md`
- [x] 21. Automated end-to-end test script `test_e2e.py`
- [x] 22. Multi-bus + gateway topology in `gateway_ecu.py` and `setup_vcan.sh`
- [x] 23. Live terminal dashboard using `rich` library in `terminal_dashboard.py`

## Tier 5 — Hardening & Code Review Enhancements ✅

- [x] 24. Fix missing `else:` audit logging on Powertrain gateway firewall branch in `gateway_ecu.py`
- [x] 25. Implement token-bucket rate limiter (10 req/s, burst 5) on cross-domain UDS requests in `gateway_ecu.py`
- [x] 26. Add architectural documentation on 8-bit freshness counter wrapping vs AUTOSAR FVM in `secoc.py` and `README.md`
- [x] 27. Document single-host virtual CAN OS scheduling jitter vs physical quartz crystal oscillator drift in `skew_detector.py` and `README.md`
- [x] 28. Clarify ID 0x000 starvation containment scope across domain boundaries vs local physical segment in `gateway_ecu.py` and `tara.md`
- [x] 29. Add automated unit and integration tests for gateway firewall symmetry and UDS rate limiting in `test_e2e.py`


