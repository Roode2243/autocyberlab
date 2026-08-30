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


## Tier 4 — Expand

- [ ] 18. Add smarter attacker variants (gradual ramp, shadow injection)
- [ ] 19. Add `uds_attacker.py` (session hijack, brute-force seed-key)
- [ ] 20. Expand TARA with damage scenarios, risk matrix, requirements
- [ ] 21. Automated end-to-end test script
- [ ] 22. Multi-bus + gateway topology
- [ ] 23. Live terminal dashboard (`rich` library)
