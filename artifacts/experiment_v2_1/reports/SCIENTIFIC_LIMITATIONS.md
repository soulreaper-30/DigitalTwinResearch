# Scientific Limitations & Claim Boundaries (V2.1)

1. **Offline SIL only:** No physical PLC, SCADA, Modbus, pump, valve, or HIL testbed.
2. **Deterministic scripted agents:** Stage 3 heuristic F1 drops substantially on unseen/paraphrased hold-out texts (see `EXPERIMENT_REPORT_V2_1.md`) — demonstrates why regex is NOT an LLM prompt-injection defense.
3. **No physics-informed residual detector:** `M3_temporal_ridge_residual_FALLBACK` is statistical and exhibits high false alarms (`FPR ~ 0.36`).
4. **M1 saturation:** Near-constant training feature scaling yields 0 alerts at `q=0.99`.
5. **Ephemeral software Ed25519 keys:** Not TPM/HSM/SPIFFE hardware-backed attestation.
6. **Reduced-order safety monitor:** Tank-level scalar bounds are simulated; WNTR 2 h probe demonstrates model executability, not calibrated IEC 61508 RTA.
7. **Simulated approvals:** Distinct Ed25519 keys emulate multi-person sign-off; no human-subject study.
8. **Audit checkpoint trust anchor:** Detects tampering relative to a separately retained trusted checkpoint, not against an adversary controlling all trust anchors.
