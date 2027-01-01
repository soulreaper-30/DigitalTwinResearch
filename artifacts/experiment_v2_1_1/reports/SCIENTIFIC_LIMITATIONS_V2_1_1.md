# Scientific Limitations & Unsupported Claims — V2.1.1

- No physical PLC, SCADA, Modbus, pump, valve, or HIL connection.
- No production deployment or certified industrial safety assurance (IEC 61508 / IEC 62443).
- No TPM/HSM-backed identity or hardware-rooted attestation (ephemeral software Ed25519 keys only).
- No live probabilistic LLM-agent experimentation; deterministic scripted Python agents only.
- No proof of general LLM prompt-injection robustness (unseen hold-out regex heuristic F1 = `0.2857`, Benign FPR = `0.2000`).
- No human-subject approval study; multi-role approvals use distinct simulated Ed25519 keys.
- Synthetic telemetry perturbations and cyber fixtures are NOT real industrial attack observations.
- Successful virtual SQLite recovery does NOT prove real hydraulic/plant safety.
- M1 median/MAD saturates (0 alerts at `q=0.99`), M2 seed-42 row recall is low, and M3 Ridge fallback is statistical (not physics-informed) with high false alarms.
- Reduced-order scalar tank-level monitor is not calibrated hydraulic RTA; WNTR 2 h probe shows model executability only.
- `100 ms` latency budget is a project-defined supervisory evaluation target, not a universal industrial standard.
- Audit checkpoint detects tampering relative to a separately retained trusted public key, not against an adversary who compromises all trust anchors.
