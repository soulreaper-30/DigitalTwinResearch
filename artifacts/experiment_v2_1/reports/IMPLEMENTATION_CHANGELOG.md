# Experiment V2.1 Implementation Changelog

- Hardened `src/dtsec/stage4/opa_adapter.py` with `strict_binding` verifying `bound_request_id`, `bound_request_digest`, and `policy_version`.
- Added `configs/experiment_v2_1.yaml` isolating all outputs under `artifacts/experiment_v2_1/`.
- Added `src/dtsec/v2_1/stage1_v2_1.py` (12 mutation conditions including unseen, compound, duplicate, unknown asset, invalid endpoint, malformed metadata).
- Added `src/dtsec/v2_1/stage2_v2_1.py` (discrete-safe `compute_psi_v2`, BH-FDR 3-way drift diagnostic, 30 unique non-overlapping paired 48h donor blocks, persistence/cooldown filter, real M2 seed-42 handoff).
- Added `src/dtsec/v2_1/stage3_v2_1.py` (real Stage 2→3 Ed25519 signing, enforced `requested_capability`, unseen 30-item hold-out corpus).
- Added `src/dtsec/v2_1/stage4_v2_1.py` (real Stage 3 signature verification, 5-step non-circular canonical binding, 16-case A/B/C/D ablation, dual-mode CLI vs. resident OPA HTTP latency benchmark, WNTR C-Town probe).
- Added `src/dtsec/v2_1/stage5_v2_1.py` (single SQLite `BEGIN IMMEDIATE` durable atomic store, crash/restart verification, Ed25519-signed terminal `AuditCheckpoint`, 13 conditions × 30 trials = 390 trials).
- Added `src/dtsec/v2_1/{figures_v2_1,report_v2_1,orchestrator_v2_1}.py` and wired `pipeline_version: v2_1` into `src/dtsec/cli.py`.
