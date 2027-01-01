# Implementation Changelog — Experiment V2.1.1

- Added `configs/experiment_v2_1_1.yaml` isolating all outputs under `artifacts/experiment_v2_1_1/`.
- Added `policies/response_v2_1_1.rego` and `policies/response_v2_1_1_test.rego` with OPA-native `crypto.sha256(json.marshal(canonical_auth_payload))` verification.
- Added `src/dtsec/v2_1_1/canonical_auth.py` (Python↔OPA byte-exact SHA-256 canonicalization + strict response binding).
- Added `src/dtsec/v2_1_1/stage1_v2_1_1.py` (separates binary change detection, required-code subset, and strict exact category-set match).
- Added `src/dtsec/v2_1_1/stage3_v2_1_1.py` (transaction-level cross-envelope bundle verifier + `XENV-01`..`XENV-16`).
- Added `src/dtsec/v2_1_1/recovery_worker.py` (standalone OS subprocess SQLite `BEGIN IMMEDIATE` worker committing plant, twin, `recovery_tx`, and `durable_audit` atomically with `os._exit(137)` crash injection).
- Added `src/dtsec/v2_1_1/stage4_to_5_and_bench.py` (20 digest substitutions, 21 integrated Tier 4 recovery cases, 100-rep fair full Config D CLI vs HTTP latency benchmark, 4 OS crash/restart tests + 11 durable audit/checkpoint checks).
- Added `src/dtsec/v2_1_1/{figures_v2_1_1,report_v2_1_1,orchestrator_v2_1_1}.py` and wired `pipeline_version: v2_1_1` into `src/dtsec/cli.py`.
- Added `tests/unit/test_v2_1_1_hardening.py`.
- Preserved V1, V2, original V2.1 (`artifacts/experiment_v2_1/`), raw BATADAL data, and attack schedules untouched.
