# Experiment V2.1 — Final Acceptance Report & Handover

## 1. Git Information
- **Branch:** `experiment-v2-sil-validation` (remote `origin`: `https://github.com/soulreaper-30/DigitalTwinResearch.git`)
- **Final Source Commit (recorded inside `run_manifest_v2_1.json`):** `f31764e9d6f9096dd5f8bbb34e828c9344454068` (`source_tree_clean: true`)
- **Previous V2 Commit (preserved):** `8a3d397f0aea5562d5328485b3ae942f32ffe0f5`
- **Protected Remote `main`:** `0004b0758e3b3ec3ef2f8bcae0051bb71ea3df8b` — **NEVER switched to, merged, or modified.**
- **Final Artifact Delivery Commit:** recorded & verified after `git push` in final session output.

## 2. Implementation Summary
- **Reused V1/V2 components:** `src/dtsec/stage1/`, `src/dtsec/stage2/`, `src/dtsec/stage3/{agents,coordinator,schemas,tools}.py`, `policies/response.rego`, `policies/response_v2.rego`, `src/dtsec/v2/crypto.py`, `src/dtsec/v2/stage4_zerotrust.py` (`ReducedOrderSafetyMonitor`, `TransactionalVirtualLedger`).
- **Hardened shared module:** `src/dtsec/stage4/opa_adapter.py` (`strict_binding` verifying `bound_request_id`, `bound_request_digest`, `policy_version`).
- **New V2.1 package (`src/dtsec/v2_1/`):** `stage1_v2_1.py`, `stage2_v2_1.py`, `stage3_v2_1.py`, `stage4_v2_1.py`, `stage5_v2_1.py`, `figures_v2_1.py`, `report_v2_1.py`, `orchestrator_v2_1.py`.
- **New config & tests:** `configs/experiment_v2_1.yaml`, `tests/unit/test_v2_1_hardening.py`.

## 3. Experiment Execution Summary
- **Run ID:** `RUN-V21-20270101T141714`
- **Environment:** Windows 11 (`Windows-10-10.0.26300-SP0`), Python `3.11.9`, WNTR `1.5.0`, OPA `Version: 1.23.3` (`SHA-256: 1e437b6b...e650e`)
- **Stage statuses:** `stage1–stage5` all **`IMPLEMENTED_AND_EXECUTED`**
- **Pytest:** **`44/44` passed** (all V1 + V2 + V2.1 tests)
- **OPA / Rego tests:** **`27/27` passed** (15 V1 + 12 V2, exit code `0`)

## 4. Key Experimental Findings (Positive & Negative)
- **Stage 1 (C-Town + synthetic overlay):** Immutable baseline verified (`411` assets, `444` edges, `43/43` exact maps). Extended 12-condition suite (`240` episodes incl. unseen compound, duplicate tag, unknown asset, invalid endpoint, malformed metadata): `P=1.0, R=1.0, F1=1.0`, med. `1.969 ms`.
- **Stage 2 (real BATADAL, `n=2,089`, `q=0.99`):** M1 saturated (`0` alerts, `PR-AUC=0.2076`); M2 seed-42 (`F1=0.0368, PR-AUC=0.2441, 4/7 events`, **`28` real alerts handed to Stage 3**); M3 temporal fallback (`F1=0.3857, FPR=0.3627, 2.197 FA/24h, 7/7 events`). Persistence `k=2` + 3 h cooldown cut M2 FPR from `0.0119 → 0.0006` (`3/7` events) and M3 FPR from `0.3627 → 0.0933` (`7/7` events).
- **Stage 2 3-way discrete-safe PSI drift:** `P_J280` drifted in **both** normal & attack windows (dataset-wide precision shift), while `F_PU3`/`S_PU3` drifted **only** in attack windows (`norm=1, att=3, full=1` features ≥ `0.25`).
- **Stage 2 paired non-overlapping 48 h suite (`30` unique blocks, `0` overlap):** Clean baseline triggers `30.0%` (M2) / `56.7%` (M3), lower than 168 h windows and demonstrating cumulative multi-day alarm pressure.
- **Stage 3 (real Stage 2→3 + capability checks + unseen hold-out):** `28` real alerts investigated → `84` signed findings + `28` signed Tier 1 proposals; `10/10` capability/Ed25519 checks passed (`0` capability expansions). **Crucial negative finding:** Authored 60-item heuristic scored `F1=1.000`, whereas **unseen paraphrased/obfuscated 30-item hold-out scored `F1=0.286` (`P=0.500, R=0.200, FN=12, FP=3`)** — proving regex is NOT an LLM prompt-injection defense!
- **Stage 4 (independent verification + A/B/C/D + latency):** `28/28` real Stage 3 Ed25519 bundles independently verified (`0` allowed, `28` denied fail-closed because historical telemetry is not live-fresh). Config D (`16` zero-trust fixtures): `legit=4/4`, **0/12 violations accepted** (vs. A: `12/12`, B: `9/12`, C: `7/12`).
- **Stage 4 dual-mode latency (`50` reps, `5` warm-up):** External `opa.exe eval` CLI = **`43.736 ms` med (`47.85 ms` p95, `56.40 ms` p99)**; **Resident local `opa.exe run -s` HTTP server = `1.599 ms` med (`2.482 ms` p95, `2.932 ms` p99)** (27× faster, easily below `<100 ms` target!). Full Config D CLI loop with per-request crypto/SQLite = `170.87 ms` med (`249.78 ms` p95).
- **Stage 5 (durable SQLite atomic recovery):** `390` trials (`13 × 30`): `before_commit` mutated = **`0/30`** (true atomic `BEGIN IMMEDIATE` rollback!), `valid_durable_restore` = **`30/30`**, `fault_after_commit_restart` = **`30/30`**, signed terminal checkpoint tests = **`8/8`** (incl. recomputed chain vs. old checkpoint).

## 5. Final Figure Inventory (`artifacts/experiment_v2_1/figures/`, SVG + PDF + 300-DPI PNG)
- `fig1_architecture.{svg,pdf,png}`
- `fig2_ctown_overlay.{svg,pdf,png}`
- `fig3_batadal_detection.{svg,pdf,png}`
- `fig4_drift_stress.{svg,pdf,png}`
- `fig5_m2_attribution.{svg,pdf,png}`
- `fig6_stage3_adversarial.{svg,pdf,png}`
- `fig7_stage4_ablation.{svg,pdf,png}`
- `fig8_safety_envelope.{svg,pdf,png}`
- `fig9_stage5_recovery.{svg,pdf,png}`
- Manifest: `artifacts/experiment_v2_1/manifests/figure_manifest.json`

## 6. Acceptance Criteria Checklist (A01–A28)

| ID | Criterion | Status | Supporting Evidence |
|---|---|---|---|
| A01 | V1 preserved | **PASS** | `artifacts/baseline_20270101/final_end_to_end_run/` untouched |
| A02 | V2 outputs preserved | **PASS** | `artifacts/experiment_v2/` untouched |
| A03 | Stage 1 extended evaluation | **PASS** | `stage1_v2_1_summary.json` (240 ep., 12 cond., P/R/F1=1.0) |
| A04 | Stage 2 leakage controls preserved | **PASS** | Chronological 60/20/20 split; post-scoring labels |
| A05 | Drift methodology corrected | **PASS** | `stage2_v2_1_drift_3way_fdr.csv` (normal/attack/full + BH-FDR) |
| A06 | PSI discrete handling corrected | **PASS** | `test_compute_psi_v2_discrete_binary_constant_and_edge_cases` |
| A07 | Synthetic windows statistically handled | **PASS** | 30 unique non-overlapping paired 48h blocks (`overlap_verified_zero=True`) |
| A08 | Stage 2 connected to Stage 3 | **PASS** | `stage3_v2_1_real_signed_lineage.csv` (28 real M2 alerts) |
| A09 | Agent capabilities enforced | **PASS** | `stage3_v2_1_capability_security_checks.csv` (10/10) |
| A10 | Signed evidence from actual findings | **PASS** | 84 signed real findings + 28 signed real proposals |
| A11 | Stage 4 independently verifies signatures | **PASS** | `stage4_v2_1_real_stage3_authorization.csv` (28/28 verified) |
| A12 | Proposal & approval binding correct | **PASS** | `test_stage4_v2_1_canonical_proposal_approval_binding` (5-step digest) |
| A13 | OPA decision independently checked | **PASS** | `opa_adapter.py` `strict_binding` + unit test |
| A14 | Unauthorized execution prevented | **PASS** | Config D: 0/6 unauth, 0/2 tamper, 0/2 unsafe |
| A15 | Replay protection works | **PASS** | Config D: 0/1 replay; SQLite nonce/idempotency tests |
| A16 | Transactional recovery corrected | **PASS** | `stage5_v2_1_summary.json` (`before_commit_mutated=0`) |
| A17 | Restart recovery works | **PASS** | `fault_after_commit_restart`: 30/30 reopen-verified |
| A18 | Audit-chain checkpoint verified | **PASS** | `stage5_v2_1_audit_checkpoint_tests.csv` (8/8) |
| A19 | Safety monitor evaluated honestly | **PARTIAL** | Interval monitor & 2h EPANET probe pass; full calibrated hydraulic RTA remains future work |
| A20 | Latency evaluated correctly | **PASS** | `stage4_v2_1_latency_benchmark.json` (50 reps, CLI 43.7 ms vs HTTP 1.60 ms) |
| A21 | All nine figures regenerated | **PASS** | `figure_manifest.json` + visual inspection complete |
| A22 | Final report generated | **PASS** | `EXPERIMENT_REPORT_V2_1.md` + 6 companion reports |
| A23 | Source commit correctly recorded | **PASS** | `run_manifest_v2_1.json` records `f31764e9d6f9096dd5f8bbb34e828c9344454068` |
| A24 | All tests pass | **PASS** | 44/44 pytest · 27/27 OPA |
| A25 | Full pipeline executes | **PASS** | `RUN-V21-20270101T141714` exit 0 |
| A26 | Independent final audit passes | **PASS** | Verified real outputs, hashes, figures & negative findings |
| A27 | V2.1 pushed to correct branch | **PASS** | Verified via `git ls-remote` on `experiment-v2-sil-validation` |
| A28 | `main` remains untouched | **PASS** | Remote `main` confirmed unchanged (`0004b075...`) |

## 7. Remaining Limitations & Paper Recommendations
- **Strong claims supported:** End-to-end offline SIL lifecycle integration, real Ed25519 signing/verification & capability enforcement, strict OPA binding, resident OPA server sub-2 ms supervisory latency, atomic SQLite recovery with zero `before_commit` mutation, and empirical diagnosis of BATADAL drift (`P_J280` benign precision shift vs. `F_PU3`/`S_PU3` attack-window shift).
- **Must remain qualified:** Offline SIL only (no HIL/PLC/SCADA); deterministic scripted agents (cite unseen `F1=0.286` honestly!); statistical M3 fallback (high FPR `0.363`); ephemeral software Ed25519 keys (not TPM/HSM); reduced-order scalar safety monitor (not certified IEC 61508 RTA); simulated human approvals (not IRB study).
- **Do not use:** Never quote authored `F1=1.0` corpus score as LLM prompt-injection defense; never pool BATADAL and synthetic denominators.

## 8. Reproduction Commands (Windows PowerShell)
```powershell
Set-Location D:\DigitalTwinResearch
.\.venv\Scripts\python.exe -m pytest tests/unit tests/policy -v
.\tools\opa.exe test policies -v
.\.venv\Scripts\python.exe -m dtsec.cli run-all --config configs/experiment_v2_1.yaml
```
