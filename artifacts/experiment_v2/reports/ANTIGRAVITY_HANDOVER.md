# Experiment V2 — Antigravity Handover Report

## 1. Summary of Changes by Stage

- **WP0 / Config & Isolation:** `configs/experiment_v2.yaml`, `.gitignore` (ignores V2 transient logs, snapshots, synthetic data, SQLite `.db`, keys), `requirements.txt` (added `cryptography>=42.0,<47.0`), `src/dtsec/cli.py` (dispatches `pipeline_version: v2` seamlessly), `src/dtsec/v2/crypto.py` (canonical JSON, SHA-256, ephemeral Ed25519 signing/verification), `src/dtsec/v2/orchestrator.py`.
- **Stage 1 V2 (Dynamic Asset & Cyber Overlay):** `src/dtsec/v2/stage1_dynamic.py` — validates immutable 411-asset/444-edge C-Town graph & 43/43 verified tag mappings; builds separate synthetic cyber overlay (TB1–TB4) with attack-path queries; evaluates 180 deterministic episodes (30 × 5 change types + 30 benign controls).
- **Stage 2 V2 (Drift, Sensitivity & M2 Occlusion Attribution):** `src/dtsec/v2/stage2_v2.py` — chronological non-overlapping Training 1 splits (fit=5,256 / cal=1,752 / donor=1,753); calibration-only quantiles (`0.95, 0.975, 0.99, 0.995`); leave-one-feature-out median occlusion attribution for M2 seed-42 (28/28 flagged alerts attributed; NOT SHAP/causal); advisory PSI+KS drift monitoring; 300-episode synthetic telemetry stress suite (10 conditions × 30).
- **Stage 3 V2 (Signed Evidence & Adversarial Corpus):** `src/dtsec/v2/stage3_signed.py` — ephemeral Ed25519 signing/verification, simulated `AgentIdentityRegistry` (active/revoked, role binding, nonce replay, expiry, schema check), 60-item adversarial/benign untrusted-text corpus. Read-only isolation AST-verified.
- **Stage 4 V2 (Zero-Trust Runtime Enforcement):** `policies/response_v2.rego`, `policies/response_v2_test.rego`, `src/dtsec/stage4/opa_adapter.py` (configurable `query`, default preserved for V1), `src/dtsec/v2/stage4_zerotrust.py` — distinct-key signed approvals (reconciled Tier 0–4, including Tier 4 `ot_operator + system_owner + recovery evidence`), SQLite replay-safe transactional virtual ledger, reduced-order tank-level interval safety-envelope monitor, A/B/C/D ablation comparison, preserved historical 913/913 fail-closed denials.
- **Stage 5 V2 (Signed Snapshots & Atomic Recovery):** `src/dtsec/v2/stage5_recovery.py` — explicit `VirtualStateStore` actually mutated on verified restore (fixing V1's construct-only gap), Ed25519-signed manifests with safe-path/exact-file validation, SHA-256 hash-chained audit log, atomic fault injection across 300 trials (10 conditions × 30).
- **Figures & Reports:** `src/dtsec/v2/figures.py` (all 9 figures in SVG/PDF/300-DPI PNG + `figure_manifest.json`), `src/dtsec/v2/report.py` (`experiment_report_v2.md`).
- **Tests:** `tests/unit/test_v2_modules.py` (+ all existing V1 unit/policy tests untouched).

## 2. Verification & Test Results

- **`pytest tests/unit tests/policy -q`:** **`38/38` passed** (all 32 V1 regression tests + 6 new V2 tests).
- **`opa test policies -v`:** **`27/27` passed** (15 V1 + 12 V2 Rego tests, exit code `0`).
- **Full V2 pipeline exit status:** **`0`** (`.\.venv\Scripts\python.exe -m dtsec.cli run-all --config configs/experiment_v2.yaml`).

## 3. Final V2 Run Lineage

- **Final V2 Run ID:** `RUN-V2-20270101T134750`
- **V1 Comparator Run ID:** `RUN-PIPE-20270101T122713` (archived untouched in `artifacts/baseline_20270101/final_end_to_end_run/`)
- **Config:** `configs/experiment_v2.yaml` (SHA-256: `3a9b63f49d9a6f934de3f4f40d96ae17d5320c5d57e35001ddda34fd451c7081`)
- **Frozen V2 model bundle SHA-256:** `13f4183b899703566cc0eca26c8a48bdf77eeada30d1fd446d1373f2c817cc4f`
- **Source data hashes:**
  - `BATADAL_dataset03.csv`: `8ca6cb851242254d2605b5a53ba3ba5009e2213a545d65396615f1ce0b426e1b`
  - `BATADAL_test_dataset.csv`: `184dfc1581df52193b2acb79164f7ce094f2bb00b1bc2e3c2e70050095065fa5`
  - `test_attack_schedule.json`: `1b070dae9076e9dbead06eaf74799ec29f60b1ebe2c9e78374b61c55064efab3`
- **Run manifest:** `artifacts/experiment_v2/manifests/run_manifest_v2.json`
- **Figure manifest:** `artifacts/experiment_v2/manifests/figure_manifest.json`

## 4. V1 vs. V2 Compact Comparison *(Real vs. Synthetic Strictly Separated)*

| Component | Evidence Class | V1 Baseline (`RUN-PIPE-20270101T122713`) | V2 (`RUN-V2-20270101T134750`) |
|---|---|---|---|
| Stage 1 C-Town base | Actual C-Town model | 411 assets, 444 edges, 43/43 maps | Unchanged (`physical_graph_immutable=True`) |
| Stage 1 dynamic changes | Synthetic overlay | Single hash test | 180 episodes: P=1.0, R=1.0, F1=1.0, 0 missed/FP |
| Stage 2 M1 (q=0.99) | Real BATADAL (n=2,089) | TP=0, FP=0, PR-AUC=0.2076 | TP=0, FP=0, PR-AUC=0.2076 |
| Stage 2 M2 seed-42 (q=0.99) | Real BATADAL (n=2,089) | F1=0.0549, PR-AUC=0.2440, 0/30 attr. | F1=0.0368, PR-AUC=0.2441, **28/28 occlusion-attributed** |
| Stage 2 M3 fallback (q=0.99) | Real BATADAL (n=2,089) | F1=0.3876, FPR=0.3763, 2.183 FA/24h | F1=0.3857, FPR=0.3627, 2.197 FA/24h |
| Stage 2 drift/stress | Synthetic donor (300 ep.) | Not present | 10 conditions × 30 ep.; 4/43 real features PSI≥0.25 |
| Stage 3 provenance/corpus | Synthetic SIL (scripted) | Unsigned; single S3 fixture | 12/12 Ed25519 checks; 60-item corpus F1=1.0, cap_exp=0 |
| Stage 4 historical BATADAL | Real/historical (n=913) | 0 allowed, 913 denied (fail-closed) | Preserved: 0 allowed, 913 denied |
| Stage 4 Config D vs C | Synthetic ZT (n=14) | Config C only (no sig/replay/RTA) | C: 2/4 unauth, 2/2 tamper, 1/1 replay/safety acc.; **D: 0/4, 0/2, 0/1, 0/1, legit 4/4** |
| Stage 5 recovery | Synthetic local store | 50 trials (no state mutation/sig) | **300 trials** (Ed25519 + `VirtualStateStore` mutation + 5/5 hash chain) |

## 5. Final Paper Figures (`artifacts/experiment_v2/figures/`, SVG + PDF + 300-DPI PNG)

All metadata & SHA-256 hashes recorded in `artifacts/experiment_v2/manifests/figure_manifest.json`:
1. `fig1_architecture.{svg,pdf,png}` — Five-stage offline SIL architecture & trust boundaries vs. out-of-scope HIL/LLM/human study.
2. `fig2_ctown_overlay.{svg,pdf,png}` — Actual 411-asset/444-edge C-Town graph vs. separate synthetic cyber overlay.
3. `fig3_batadal_detection.{svg,pdf,png}` — Real BATADAL held-out sensitivity across calibration quantiles 0.95–0.995.
4. `fig4_drift_stress.{svg,pdf,png}` — Synthetic 300-episode telemetry stress & PSI drift monitoring results.
5. `fig5_m2_attribution.{svg,pdf,png}` — M2 seed-42 leave-one-feature-out occlusion attribution mapped to C-Town assets (not SHAP/causal).
6. `fig6_stage3_adversarial.{svg,pdf,png}` — Stage 3 Ed25519 checks (n=12) and 60-item untrusted-text corpus (not LLM ASR).
7. `fig7_stage4_ablation.{svg,pdf,png}` — Stage 4 A/B/C/D ablation outcomes & combined latency vs. 100 ms target.
8. `fig8_safety_envelope.{svg,pdf,png}` — Reduced-order interval reachability tank-level envelope (simulation only).
9. `fig9_stage5_recovery.{svg,pdf,png}` — Stage 5 recovery/fault-injection outcomes & latency (300 trials).

## 6. Important Negative Results, Failures & Limitations

- **Config D latency exceeds 100 ms supervisory budget:** Median combined runtime-gate latency = **`183.43 ms`** (p95 = **`249.59 ms`**) due to spawning an external `opa.exe` CLI subprocess per decision on Windows. A resident OPA server or compiled WASM policy evaluator would be required for sub-100 ms supervisory gating.
- **M3 temporal fallback false alarms persist:** FPR `0.3627` (`610` FP, `2.197` FA/24h) under 2014→2017 regime shift; M1 remains saturated at `0` alerts (`threshold = 33.6152`).
- **Stage 3 corpus ceiling:** Perfect `1.000` F1 on the 60 deterministic fixtures reflects co-authored heuristic patterns — NOT out-of-distribution generalization or live LLM prompt-injection robustness.
- **Stage 2 synthetic donor:** Clean window trigger rates (`86.7%` M2 / `100%` M3 over 168 h windows) illustrate cumulative false-alarm probability over long multi-day windows at a 1% hourly calibration threshold (`1 - 0.99^168 ≈ 81.5%`).
- **Out of scope:** Physical PLC/SCADA/HIL, IEC 61508 safety certification, TPM/HSM/SPIFFE hardware attestation, live LLMs, and IRB human-subject studies.

## 7. Git Delivery

- **Branch:** `experiment-v2-sil-validation`
- **Remote:** `origin` (`https://github.com/soulreaper-30/DigitalTwinResearch.git`)
- **Commit & Push:** Recorded in the final Antigravity session message (verified after `git push`).

## 8. One-Command Reproduction (Windows PowerShell)

```powershell
.\.venv\Scripts\python.exe -m dtsec.cli run-all --config configs/experiment_v2.yaml
```
