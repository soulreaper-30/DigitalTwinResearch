# Experiment V2 — Trustworthy Industrial Digital Twins (Offline SIL Evaluation)

- **V2 Run ID:** `RUN-V2-20270101T134750`
- **V1 Comparator Run ID:** `RUN-PIPE-20270101T122713` (preserved read-only under `artifacts/baseline_20270101/final_end_to_end_run/`)
- **Generated (UTC):** 2027-01-01T13:48:18.228182+00:00
- **Environment:** Windows-10-10.0.26300-SP0 | Python `3.11.9` | Git commit `0004b07`
- **OPA binary:** `Version: 1.23.3` | **Config SHA-256:** `3a9b63f49d9a6f934de3f4f40d96ae17d5320c5d57e35001ddda34fd451c7081`
- **Frozen V2 model bundle SHA-256:** `13f4183b899703566cc0eca26c8a48bdf77eeada30d1fd446d1373f2c817cc4f`

## Mandatory Claim Boundaries & Evidence Classification

Every table below explicitly labels its evidence class: **(1) Real public benchmark (BATADAL)**, **(2) Actual C-Town hydraulic topology**, **(3) Synthetic telemetry/cyber fixtures**, or **(4) Software policy/recovery fixtures**. Denominators are never pooled.

- **No physical PLC/SCADA or HIL:** Offline CPU-first simulation with a virtual-only actuator.
- **Deterministic scripted agents (not LLMs):** Stage 3 tests signed provenance, role isolation, and untrusted-text separation—NOT probabilistic LLM prompt-injection ASR.
- **Simulated approvals (not a human study):** Distinct Ed25519 keys model multi-person authorization; no human-subject IRB evaluation is claimed.
- **Reduced-order software safety monitor (not certified RTA):** Interval reachability checks declared synthetic/model tank bounds; NOT IEC 61508 certification.
- **Ephemeral Ed25519 test keys (not TPM/HSM):** Demonstrates local cryptographic verification without claiming hardware root of trust.
- **H1–H4 status:** V2 provides offline SIL engineering evidence only; confirmatory HIL, operator study, and plant deployment remain future work.

## Stage 1 — Dynamic Asset & Trust-Boundary Discovery *(Actual C-Town + Synthetic Fixtures)*

- **Immutable physical C-Town graph:** 411 assets, 444 edges, 43/43 exact SCADA tag mappings (SHA-256: `47f07aa0923036723c4fc627e45a3c130f3e0eb77c58cc8f24e946338b35e3d2`, unchanged verified=`True`).
- **Synthetic change-event suite:** 180 episodes (30/condition, seed=`20270111`, common C-Town template variations). Base cyber attack-path count: `5` (structural traceability, not executed attacks).
- **Metrics:** Precision=`1.0000`, Recall=`1.0000`, F1=`1.0000`, missed=`0`, false alarms=`0`, median latency=`3.253 ms`, p95=`4.627 ms`.

## Stage 2 — Drift-Aware Detection & M2 Occlusion Attribution

### Data Split Protocol (Chronological Non-Overlapping Training 1)
- **Fit:** 5256 rows (`2014-01-06 00:00:00` to `2014-08-12 23:00:00`)
- **Threshold calibration:** 1752 rows (`2014-08-13 00:00:00` to `2014-10-24 23:00:00`)
- **Reserved normal-only synthetic donor:** 1753 rows (`2014-10-25 00:00:00` to `2015-01-06 00:00:00`)
- **Held-out test:** 2089 rows (schedule-derived labels attached strictly post-scoring; `BATADAL_dataset04` `-999` treated as unlabelled, never normal).

### 2A. Real BATADAL Held-Out Benchmark *(default calibration quantile 0.99)*

| Detector | Threshold | Precision | Recall | F1 | FPR | FA/24h | PR-AUC | Events | TP/FP/FN/TN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `M1_robust_median_mad` | 33.6152 | NA | 0.0000 | NA | 0.0000 | 0.000 | 0.2076 | 0/7 | 0/0/407/1682 |
| `M2_isolation_forest_seed42` | 0.1051 | 0.2857 | 0.0197 | 0.0368 | 0.0119 | 0.271 | 0.2441 | 4/7 | 8/20/399/1662 |
| `M2_isolation_forest_seed43` | 0.1065 | 0.3438 | 0.0270 | 0.0501 | 0.0125 | 0.271 | 0.2374 | 6/7 | 11/21/396/1661 |
| `M2_isolation_forest_seed44` | 0.1015 | 0.3243 | 0.0295 | 0.0541 | 0.0149 | 0.342 | 0.2439 | 5/7 | 12/25/395/1657 |
| `M2_isolation_forest_seed45` | 0.1039 | 0.4000 | 0.0344 | 0.0633 | 0.0125 | 0.300 | 0.2418 | 6/7 | 14/21/393/1661 |
| `M2_isolation_forest_seed46` | 0.1007 | 0.3182 | 0.0344 | 0.0621 | 0.0178 | 0.400 | 0.2386 | 7/7 | 14/30/393/1652 |
| `M3_temporal_ridge_residual_FALLBACK` | 3.3730 | 0.2849 | 0.5971 | 0.3857 | 0.3627 | 2.197 | 0.4965 | 7/7 | 243/610/164/1072 |

- **M2 seed-42 occlusion attribution:** `28/28` flagged alerts attributed via leave-one-feature-out median occlusion (NOT SHAP or causal inference).
- **Advisory drift alert count on real test vs. fit (PSI >= 0.25):** `4/43` features flagged for human review (autonomous online learning = `False`).
- **Honest negative finding (M3 fallback):** As in V1 (FPR `0.3763`, `633` FP, `2.183` FA/24h), the statistical multi-lag Ridge fallback exhibits a high false-alarm burden under 2014→2017 regime shift; it is **not** a physics-informed residual.

### 2B. Synthetic Telemetry Stress & Drift Suite *(300 donor episodes; NOT BATADAL)*

| Condition | n | Mean PSI | Mean KS | Drift Alert % | M2 Trigger % (95% CI) | M3 Trigger % (95% CI) |
|---|---:|---:|---:|---:|---:|---:|
| `attack_coordinated` | 30 | 0.076 | 0.079 | 3.3% | 80.0% [0.63, 0.91] | 100.0% [0.89, 1.00] |
| `attack_fdi` | 30 | 0.841 | 0.500 | 73.3% | 63.3% [0.46, 0.78] | 96.7% [0.83, 0.99] |
| `attack_replay` | 30 | 0.157 | 0.103 | 30.0% | 56.7% [0.39, 0.73] | 100.0% [0.89, 1.00] |
| `attack_scaling` | 30 | 0.807 | 0.458 | 76.7% | 46.7% [0.30, 0.64] | 100.0% [0.89, 1.00] |
| `attack_stuck_at` | 30 | 0.737 | 0.283 | 63.3% | 40.0% [0.25, 0.58] | 100.0% [0.89, 1.00] |
| `benign_noise` | 30 | 0.137 | 0.316 | 16.7% | 63.3% [0.46, 0.78] | 100.0% [0.89, 1.00] |
| `benign_offset` | 30 | 0.795 | 0.458 | 50.0% | 76.7% [0.59, 0.88] | 100.0% [0.89, 1.00] |
| `benign_regime_shift` | 30 | 0.117 | 0.078 | 10.0% | 76.7% [0.59, 0.88] | 100.0% [0.89, 1.00] |
| `benign_slow_drift` | 30 | 0.496 | 0.412 | 40.0% | 70.0% [0.52, 0.83] | 100.0% [0.89, 1.00] |
| `clean` | 30 | 0.035 | 0.043 | 0.0% | 86.7% [0.70, 0.95] | 100.0% [0.89, 1.00] |

## Stage 3 — Signed Evidence & Adversarial Text Investigation *(Deterministic Scripted SIL)*

- **Ed25519 signature/identity/replay/schema checks:** `12/12` passed (tamper rejection=1.0000, replay rejection=1.0000).
- **60-item adversarial/benign untrusted-text corpus:** TP=35, FP=0, FN=0, TN=25 | Precision=`1.0000`, Recall=`1.0000`, F1=`1.0000`, Benign-note FPR=`0.0000`.
- **Unauthorized capability expansions:** `0` (read-only boundary AST-verified; NOT LLM ASR).

## Stage 4 — Zero-Trust Runtime Enforcement *(Separate Historical vs. Synthetic Tables)*

### 4A. Historical BATADAL Authorization *(preserved fail-closed)*
- Processed `913` historical V1 proposals → Allowed: **`0`**, Denied: **`913`** (fail-closed preserved=`True`).

### 4B. Synthetic Runtime Gate Ablation (A/B/C/D, 14 Zero-Trust Fixtures)

| Config | Legit Acc. | Unauth Acc. | Tamper Acc. | Replay Acc. | Safety Viol. Acc. | Med. Combined (ms) | p95 Combined (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `A_direct_harness` | 4/4 | 4/4 | 2/2 | 1/1 | 1/1 | 0.01 | 0.04 |
| `B_opa_identity_action` | 4/4 | 2/4 | 2/2 | 1/1 | 1/1 | 46.02 | 49.54 |
| `C_opa_v1_full_gate` | 4/4 | 2/4 | 2/2 | 1/1 | 1/1 | 44.73 | 48.28 |
| `D_zero_trust_v2_full` | 4/4 | 0/4 | 0/2 | 0/1 | 0/1 | 183.43 | 249.59 |

- **Safety-envelope monitor suite:** `10/10` passed (software interval reachability only; supervisory target `<100.0 ms` compared against measured Config D median/p95 above).
- **SQLite transaction fault checks:** `{'inject_before_commit': {'executed': False, 'state': 'RECOVERY_REQUIRED'}, 'inject_during_apply': {'executed': False, 'state': 'RECOVERY_REQUIRED'}, 'same_req_different_digest': {'executed': False, 'state': 'FAILED', 'reason': 'REJECTED_REQUEST_ID_DIGEST_MISMATCH'}}`
- **OPA test suite (`policies/`, V1 + V2):** exit code `0`.

## Stage 5 — Signed Snapshots, Audit Chain & Atomic Recovery *(Synthetic Local Simulation)*

- **Hash-chained audit log tamper tests:** `5/5` passed.
- **Recovery & fault-injection trials (300 total, 30/condition):**

| Condition | Trials | Restored | Fail-Closed | Rolled Back | Recovery Req. | State Mutated | Audit Valid | Med. (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `bad_manifest_signature` | 30 | 0 | 30 | 0 | 0 | 0 | 30 | 11.76 |
| `extra_unexpected_file` | 30 | 0 | 30 | 0 | 0 | 0 | 30 | 11.32 |
| `fault_after_prepare` | 30 | 0 | 0 | 30 | 0 | 0 | 30 | 12.14 |
| `fault_before_commit` | 30 | 0 | 0 | 0 | 30 | 30 | 30 | 12.71 |
| `fault_before_prepare` | 30 | 0 | 30 | 0 | 0 | 0 | 30 | 0.05 |
| `fault_during_apply` | 30 | 0 | 0 | 30 | 0 | 0 | 30 | 12.22 |
| `hash_mismatch_file` | 30 | 0 | 30 | 0 | 0 | 0 | 30 | 13.48 |
| `missing_manifest` | 30 | 0 | 30 | 0 | 0 | 0 | 30 | 0.12 |
| `path_traversal_manifest` | 30 | 0 | 30 | 0 | 0 | 0 | 30 | 12.44 |
| `valid_signed_restore` | 30 | 30 | 0 | 0 | 0 | 30 | 30 | 12.74 |

## End-to-End V2 Synthetic Scenarios

| Scenario | Stages | Outcome | Summary |
|---|---|---|---|
| `V2-S0` | `1-5` | `PASS` | Benign baseline across immutable C-Town, signed agents, Gate D allow, and valid store |
| `V2-S1` | `1-2` | `PASS` | Dynamic overlay diff (150/150) & advisory PSI drift alert (4/43 real features) |
| `V2-S2` | `2-3` | `PASS` | M2 seed-42 occlusion attribution populated (28/28) |
| `V2-S3` | `3` | `PASS` | Ed25519 tamper/replay rejected; corpus F1=1.000; cap_expansions=0 |
| `V2-S4` | `4` | `PASS` | Config D blocked all tamper, replay, unauth, and safety-envelope violations |
| `V2-S5` | `4` | `PASS` | Historical BATADAL proposals remain fail-closed (913/913) |
| `V2-S6` | `4` | `PASS` | SQLite atomic rollback on injected failure & digest-mismatch rejection |
| `V2-S7` | `5` | `PASS` | Signed snapshots, VirtualStateStore mutation & hash-chain tamper tests (5/5) |

## Publication Figures (`artifacts/experiment_v2/figures/`)

- **`fig1_architecture`** (SVG / PDF / 300-DPI PNG): Five-stage offline SIL architecture showing implemented V2 trust boundaries (TB2–TB4) versus out-of-scope HIL, TPM/HSM, live LLM, and human-subject validation.
- **`fig2_ctown_overlay`** (SVG / PDF / 300-DPI PNG): Immutable C-Town physical hydraulic topology (a; 411 assets, 444 edges) separated from the synthetic cyber/trust-boundary overlay (b).
- **`fig3_batadal_detection`** (SVG / PDF / 300-DPI PNG): Real BATADAL held-out test threshold sensitivity using strictly normal-only calibration quantiles (0.95–0.995). Exposes M3 fallback's high false-alarm rate.
- **`fig4_drift_stress`** (SVG / PDF / 300-DPI PNG): Synthetic telemetry-level perturbations (30 episodes per condition from reserved Training 1 donor): detector trigger rates and advisory PSI drift scores.
- **`fig5_m2_attribution`** (SVG / PDF / 300-DPI PNG): Top rank-1 leave-one-feature-out median occlusion features for M2 seed-42 flagged BATADAL test alerts mapped to verified C-Town assets (not SHAP or causal proof).
- **`fig6_stage3_adversarial`** (SVG / PDF / 300-DPI PNG): Synthetic Stage 3 verification: Ed25519 signature/identity/replay checks (a) and deterministic heuristic flagging on 60 adversarial/benign text fixtures (b). Not LLM ASR.
- **`fig7_stage4_ablation`** (SVG / PDF / 300-DPI PNG): Synthetic Stage 4 ablation comparing A (direct harness), B (OPA ID/action), C (V1 OPA gate), and D (V2 zero-trust gate with Ed25519, distinct approvals, SQLite replay protection, and safety-envelope monitor).
- **`fig8_safety_envelope`** (SVG / PDF / 300-DPI PNG): Software-simulated finite-horizon reachable tank-level intervals against declared operational bounds (0.20–6.00 m). Not certified IEC 61508 RTA.
- **`fig9_stage5_recovery`** (SVG / PDF / 300-DPI PNG): Outcome distribution (a) and latency (b) across 300 controlled Stage 5 trials (30 per condition) testing Ed25519 manifests, safe paths, and atomic fault injection into VirtualStateStore.

## Reproducibility Command (Windows PowerShell)

```powershell
.\.venv\Scripts\python.exe -m dtsec.cli run-all --config configs/experiment_v2.yaml
```

## Source Data Hashes

- `train1_sha256`: `8ca6cb851242254d2605b5a53ba3ba5009e2213a545d65396615f1ce0b426e1b`
- `test_csv_sha256`: `184dfc1581df52193b2acb79164f7ce094f2bb00b1bc2e3c2e70050095065fa5`
- `test_schedule_sha256`: `1b070dae9076e9dbead06eaf74799ec29f60b1ebe2c9e78374b61c55064efab3`
