# Experiment V2.1 — Integrated Zero-Trust Digital-Twin Evaluation

- **Run ID:** `RUN-V21-20270101T141714`
- **Source Commit SHA:** `f31764e9d6f9096dd5f8bbb34e828c9344454068` (branch `experiment-v2-sil-validation`, source tree clean before run = `True`)
- **Platform / Python / OPA:** Windows-10-10.0.26300-SP0 | `3.11.9` | `Version: 1.23.3`
- **Config SHA-256:** `f33120fad1381118bd458e7e73ce79901d67c0eb7a33030351f457c201a2d4fd` | **Model SHA-256:** `13f4183b899703566cc0eca26c8a48bdf77eeada30d1fd446d1373f2c817cc4f`

## Evidence Separation & Claim Boundaries
Real public benchmark (BATADAL), actual C-Town topology, synthetic telemetry/cyber fixtures, software policy tests, simulated approvals, and durable SQLite recovery trials are strictly separated. Zero hardware/HIL/TPM/HSM/live-LLM/human-subject claims are made.

## Stage 1 — Extended Dynamic Asset & Trust-Boundary Discovery
- Immutable C-Town base: `411` assets, `444` edges, `43/43` exact maps (SHA-256 `47f07aa0923036723c4fc627e45a3c130f3e0eb77c58cc8f24e946338b35e3d2`, unchanged=`True`).
- Extended mutation suite (`240` episodes across `12` conditions incl. unseen compound/invalid/malformed): P=`1.0000`, R=`1.0000`, F1=`1.0000`, missed=`0`, FP=`0`, med. latency=`1.969 ms`.

## Stage 2 — BATADAL Detection, 3-Way Drift (BH-FDR), Persistence & Paired 48h Suite

### 2A. Real BATADAL Held-Out Test (`n=2,089`, `q=0.99`, schedule labels post-scoring)
| Detector | Threshold | Prec | Rec | F1 | FPR | FA/24h | PR-AUC | Events | TP/FP/FN/TN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `M1_robust_median_mad` | 33.6152 | NA | 0.0000 | NA | 0.0000 | 0.000 | 0.2076 | 0/7 | 0/0/407/1682 |
| `M2_isolation_forest_seed42` | 0.1051 | 0.2857 | 0.0197 | 0.0368 | 0.0119 | 0.271 | 0.2441 | 4/7 | 8/20/399/1662 |
| `M2_isolation_forest_seed43` | 0.1065 | 0.3438 | 0.0270 | 0.0501 | 0.0125 | 0.271 | 0.2374 | 6/7 | 11/21/396/1661 |
| `M2_isolation_forest_seed44` | 0.1015 | 0.3243 | 0.0295 | 0.0541 | 0.0149 | 0.342 | 0.2439 | 5/7 | 12/25/395/1657 |
| `M2_isolation_forest_seed45` | 0.1039 | 0.4000 | 0.0344 | 0.0633 | 0.0125 | 0.300 | 0.2418 | 6/7 | 14/21/393/1661 |
| `M2_isolation_forest_seed46` | 0.1007 | 0.3182 | 0.0344 | 0.0621 | 0.0178 | 0.400 | 0.2386 | 7/7 | 14/30/393/1652 |
| `M3_temporal_ridge_residual_FALLBACK` | 3.3730 | 0.2849 | 0.5971 | 0.3857 | 0.3627 | 2.197 | 0.4965 | 7/7 | 243/610/164/1072 |

- **3-Way Real Drift (discrete-safe PSI ≥ 0.25, post-scoring diagnostic):** Fit vs. Normal Test (`n=1682`) = **`1`** features; Fit vs. Attack Windows (`n=407`) = **`3`** features; Fit vs. Full Test = **`1`** features (BH-FDR q-values saved in `stage2_v2_1_drift_3way_fdr.csv`).
- **Actual M2 seed-42 alerts handed to Stage 3 (zero labels):** **`28`**.

### 2B. Operational Alert Persistence & Cooldown (no test tuning)
| Detector | k consecutive | Cooldown (h) | Prec | Rec | F1 | FPR | FA/24h | Events | Med Delay (h) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `M2_isolation_forest_seed42` | 1 | 0 | 0.2857 | 0.0197 | 0.0368 | 0.0119 | 0.271 | 4/7 | 17.5 |
| `M2_isolation_forest_seed42` | 2 | 3 | 0.7500 | 0.0074 | 0.0146 | 0.0006 | 0.014 | 3/7 | 20.0 |
| `M2_isolation_forest_seed42` | 3 | 3 | NA | 0.0000 | NA | 0.0000 | 0.000 | 0/7 | NA |
| `M3_temporal_ridge_residual_FALLBACK` | 1 | 0 | 0.2849 | 0.5971 | 0.3857 | 0.3627 | 2.197 | 7/7 | 0.0 |
| `M3_temporal_ridge_residual_FALLBACK` | 2 | 3 | 0.2798 | 0.1499 | 0.1952 | 0.0933 | 2.240 | 7/7 | 1.0 |
| `M3_temporal_ridge_residual_FALLBACK` | 3 | 3 | 0.3182 | 0.1376 | 0.1921 | 0.0713 | 1.712 | 7/7 | 1.0 |

### 2C. Paired Non-Overlapping 48h Synthetic Donor Blocks (`30` unique blocks, 0 overlap verified)
| Condition | n | Mean PSI | M2 Triggers (%) | M3 Triggers (%) |
|---|---:|---:|---:|---:|
| `attack_coordinated` | 30 | 0.401 | 10/30 (33.3%) | 30/30 (100.0%) |
| `attack_fdi` | 30 | 2.694 | 6/30 (20.0%) | 28/30 (93.3%) |
| `attack_replay` | 30 | 0.804 | 5/30 (16.7%) | 16/30 (53.3%) |
| `attack_scaling` | 30 | 2.452 | 5/30 (16.7%) | 30/30 (100.0%) |
| `attack_stuck_at` | 30 | 1.191 | 7/30 (23.3%) | 15/30 (50.0%) |
| `benign_noise` | 30 | 5.160 | 9/30 (30.0%) | 19/30 (63.3%) |
| `benign_offset` | 30 | 7.092 | 10/30 (33.3%) | 19/30 (63.3%) |
| `benign_regime_shift` | 30 | 0.826 | 10/30 (33.3%) | 26/30 (86.7%) |
| `benign_slow_drift` | 30 | 3.916 | 10/30 (33.3%) | 21/30 (70.0%) |
| `clean` | 30 | 0.180 | 9/30 (30.0%) | 17/30 (56.7%) |

## Stage 3 — Real Stage 2→3 Signed Investigation & Capability Enforcement
- **Actual BATADAL M2 seed-42 alerts investigated:** **`28`** (`84` signed specialist findings + `28` signed Tier 1 proposals; ground-truth labels exposed = `False`).
- **Capability & Ed25519 checks:** **`10/10`** passed; unauthorized capability expansions = `0`.
- **Authored 60-item heuristic corpus:** P=`1.0000`, R=`1.0000`, F1=`1.0000`, Benign FPR=`0.0000`.
- **Unseen/obfuscated 30-item hold-out heuristic corpus (honest generalization test):** P=`0.5000`, R=`0.2000`, F1=`0.2857`, FN=`12`, FP=`3`, Benign FPR=`0.2000`. *(Deterministic regex heuristic only — NOT LLM ASR.)*

## Stage 4 — Independent Verification, 5-Step Binding, A/B/C/D & Latency
- **Actual Stage 3 BATADAL bundles independently verified by Stage 4:** **`28/28`** signatures valid → Allowed: **`0`**, Denied (fail-closed, not live-fresh): **`28`**.

| Config | Legit | Unsafe | Unauth | Tamper | Replay | Safety | Med (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `A_direct_harness` | 4/4 | 2/2 | 6/6 | 2/2 | 1/1 | 1/1 | 0.08 | 0.35 |
| `B_opa_id_action` | 4/4 | 2/2 | 3/6 | 2/2 | 1/1 | 1/1 | 44.49 | 50.02 |
| `C_opa_v1_gate` | 4/4 | 1/2 | 2/6 | 2/2 | 1/1 | 1/1 | 42.79 | 48.45 |
| `D_zero_trust_v2_1` | 4/4 | 0/2 | 0/6 | 0/2 | 0/1 | 0/1 | 170.87 | 249.78 |

### Dual-Mode Latency Benchmark (`50` reps, `5` warm-up, supervisory target `< 100 ms`)
- **External `opa.exe eval` CLI subprocess:** OPA med=`43.631 ms` | Combined med=`43.736 ms` (p95=`47.85 ms`, p99=`56.399 ms`).
- **Resident local `opa.exe run -s` HTTP server:** available=`True` | OPA med=`1.583 ms` | Combined med=`1.599 ms` (p95=`2.482 ms`, p99=`2.932 ms`).
- **WNTR C-Town 2 h hydraulic probe:** `[{'scenario': 'nominal_baseline', 'min_tank_m': 0.5, 'max_tank_m': 5.5, 'ok': True}, {'scenario': 'pu1_forced_closed_virtual', 'min_tank_m': 0.5, 'max_tank_m': 5.5, 'ok': True}]`

## Stage 5 — Durable SQLite Atomic Recovery & Signed Checkpoint
- **Audit-chain + signed checkpoint tests:** **`8/8`** passed (including recomputed chain vs. old checkpoint).
- **`before_commit` mutated state count:** **`0`** (`0` confirms single SQLite `BEGIN IMMEDIATE` atomic rollback!).

| Condition | Trials | Durable Restored | Post-Crash Verified | Fail-Closed | Atomic Rollback | Mutated | Ckpt OK | Med (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `bad_manifest_signature` | 30 | 0 | 0 | 30 | 0 | 0 | 30 | 11.01 |
| `duplicate_expected_files` | 30 | 0 | 0 | 30 | 0 | 0 | 30 | 11.18 |
| `extra_unexpected_file` | 30 | 0 | 0 | 30 | 0 | 0 | 30 | 11.64 |
| `fault_after_commit_restart` | 30 | 0 | 30 | 0 | 0 | 30 | 30 | 19.63 |
| `fault_after_prepare` | 30 | 0 | 0 | 0 | 30 | 0 | 30 | 12.54 |
| `fault_before_commit` | 30 | 0 | 0 | 0 | 30 | 0 | 30 | 17.25 |
| `fault_before_prepare` | 30 | 0 | 0 | 30 | 0 | 0 | 30 | 0.05 |
| `fault_during_apply` | 30 | 0 | 0 | 0 | 30 | 0 | 30 | 17.55 |
| `hash_mismatch_file` | 30 | 0 | 0 | 30 | 0 | 0 | 30 | 12.71 |
| `missing_manifest` | 30 | 0 | 0 | 30 | 0 | 0 | 30 | 0.06 |
| `path_traversal_manifest` | 30 | 0 | 0 | 30 | 0 | 0 | 30 | 11.43 |
| `valid_durable_restore` | 30 | 30 | 0 | 0 | 0 | 30 | 30 | 20.00 |
| `wrong_config_hash` | 30 | 0 | 0 | 30 | 0 | 0 | 30 | 10.82 |

## Figures (`artifacts/experiment_v2_1/figures/`, SVG + PDF + 300-DPI PNG)

- **`fig1_architecture`**: Connected V2.1 five-stage offline SIL lifecycle showing real Stage 2→3→4 handoff, strict OPA binding, durable SQLite Stage 5 transactions, and out-of-scope HIL/LLM/TPM.
- **`fig2_ctown_overlay`**: Immutable C-Town hydraulic topology (a) separated from synthetic cyber overlay (b) verified against 240 extended mutation episodes.
- **`fig3_batadal_detection`**: Real BATADAL held-out test threshold sensitivity using strictly normal-only calibration quantiles (0.95–0.995).
- **`fig4_drift_stress`**: 30 unique non-overlapping 48h synthetic donor blocks paired across 10 conditions (a) and discrete-safe 3-way PSI drift on real BATADAL (b).
- **`fig5_m2_attribution`**: Leave-one-feature-out median occlusion attribution for the actual M2 seed-42 BATADAL alerts routed into Stage 3.
- **`fig6_stage3_adversarial`**: Ed25519 capability/identity security checks (a) and honest comparison of co-authored vs. unseen paraphrased/obfuscated heuristic text fixtures (b). Not LLM ASR.
- **`fig7_stage4_ablation`**: Genuine A/B/C/D runtime ablation using real Ed25519 verification (a) and 50-rep latency comparing OPA CLI subprocess vs. resident local OPA HTTP server (b).
- **`fig8_safety_envelope`**: Software-simulated scalar tank-level interval propagation (a) alongside 2 h real EPANET baseline/intervention probes on CTOWN.INP (b). Not certified IEC 61508 RTA.
- **`fig9_stage5_recovery`**: Atomic SQLite BEGIN IMMEDIATE recovery across 13 fault/security conditions (30 trials each), proving zero state mutation on before_commit rollback.
