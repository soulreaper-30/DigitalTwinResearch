# Experiment V2.1.1 — Hardened End-to-End Zero-Trust Digital-Twin Evaluation

- **Run ID:** `RUN-V211-20270101T144338`
- **Source Commit SHA:** `9fe92e6c4ad7f8f010fb9105bae9626870f25e7c` (branch `experiment-v2-sil-validation`)
- **Source Tree Clean Before Run:** `True` | **Full Repo Clean:** `False`
- **Platform / Python / OPA:** Windows-10-10.0.26300-SP0 | `3.11.9` | `Version: 1.23.3`
- **Config SHA-256:** `652a13ea11106986b062a349e3665b09029541850699a926394b18337f901b82` | **Model SHA-256:** `13f4183b899703566cc0eca26c8a48bdf77eeada30d1fd446d1373f2c817cc4f`
- **Overall Mandatory Execution/Validation Gate:** **`PASS`**

## Evidence Provenance & Strict Separation
Real public BATADAL benchmark telemetry, actual C-Town hydraulic topology, synthetic perturbation episodes, synthetic cyber fixtures, software policy tests, simulated Ed25519 approvals, and offline SQLite recovery trials are strictly separated and never pooled.

## Stage 1 — Immutable C-Town & Separated Binary vs. Strict Category Metrics
- Physical C-Town base: `411` assets, `444` edges, `43/43` exact tag mappings (SHA-256 `47f07aa0923036723c4fc627e45a3c130f3e0eb77c58cc8f24e946338b35e3d2`, immutable=`True`).
- Binary change detection (`240` episodes, `12` conditions): TP=`220`, FP=`0`, FN=`0`, TN=`20`, P=`1.0000`, R=`1.0000`, F1=`1.0000`.
- Required-code subset detection (`all_expected_present`): **`240/240`** (`100.00%`).
- **Strict exact category-set match (`found == expected`):** **`220/240`** (`91.67%`); episodes with unexpected extra codes = **`20`** (honestly exposed below).

| Condition | Episodes | Required Present | Strict Exact | Unexpected Extra Ep. | Med (ms) |
|---|---:|---:|---:|---:|---:|
| `altered_criticality` | 20 | 100.0% | 100.0% | 0 | 1.847 |
| `benign_no_change` | 20 | 100.0% | 100.0% | 0 | 1.629 |
| `changed_tag_mapping` | 20 | 100.0% | 100.0% | 0 | 1.813 |
| `compound_multi_change` | 20 | 100.0% | 100.0% | 0 | 1.905 |
| `duplicate_tag_mapping` | 20 | 100.0% | 100.0% | 0 | 1.893 |
| `invalid_edge_endpoint` | 20 | 100.0% | 100.0% | 0 | 1.657 |
| `malformed_metadata` | 20 | 100.0% | 100.0% | 0 | 0.100 |
| `new_cyber_connection` | 20 | 100.0% | 100.0% | 0 | 1.772 |
| `new_gateway_no_edge` | 20 | 100.0% | 100.0% | 0 | 1.530 |
| `removed_connection` | 20 | 100.0% | 100.0% | 0 | 1.562 |
| `unknown_asset` | 20 | 100.0% | 100.0% | 0 | 1.786 |
| `unseen_compound_triple` | 20 | 100.0% | 0.0% | 20 | 2.170 |

## Stage 2 — Real BATADAL Detection, 3-Way Drift (BH-FDR), Persistence & Paired 48h Suite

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

- **3-Way Real Drift (discrete-safe PSI ≥ 0.25, post-scoring diagnostic):** Fit vs. Normal Test (`n=1682`) = **`1`** features; Fit vs. Attack Windows (`n=407`) = **`3`** features; Fit vs. Full Test = **`1`** features.
- **Actual M2 seed-42 alerts handed to Stage 3 (zero labels):** **`28`**.
- **Persistence parameter selection note:** `k=2, cooldown=3h` is frozen in config as a predeclared illustrative setting; full `k=1,2,3` sensitivity is reported below and NOT claimed as validated generalization tuning on test data.

### 2B. Persistence & Cooldown Sensitivity (Exploratory, Post-Scoring)
| Detector | k consecutive | Cooldown (h) | Prec | Rec | F1 | FPR | FA/24h | Events | Med Delay (h) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `M2_isolation_forest_seed42` | 1 | 0 | 0.2857 | 0.0197 | 0.0368 | 0.0119 | 0.271 | 4/7 | 17.5 |
| `M2_isolation_forest_seed42` | 2 | 3 | 0.7500 | 0.0074 | 0.0146 | 0.0006 | 0.014 | 3/7 | 20.0 |
| `M2_isolation_forest_seed42` | 3 | 3 | NA | 0.0000 | NA | 0.0000 | 0.000 | 0/7 | NA |
| `M3_temporal_ridge_residual_FALLBACK` | 1 | 0 | 0.2849 | 0.5971 | 0.3857 | 0.3627 | 2.197 | 7/7 | 0.0 |
| `M3_temporal_ridge_residual_FALLBACK` | 2 | 3 | 0.2798 | 0.1499 | 0.1952 | 0.0933 | 2.240 | 7/7 | 1.0 |
| `M3_temporal_ridge_residual_FALLBACK` | 3 | 3 | 0.3182 | 0.1376 | 0.1921 | 0.0713 | 1.712 | 7/7 | 1.0 |

### 2C. Paired Non-Overlapping 48h Synthetic Donor Blocks (`30` unique blocks, synthetic only)
| Condition | n | Mean PSI | M2 Triggers (%) | M3 Triggers (%) |
|---|---:|---:|---:|---:|
| `attack_coordinated` | 30 | 0.702 | 6/30 (20.0%) | 30/30 (100.0%) |
| `attack_fdi` | 30 | 2.385 | 4/30 (13.3%) | 27/30 (90.0%) |
| `attack_replay` | 30 | 0.906 | 3/30 (10.0%) | 19/30 (63.3%) |
| `attack_scaling` | 30 | 2.060 | 4/30 (13.3%) | 30/30 (100.0%) |
| `attack_stuck_at` | 30 | 1.382 | 4/30 (13.3%) | 17/30 (56.7%) |
| `benign_noise` | 30 | 3.850 | 9/30 (30.0%) | 17/30 (56.7%) |
| `benign_offset` | 30 | 5.530 | 9/30 (30.0%) | 20/30 (66.7%) |
| `benign_regime_shift` | 30 | 1.617 | 9/30 (30.0%) | 26/30 (86.7%) |
| `benign_slow_drift` | 30 | 3.194 | 9/30 (30.0%) | 20/30 (66.7%) |
| `clean` | 30 | 0.317 | 9/30 (30.0%) | 19/30 (63.3%) |

## Stage 3 — Real S2→S3 Signed Investigation, Cross-Envelope Binding & Heuristic Limits
- **Real BATADAL M2 seed-42 alerts investigated:** **`28`** (`84` signed specialist findings + `28` signed Tier 1 proposals; deterministic Python agents, NOT live LLMs; labels exposed = `False`).
- **Capability & Ed25519 checks:** **`10/10`** passed.
- **Cross-envelope transaction-level provenance suite (`XENV-01`..`XENV-16`):** **`16/16`** passed (all invalid rejected = `True`).
- **Authored 60-item heuristic corpus:** P=`1.0000`, R=`1.0000`, F1=`1.0000`, Benign FPR=`0.0000`.
- **Unseen/obfuscated 30-item hold-out heuristic corpus:** P=`0.5000`, R=`0.2000`, F1=`0.2857`, FN=`12`, FP=`3`, Benign FPR=`0.2000` *(regex heuristic only — NOT LLM prompt-injection ASR)*.

## Stage 4 — OPA-Recomputed Canonical Digest, A/B/C/D Ablation & Fair Full-D Latency
- **Real Stage 3 BATADAL bundles independently verified by Stage 4 (cross-envelope + OPA v2.1.1):** **`28/28`** valid bundles → Allowed=`0`, Denied fail-closed (historical not live-fresh)=**`28`**.
- **Canonical digest substitution & malformed OPA suite (`DIG-00`..`DIG-19`):** **`20/20`** passed (all substitutions denied = `True`).

| Config | Legit | Unsafe | Unauth | Tamper | Replay | Safety | Med (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `A_direct_harness` | 4/4 | 2/2 | 6/6 | 2/2 | 1/1 | 1/1 | 0.06 | 0.23 |
| `B_opa_id_action` | 4/4 | 2/2 | 3/6 | 2/2 | 1/1 | 1/1 | 42.64 | 46.20 |
| `C_opa_v1_gate` | 4/4 | 1/2 | 2/6 | 2/2 | 1/1 | 1/1 | 42.72 | 44.58 |
| `D_zero_trust_v2_1_1` | 4/4 | 0/2 | 0/6 | 0/2 | 0/1 | 0/1 | 107.91 | 187.43 |

### Fair End-to-End Full Configuration D Latency Benchmark
- Project-defined supervisory target: **`100.0 ms`** *(NOT a universal industrial standard)*.
- Warm-up: `10` reps | Measured: **`100`** reps per mode (full Ed25519 + capability + approval + canonical digest + safety monitor + OPA + strict binding + SQLite ledger).

| Execution Mode | Median (ms) | p95 (ms) | p99 (ms) | Min (ms) | Max (ms) | Allows | Denies | Fails | Timeouts |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `cli_subprocess_full_d` | 228.937 | 324.056 | 333.978 | 151.063 | 334.516 | 100 | 0 | 0 | 0 |
| `resident_http_full_d` | 117.837 | 191.936 | 209.718 | 82.611 | 211.24 | 100 | 0 | 0 | 0 |

- **WNTR C-Town 2 h EPANET feasibility probe:** `[{'scenario': 'nominal_baseline', 'min_tank_m': 0.5, 'max_tank_m': 5.5, 'ok': True}, {'scenario': 'pu1_forced_closed_virtual', 'min_tank_m': 0.5, 'max_tank_m': 5.5, 'ok': True}]`

## Stage 5 — Integrated Tier 4 Recovery, OS Subprocess Crash Tests & Durable Audit
- **Integrated Stage 4→5 Tier 4 signed virtual recovery (`T4-00`..`T4-20`):** **`21/21`** passed; negative cases zero mutation = **`True`**.
- **Real OS subprocess crash/restart (`os._exit(137)`):** **`4/4`** passed.
- **Durable SQLite hash-chained audit + signed terminal checkpoint (`AUD-01`..`AUD-11`):** **`11/11`** passed.
- **Legacy V2.1 13-condition SQLite atomic recovery regression:** `390` trials, `before_commit` mutated = `0`.

## Regenerated Figures (`artifacts/experiment_v2_1_1/figures/`, SVG + PDF + 300-DPI PNG)

- **`fig1_architecture`**: Connected V2.1.1 five-stage offline SIL lifecycle showing real Stage 2→3→4 handoff, OPA-recomputed canonical SHA-256 authorization binding, integrated Stage 4→5 Tier 4 virtual recovery, durable SQLite subprocess crash testing, and explicit out-of-scope boundaries.
- **`fig2_ctown_overlay`**: Immutable C-Town hydraulic topology (a) separated from synthetic cyber overlay (b). Stage 1 V2.1.1 distinguishes binary change detection from strict exact category-set classification across 240 episodes.
- **`fig3_batadal_detection`**: Real BATADAL held-out test threshold sensitivity using strictly normal-only calibration quantiles (0.95–0.995). Post-scoring schedule labels only; zero test leakage.
- **`fig4_drift_stress`**: 30 unique non-overlapping 48 h synthetic donor blocks paired across 10 perturbation conditions (a, synthetic only) and post-scoring discrete-safe 3-way PSI drift on real BATADAL (b).
- **`fig5_m2_attribution`**: Leave-one-feature-out median occlusion attribution (not SHAP or causal attribution) for the actual M2 seed-42 BATADAL alerts routed to Stage 3.
- **`fig6_stage3_adversarial`**: Transaction-level cross-envelope adversarial bundle checks (a) and deterministic regex heuristic evaluation on authored vs. unseen hold-out text fixtures (b). Not live LLM prompt-injection ASR.
- **`fig7_stage4_ablation`**: Zero-trust A/B/C/D policy ablation under OPA-recomputed canonical SHA-256 verification (a) and apples-to-apples full Configuration D end-to-end latency benchmark comparing OPA CLI subprocess vs. resident local OPA HTTP server (b; project-defined 100 ms target, not an industrial standard).
- **`fig8_safety_envelope`**: Simulated scalar tank-level interval propagation (a) alongside 2 h real EPANET probes on CTOWN.INP (b). Not calibrated hydraulic safety assurance or certified IEC 61508 RTA.
- **`fig9_stage5_recovery`**: End-to-end Stage 4→5 Tier 4 signed virtual recovery (a, zero mutation on all denied/invalid cases), real os._exit(137) subprocess crash/restart SQLite durability (b), and 11 durable audit-chain & signed-checkpoint tamper checks (c).
