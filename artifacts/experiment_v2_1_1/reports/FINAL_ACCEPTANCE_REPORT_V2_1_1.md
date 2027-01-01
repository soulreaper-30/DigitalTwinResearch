# Final Acceptance Report — Experiment V2.1.1 (RUN-V211-20270101T144338)

- **Overall Mandatory Status:** **`PASS`**
- **Source Commit SHA:** `9fe92e6c4ad7f8f010fb9105bae9626870f25e7c`

| ID | Acceptance Condition | Impl | Exec | Validation | Research Performance / Note | Evidence |
|---|---|---|---|---|---|---|
| `V21-01` | V1, V2, and original V2.1 archives preserved | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | All 3 prior artifact dirs intact | `artifacts/` |
| `V21-02` | Canonical authorization digest independently validated in OPA | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | OPA crypto.sha256(json.marshal) 20/20 | `metrics/stage4_v2_1_1_digest_substitution.csv` |
| `V21-03` | Request-field substitution retaining old digest rejected | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | 14/14 field substitutions + 5 malformed denied | `metrics/stage4_v2_1_1_digest_substitution.csv` |
| `V21-04` | Stage 3 envelopes have transaction-level cross-envelope binding | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | 16/16 adversarial bundles passed | `metrics/stage3_v2_1_1_cross_envelope_checks.csv` |
| `V21-05` | Agent capability enforcement remains effective | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | 10/10 capability checks (scripted agents, not LLMs) | `metrics/stage3_v2_1_capability_security_checks.csv` |
| `V21-06` | Historical BATADAL proposals remain fail-closed | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | 28/28 denied fail-closed (not live-fresh) | `metrics/stage4_v2_1_1_real_stage3_authorization.csv` |
| `V21-07` | Valid synthetic Tier 4 approval via real Ed25519 signatures | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | T4-00 & T4-20 restored with distinct signed approvals | `metrics/stage4_to_5_integrated_recovery.csv` |
| `V21-08` | Invalid Tier 4 approvals denied | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | All invalid/missing/duplicate/expired approvals denied | `metrics/stage4_to_5_integrated_recovery.csv` |
| `V21-09` | Actual signed snapshot verification connected to Tier 4 authz | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | Bad sig/tamper/config/inconsistent snapshot denied | `metrics/stage4_to_5_integrated_recovery.csv` |
| `V21-10` | Authorized virtual recovery executes atomically | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | Single SQLite BEGIN IMMEDIATE txn | `metrics/stage4_to_5_integrated_recovery.csv` |
| `V21-11` | Denied requests cause zero plant/twin state mutation | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | Verified via fresh independent subprocess reopen | `metrics/stage4_to_5_integrated_recovery.csv` |
| `V21-12` | Full Config D latency benchmarked fairly (CLI vs HTTP) | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | 100 reps each: CLI med=228.937 ms, HTTP med=117.837 ms (target=100 ms project-defined) | `metrics/stage4_v2_1_1_fair_full_d_latency.json` |
| `V21-13` | Real OS subprocess crash/restart recovery validated | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | 4/4 os._exit(137) crash tests | `metrics/stage5_v2_1_1_subprocess_crash_tests.csv` |
| `V21-14` | Durable SQLite audit persistence & checkpoint validated | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | 11/11 tamper/checkpoint checks | `metrics/stage5_v2_1_1_durable_audit_checks.csv` |
| `V21-15` | Stage 1 binary & strict exact category metrics separated | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | Binary F1=1.000 vs strict exact=91.7% (extra codes exposed) | `metrics/stage1_v2_1_1_summary.json` |
| `V21-16` | Stage 2 detector leakage controls & negative findings preserved | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | M1=0 alerts, M2 low recall, M3 high FPR preserved honestly | `metrics/stage2_v2_1_batadal_test_metrics.csv` |
| `V21-17` | Stage 2 persistence parameter selection disclosed without test tuning | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | k=2 predeclared; k=1,2,3 reported as sensitivity | `metrics/stage2_v2_1_persistence_evaluation.csv` |
| `V21-18` | 3-way drift & discrete-safe PSI preserved | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | norm=1, att=3, full=1 | `metrics/stage2_v2_1_drift_3way_fdr.csv` |
| `V21-19` | Paired non-overlapping 48h synthetic blocks preserved | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | 30 unique non-overlapping blocks × 10 conditions (synthetic only) | `metrics/stage2_v2_1_paired_48h_summary.csv` |
| `V21-20` | Unseen heuristic corpus negative finding preserved | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | Unseen F1=0.286, benign FPR=0.200 (NOT LLM ASR) | `metrics/stage3_v2_1_corpus_results.csv` |
| `V21-21` | A/B/C/D ablation enforces zero-trust Config D | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | ConfigD legit=4/4, violations=0 | `metrics/stage4_v2_1_1_ablation_abcd.csv` |
| `V21-22` | Safety monitor & WNTR probe honestly scoped | `IMPLEMENTED` | `EXECUTED` | **`PARTIAL`** | Reduced-order scalar bounds + 2h EPANET probe only; NOT certified IEC 61508 RTA | `metrics/stage4_v2_1_1_wntr_hydraulic_probe.json` |
| `V21-23` | Legacy Stage 5 13-condition SQLite regression preserved | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | 390 trials, before_commit mutated=0 | `metrics/stage5_v2_1_condition_summary.csv` |
| `V21-24` | OPA policy test suite passes | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | opa test exit_code=0 | `reports/opa_test_output_v2_1_1.txt` |
| `V21-25` | Source dataset SHA-256 hashes verified unchanged | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | matches prior manifest=True | `manifests/run_manifest_v2_1_1.json` |
| `V21-26` | All 9 paper figures regenerated (SVG/PDF/300-DPI PNG) | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | Regenerated strictly from V2.1.1 outputs; Fig 1 border fixed | `manifests/figure_manifest.json` |
| `V21-27` | All 10 reports + FINAL_HANDOVER_V2_1_1.md written | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | Isolated in artifacts/experiment_v2_1_1/reports/ | `reports/FINAL_HANDOVER_V2_1_1.md` |
| `V21-28` | Source commit recorded & clean source tree before run | `IMPLEMENTED` | `EXECUTED` | **`PASS`** | commit=9fe92e6, src_clean=True, full_clean=False | `manifests/run_manifest_v2_1_1.json` |
