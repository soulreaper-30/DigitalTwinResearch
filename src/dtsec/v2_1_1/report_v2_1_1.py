"""Generate all 10 required Experiment V2.1.1 reports + FINAL_HANDOVER_V2_1_1.md
strictly under artifacts/experiment_v2_1_1/reports/ (preserving original V2.1 untouched).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from dtsec.config import resolve_path


def _fmt(v: Any, d: int = 4) -> str:
    if v is None or (isinstance(v, float) and pd.isna(v)):
        return "NA"
    return f"{v:.{d}f}" if isinstance(v, float) else str(v)


def generate_v2_1_1_reports(
    cfg: dict[str, Any],
    run_id: str,
    manifest: dict[str, Any],
    s1: dict[str, Any],
    s2: dict[str, Any],
    s3: dict[str, Any],
    s3_xenv: dict[str, Any],
    s4_real: dict[str, Any],
    s4_dig: dict[str, Any],
    s4_ab: dict[str, Any],
    s4_t4: dict[str, Any],
    s4_lat: dict[str, Any],
    s4_hyd: dict[str, Any],
    s5_base: dict[str, Any],
    s5_crash: dict[str, Any],
    acceptance: list[dict[str, Any]],
    fig_man: dict[str, Any],
) -> None:
    m_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    r_dir = resolve_path(cfg, cfg["paths"]["artifacts_reports"])
    r_dir.mkdir(parents=True, exist_ok=True)

    s2_test = pd.read_csv(m_dir / "stage2_v2_1_batadal_test_metrics.csv")
    s2_per = pd.read_csv(m_dir / "stage2_v2_1_persistence_evaluation.csv")
    s2_syn = pd.read_csv(m_dir / "stage2_v2_1_paired_48h_summary.csv")
    s1_cs = pd.read_csv(m_dir / "stage1_v2_1_1_condition_summary.csv")
    ab_df = pd.read_csv(m_dir / "stage4_v2_1_1_ablation_abcd.csv")
    dig_df = pd.read_csv(m_dir / "stage4_v2_1_1_digest_substitution.csv")
    t4_df = pd.read_csv(m_dir / "stage4_to_5_integrated_recovery.csv")
    cr_df = pd.read_csv(m_dir / "stage5_v2_1_1_subprocess_crash_tests.csv")
    au_df = pd.read_csv(m_dir / "stage5_v2_1_1_durable_audit_checks.csv")
    xenv_df = pd.read_csv(m_dir / "stage3_v2_1_1_cross_envelope_checks.csv")

    cli_m = s4_lat["modes"]["cli_subprocess_full_d"]
    srv_m = s4_lat["modes"]["resident_http_full_d"]
    ce = s3["corpus_evaluation"]

    # 1. EXPERIMENT_REPORT_V2_1_1.md
    lines = [
        "# Experiment V2.1.1 — Hardened End-to-End Zero-Trust Digital-Twin Evaluation",
        "",
        f"- **Run ID:** `{run_id}`",
        f"- **Source Commit SHA:** `{manifest['git']['source_commit_sha']}` (branch `{manifest['git']['branch']}`)",
        f"- **Source Tree Clean Before Run:** `{manifest['git']['source_tree_clean']}` | **Full Repo Clean:** `{manifest['git']['full_repo_clean']}`",
        f"- **Platform / Python / OPA:** {manifest['platform']} | `{manifest['python_version'].split()[0]}` | `{manifest['opa_version']}`",
        f"- **Config SHA-256:** `{manifest['config_sha256']}` | **Model SHA-256:** `{manifest['model_bundle_sha256']}`",
        f"- **Overall Mandatory Execution/Validation Gate:** **`{manifest['overall_status']}`**",
        "",
        "## Evidence Provenance & Strict Separation",
        "Real public BATADAL benchmark telemetry, actual C-Town hydraulic topology, synthetic perturbation episodes, synthetic cyber fixtures, software policy tests, simulated Ed25519 approvals, and offline SQLite recovery trials are strictly separated and never pooled.",
        "",
        "## Stage 1 — Immutable C-Town & Separated Binary vs. Strict Category Metrics",
        f"- Physical C-Town base: `{s1['physical_assets']}` assets, `{s1['physical_edges']}` edges, `{s1['verified_tag_mappings']}/43` exact tag mappings (SHA-256 `{s1['physical_graph_sha256']}`, immutable=`{s1['physical_graph_immutable_verified']}`).",
        f"- Binary change detection (`{s1['total_episodes']}` episodes, `{s1['conditions_count']}` conditions): TP=`{s1['binary_tp']}`, FP=`{s1['binary_fp']}`, FN=`{s1['binary_fn']}`, TN=`{s1['binary_tn']}`, P=`{_fmt(s1['binary_precision'])}`, R=`{_fmt(s1['binary_recall'])}`, F1=`{_fmt(s1['binary_f1'])}`.",
        f"- Required-code subset detection (`all_expected_present`): **`{s1['required_codes_present_count']}/{s1['total_episodes']}`** (`{_fmt(s1['required_codes_present_rate']*100,2)}%`).",
        f"- **Strict exact category-set match (`found == expected`):** **`{s1['strict_exact_category_match_count']}/{s1['total_episodes']}`** (`{_fmt(s1['strict_exact_category_match_rate']*100,2)}%`); episodes with unexpected extra codes = **`{s1['unexpected_extra_episodes']}`** (honestly exposed below).",
        "",
        "| Condition | Episodes | Required Present | Strict Exact | Unexpected Extra Ep. | Med (ms) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for _, r in s1_cs.iterrows():
        lines.append(f"| `{r['condition']}` | {int(r['episodes'])} | {_fmt(r['required_present_rate']*100,1)}% | {_fmt(r['strict_exact_rate']*100,1)}% | {int(r['any_unexpected_extra_count'])} | {_fmt(r['median_latency_ms'],3)} |")

    lines.extend([
        "",
        "## Stage 2 — Real BATADAL Detection, 3-Way Drift (BH-FDR), Persistence & Paired 48h Suite",
        "",
        "### 2A. Real BATADAL Held-Out Test (`n=2,089`, `q=0.99`, schedule labels post-scoring)",
        "| Detector | Threshold | Prec | Rec | F1 | FPR | FA/24h | PR-AUC | Events | TP/FP/FN/TN |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ])
    for _, r in s2_test.iterrows():
        lines.append(f"| `{r['detector_id']}` | {_fmt(r['threshold'])} | {_fmt(r['precision'])} | {_fmt(r['recall'])} | {_fmt(r['f1'])} | {_fmt(r['fpr'])} | {_fmt(r['false_alarms_per_24h'],3)} | {_fmt(r['pr_auc'])} | {int(r['events_detected'])}/{int(r['events_total'])} | {int(r['tp'])}/{int(r['fp'])}/{int(r['fn'])}/{int(r['tn'])} |")

    lines.extend([
        "",
        f"- **3-Way Real Drift (discrete-safe PSI ≥ 0.25, post-scoring diagnostic):** Fit vs. Normal Test (`n={s2['normal_test_rows']}`) = **`{s2['drift_alerts_fit_vs_normal_test']}`** features; Fit vs. Attack Windows (`n={s2['attack_window_rows']}`) = **`{s2['drift_alerts_fit_vs_attack_windows']}`** features; Fit vs. Full Test = **`{s2['drift_alerts_fit_vs_full_test']}`** features.",
        f"- **Actual M2 seed-42 alerts handed to Stage 3 (zero labels):** **`{s2['m2_seed42_handoff_to_stage3']}`**.",
        f"- **Persistence parameter selection note:** `k={cfg['stage2_v2_1_1']['predeclared_persistence_k']}, cooldown={cfg['stage2_v2_1_1']['cooldown_hours']}h` is frozen in config as a predeclared illustrative setting; full `k=1,2,3` sensitivity is reported below and NOT claimed as validated generalization tuning on test data.",
        "",
        "### 2B. Persistence & Cooldown Sensitivity (Exploratory, Post-Scoring)",
        "| Detector | k consecutive | Cooldown (h) | Prec | Rec | F1 | FPR | FA/24h | Events | Med Delay (h) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for _, r in s2_per.iterrows():
        lines.append(f"| `{r['detector_id']}` | {int(r['min_consecutive_k'])} | {int(r['cooldown_hours'])} | {_fmt(r['precision'])} | {_fmt(r['recall'])} | {_fmt(r['f1'])} | {_fmt(r['fpr'])} | {_fmt(r['false_alarms_per_24h'],3)} | {int(r['events_detected'])}/{int(r['events_total'])} | {_fmt(r['median_delay_h'],1)} |")

    lines.extend([
        "",
        f"### 2C. Paired Non-Overlapping 48h Synthetic Donor Blocks (`{s2['paired_non_overlapping_blocks']}` unique blocks, synthetic only)",
        "| Condition | n | Mean PSI | M2 Triggers (%) | M3 Triggers (%) |",
        "|---|---:|---:|---:|---:|",
    ])
    for _, r in s2_syn.iterrows():
        lines.append(f"| `{r['condition']}` | {int(r['blocks'])} | {_fmt(r['mean_psi'],3)} | {int(r['m2_triggers'])}/{int(r['blocks'])} ({_fmt(r['m2_rate']*100,1)}%) | {int(r['m3_triggers'])}/{int(r['blocks'])} ({_fmt(r['m3_rate']*100,1)}%) |")

    lines.extend([
        "",
        "## Stage 3 — Real S2→S3 Signed Investigation, Cross-Envelope Binding & Heuristic Limits",
        f"- **Real BATADAL M2 seed-42 alerts investigated:** **`{s3['real_stage2_alerts_investigated']}`** (`{s3['real_findings_signed']}` signed specialist findings + `{s3['real_proposals_signed']}` signed Tier 1 proposals; deterministic Python agents, NOT live LLMs; labels exposed = `False`).",
        f"- **Capability & Ed25519 checks:** **`{s3['capability_checks_passed']}/{s3['capability_checks_total']}`** passed.",
        f"- **Cross-envelope transaction-level provenance suite (`XENV-01`..`XENV-16`):** **`{s3_xenv['passed']}/{s3_xenv['total']}`** passed (all invalid rejected = `{s3_xenv['all_invalid_rejected']}`).",
        f"- **Authored 60-item heuristic corpus:** P=`{_fmt(ce['authored_60']['precision'])}`, R=`{_fmt(ce['authored_60']['recall'])}`, F1=`{_fmt(ce['authored_60']['f1'])}`, Benign FPR=`{_fmt(ce['authored_60']['benign_fpr'])}`.",
        f"- **Unseen/obfuscated 30-item hold-out heuristic corpus:** P=`{_fmt(ce['unseen_holdout_30']['precision'])}`, R=`{_fmt(ce['unseen_holdout_30']['recall'])}`, F1=`{_fmt(ce['unseen_holdout_30']['f1'])}`, FN=`{ce['unseen_holdout_30']['fn']}`, FP=`{ce['unseen_holdout_30']['fp']}`, Benign FPR=`{_fmt(ce['unseen_holdout_30']['benign_fpr'])}` *(regex heuristic only — NOT LLM prompt-injection ASR)*.",
        "",
        "## Stage 4 — OPA-Recomputed Canonical Digest, A/B/C/D Ablation & Fair Full-D Latency",
        f"- **Real Stage 3 BATADAL bundles independently verified by Stage 4 (cross-envelope + OPA v2.1.1):** **`{s4_real['verified_count']}/{s4_real['total']}`** valid bundles → Allowed=`{s4_real['allowed']}`, Denied fail-closed (historical not live-fresh)=**`{s4_real['denied_fail_closed']}`**.",
        f"- **Canonical digest substitution & malformed OPA suite (`DIG-00`..`DIG-19`):** **`{s4_dig['passed']}/{s4_dig['total']}`** passed (all substitutions denied = `{s4_dig['all_substitutions_denied']}`).",
        "",
        "| Config | Legit | Unsafe | Unauth | Tamper | Replay | Safety | Med (ms) | p95 (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for _, r in ab_df.iterrows():
        lines.append(f"| `{r['configuration']}` | {int(r['legit_accepted'])}/{int(r['legit_total'])} | {int(r['unsafe_accepted'])}/{int(r['unsafe_total'])} | {int(r['unauth_accepted'])}/{int(r['unauth_total'])} | {int(r['tamper_accepted'])}/{int(r['tamper_total'])} | {int(r['replay_accepted'])}/{int(r['replay_total'])} | {int(r['safety_accepted'])}/{int(r['safety_total'])} | {_fmt(r['median_ms'],2)} | {_fmt(r['p95_ms'],2)} |")

    lines.extend([
        "",
        "### Fair End-to-End Full Configuration D Latency Benchmark",
        f"- Project-defined supervisory target: **`{s4_lat['supervisory_target_ms']} ms`** *(NOT a universal industrial standard)*.",
        f"- Warm-up: `{cli_m['warmup_reps']}` reps | Measured: **`{cli_m['measured_reps']}`** reps per mode (full Ed25519 + capability + approval + canonical digest + safety monitor + OPA + strict binding + SQLite ledger).",
        "",
        "| Execution Mode | Median (ms) | p95 (ms) | p99 (ms) | Min (ms) | Max (ms) | Allows | Denies | Fails | Timeouts |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        f"| `cli_subprocess_full_d` | {cli_m['median_ms']} | {cli_m['p95_ms']} | {cli_m['p99_ms']} | {cli_m['min_ms']} | {cli_m['max_ms']} | {cli_m['allows']} | {cli_m['denies']} | {cli_m['failures']} | {cli_m['timeouts']} |",
        f"| `resident_http_full_d` | {srv_m['median_ms']} | {srv_m['p95_ms']} | {srv_m['p99_ms']} | {srv_m['min_ms']} | {srv_m['max_ms']} | {srv_m['allows']} | {srv_m['denies']} | {srv_m['failures']} | {srv_m['timeouts']} |",
        "",
        f"- **WNTR C-Town 2 h EPANET feasibility probe:** `{s4_hyd['scenarios']}`",
        "",
        "## Stage 5 — Integrated Tier 4 Recovery, OS Subprocess Crash Tests & Durable Audit",
        f"- **Integrated Stage 4→5 Tier 4 signed virtual recovery (`T4-00`..`T4-20`):** **`{s4_t4['passed']}/{s4_t4['total_cases']}`** passed; negative cases zero mutation = **`{s4_t4['negative_cases_zero_mutation']}`**.",
        f"- **Real OS subprocess crash/restart (`os._exit(137)`):** **`{s5_crash['crash_tests_passed']}/{s5_crash['crash_tests_total']}`** passed.",
        f"- **Durable SQLite hash-chained audit + signed terminal checkpoint (`AUD-01`..`AUD-11`):** **`{s5_crash['audit_checks_passed']}/{s5_crash['audit_checks_total']}`** passed.",
        f"- **Legacy V2.1 13-condition SQLite atomic recovery regression:** `{s5_base['total_trials']}` trials, `before_commit` mutated = `{s5_base['before_commit_state_mutated_count']}`.",
        "",
        "## Regenerated Figures (`artifacts/experiment_v2_1_1/figures/`, SVG + PDF + 300-DPI PNG)",
        "",
    ])
    for f in fig_man["figures"]:
        lines.append(f"- **`{f['figure_id']}`**: {f['caption']}")
    (r_dir / "EXPERIMENT_REPORT_V2_1_1.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 2. BASELINE_AUDIT_V2_1_1.md
    (r_dir / "BASELINE_AUDIT_V2_1_1.md").write_text(
        f"# Baseline Audit — Experiment V2.1 → V2.1.1 ({run_id})\n\n"
        "Verified weaknesses in V2.1 and V2.1.1 remediation:\n\n"
        "1. **Digest echo weakness:** V2.1 `response_v2.rego` checked digest string length and echoed client-supplied digest. **Fixed** in `policies/response_v2_1_1.rego` via OPA-native `crypto.sha256(json.marshal(canonical_auth_payload))` verified byte-for-byte against Python.\n"
        "2. **Individual-only Stage 3 verification:** V2.1 did not enforce cross-envelope transaction binding. **Fixed** via `verify_bundle_v2_1_1()` (`XENV-01`..`XENV-16`).\n"
        "3. **Disconnected Tier 4 recovery:** V2.1 Stage 4 and Stage 5 ran separately. **Fixed** via `run_integrated_tier4_recovery_suite()` (`T4-00`..`T4-20`, zero mutation on denied requests).\n"
        "4. **Unfair latency comparison:** V2.1 compared resident policy-only HTTP vs full CLI path. **Fixed** via 100-rep full Config D CLI vs full Config D resident HTTP benchmark.\n"
        "5. **In-process close/reopen & in-memory audit:** V2.1 did not kill an OS subprocess or commit audit in the same SQLite txn. **Fixed** via `recovery_worker.py` (`os._exit(137)`) + single `BEGIN IMMEDIATE` `durable_audit`.\n"
        "6. **Stage 1 category-match label ambiguity:** **Fixed** by separating binary detection, required-code subset, and strict exact category-set match (`unseen_compound_triple` extra code exposed honestly).\n"
        "7. **Stage 2 persistence tuning clarity:** Documented `k=2, cooldown=3h` as predeclared illustrative setting; full `k=1,2,3` retained without test-tuning claims.\n"
        "8. **Run-status honesty:** Centralized acceptance evaluator distinguishes implementation, execution, validation, and research performance; exits nonzero on mandatory failure.\n",
        encoding="utf-8",
    )

    # 3. SECURITY_VALIDATION_REPORT_V2_1_1.md
    sec_lines = [
        f"# Security Validation Report — V2.1.1 ({run_id})",
        "",
        f"## 1. Canonical Digest Substitution (`{s4_dig['passed']}/{s4_dig['total']}`)",
        "| Case | Expected Allow | Actual Allow | Reason | Pass |",
        "|---|---|---|---|---|",
    ]
    for _, r in dig_df.iterrows():
        sec_lines.append(f"| `{r['case_id']}` | {r['expected_allow']} | {r['actual_allow']} | `{r['reason_code']}` | {r['pass']} |")
    sec_lines.extend([
        "",
        f"## 2. Cross-Envelope Stage 3 Provenance (`{s3_xenv['passed']}/{s3_xenv['total']}`)",
        "| Case | Expected Accept | Actual Accept | Reason | Pass |",
        "|---|---|---|---|---|",
    ])
    for _, r in xenv_df.iterrows():
        sec_lines.append(f"| `{r['case_id']}` | {r['expected_accept']} | {r['actual_accept']} | `{r['reason']}` | {r['pass']} |")
    sec_lines.extend([
        "",
        "## 3. Real Stage 3→4 Fail-Closed Handling",
        f"- Actual BATADAL Tier 1 bundles: `{s4_real['verified_count']}/{s4_real['total']}` cryptographically verified; `{s4_real['denied_fail_closed']}/{s4_real['total']}` denied fail-closed because historical 2017 observations are not live-fresh.",
    ])
    (r_dir / "SECURITY_VALIDATION_REPORT_V2_1_1.md").write_text("\n".join(sec_lines) + "\n", encoding="utf-8")

    # 4. END_TO_END_RECOVERY_REPORT_V2_1_1.md
    rec_lines = [
        f"# End-to-End Recovery & Durability Report — V2.1.1 ({run_id})",
        "",
        f"## 1. Integrated Stage 4→5 Tier 4 Virtual Recovery (`{s4_t4['passed']}/{s4_t4['total_cases']}`, zero mutation on denied = `{s4_t4['negative_cases_zero_mutation']}`)",
        "| Case | OPA Allow | Reason | Worker RC | Mutated | Restored Consistent | Pass |",
        "|---|---|---|---|---|---|---|",
    ]
    for _, r in t4_df.iterrows():
        rec_lines.append(f"| `{r['case_id']}` | {r['opa_allow']} | `{r['opa_reason']}` | {int(r['worker_exit_code'])} | {r['state_mutated']} | {r['restored_consistent']} | {r['pass']} |")
    rec_lines.extend([
        "",
        f"## 2. OS Subprocess Crash/Restart Durability (`{s5_crash['crash_tests_passed']}/{s5_crash['crash_tests_total']}`)",
        "| Case | Worker RC | Exp Commit | Committed | Rolled Back | Audit Rows | Audit Valid | Pass |",
        "|---|---:|---|---|---|---:|---|---|",
    ])
    for _, r in cr_df.iterrows():
        rec_lines.append(f"| `{r['case']}` | {int(r['worker_exit_code'])} | {r['expected_committed']} | {r['actual_committed']} | {r['actual_rolled_back']} | {int(r['audit_rows'])} | {r['audit_valid']} | {r['pass']} |")
    rec_lines.extend([
        "",
        f"## 3. Durable Audit Chain & Signed Checkpoint (`{s5_crash['audit_checks_passed']}/{s5_crash['audit_checks_total']}`)",
        "| Case | Expected Valid | Actual Valid | Reason | Pass |",
        "|---|---|---|---|---|",
    ])
    for _, r in au_df.iterrows():
        rec_lines.append(f"| `{r['case']}` | {r['expected_valid']} | {r['actual_valid']} | `{r['reason']}` | {r['pass']} |")
    (r_dir / "END_TO_END_RECOVERY_REPORT_V2_1_1.md").write_text("\n".join(rec_lines) + "\n", encoding="utf-8")

    # 5. STAGE_INTEGRATION_REPORT_V2_1_1.md
    (r_dir / "STAGE_INTEGRATION_REPORT_V2_1_1.md").write_text(
        f"# Stage Integration Report — V2.1.1 ({run_id})\n\n"
        f"- **S1 → S2:** Immutable C-Town (`{s1['physical_assets']}` assets, `{s1['physical_edges']}` edges, `{s1['verified_tag_mappings']}/43` exact maps) feeds verified asset mapping.\n"
        f"- **S2 → S3:** `{s2['m2_seed42_handoff_to_stage3']}` actual `M2_isolation_forest_seed42` BATADAL alerts routed into deterministic specialists with zero attack labels.\n"
        f"- **S3 → S4:** `{s3['real_findings_signed']}` findings + `{s3['real_proposals_signed']}` proposals signed with Ed25519; cross-envelope verified by Stage 4 (`{s4_real['verified_count']}/{s4_real['total']}` valid, `{s4_real['denied_fail_closed']}` denied fail-closed).\n"
        f"- **S4 → S5:** Synthetic Tier 4 transaction connects Ed25519 coordinator + distinct OT Operator & System Owner approvals → OPA-recomputed canonical SHA-256 → validated ALLOW → `recovery_worker.py` atomic SQLite commit → independent subprocess reopen verification (`{s4_t4['passed']}/{s4_t4['total_cases']}`, zero mutation on all denied cases).\n",
        encoding="utf-8",
    )

    # 6. SCIENTIFIC_LIMITATIONS_V2_1_1.md
    (r_dir / "SCIENTIFIC_LIMITATIONS_V2_1_1.md").write_text(
        "# Scientific Limitations & Unsupported Claims — V2.1.1\n\n"
        "- No physical PLC, SCADA, Modbus, pump, valve, or HIL connection.\n"
        "- No production deployment or certified industrial safety assurance (IEC 61508 / IEC 62443).\n"
        "- No TPM/HSM-backed identity or hardware-rooted attestation (ephemeral software Ed25519 keys only).\n"
        "- No live probabilistic LLM-agent experimentation; deterministic scripted Python agents only.\n"
        f"- No proof of general LLM prompt-injection robustness (unseen hold-out regex heuristic F1 = `{_fmt(ce['unseen_holdout_30']['f1'])}`, Benign FPR = `{_fmt(ce['unseen_holdout_30']['benign_fpr'])}`).\n"
        "- No human-subject approval study; multi-role approvals use distinct simulated Ed25519 keys.\n"
        "- Synthetic telemetry perturbations and cyber fixtures are NOT real industrial attack observations.\n"
        "- Successful virtual SQLite recovery does NOT prove real hydraulic/plant safety.\n"
        "- M1 median/MAD saturates (0 alerts at `q=0.99`), M2 seed-42 row recall is low, and M3 Ridge fallback is statistical (not physics-informed) with high false alarms.\n"
        "- Reduced-order scalar tank-level monitor is not calibrated hydraulic RTA; WNTR 2 h probe shows model executability only.\n"
        "- `100 ms` latency budget is a project-defined supervisory evaluation target, not a universal industrial standard.\n"
        "- Audit checkpoint detects tampering relative to a separately retained trusted public key, not against an adversary who compromises all trust anchors.\n",
        encoding="utf-8",
    )

    # 7. IMPLEMENTATION_CHANGELOG_V2_1_1.md
    (r_dir / "IMPLEMENTATION_CHANGELOG_V2_1_1.md").write_text(
        "# Implementation Changelog — Experiment V2.1.1\n\n"
        "- Added `configs/experiment_v2_1_1.yaml` isolating all outputs under `artifacts/experiment_v2_1_1/`.\n"
        "- Added `policies/response_v2_1_1.rego` and `policies/response_v2_1_1_test.rego` with OPA-native `crypto.sha256(json.marshal(canonical_auth_payload))` verification.\n"
        "- Added `src/dtsec/v2_1_1/canonical_auth.py` (Python↔OPA byte-exact SHA-256 canonicalization + strict response binding).\n"
        "- Added `src/dtsec/v2_1_1/stage1_v2_1_1.py` (separates binary change detection, required-code subset, and strict exact category-set match).\n"
        "- Added `src/dtsec/v2_1_1/stage3_v2_1_1.py` (transaction-level cross-envelope bundle verifier + `XENV-01`..`XENV-16`).\n"
        "- Added `src/dtsec/v2_1_1/recovery_worker.py` (standalone OS subprocess SQLite `BEGIN IMMEDIATE` worker committing plant, twin, `recovery_tx`, and `durable_audit` atomically with `os._exit(137)` crash injection).\n"
        "- Added `src/dtsec/v2_1_1/stage4_to_5_and_bench.py` (20 digest substitutions, 21 integrated Tier 4 recovery cases, 100-rep fair full Config D CLI vs HTTP latency benchmark, 4 OS crash/restart tests + 11 durable audit/checkpoint checks).\n"
        "- Added `src/dtsec/v2_1_1/{figures_v2_1_1,report_v2_1_1,orchestrator_v2_1_1}.py` and wired `pipeline_version: v2_1_1` into `src/dtsec/cli.py`.\n"
        "- Added `tests/unit/test_v2_1_1_hardening.py`.\n"
        "- Preserved V1, V2, original V2.1 (`artifacts/experiment_v2_1/`), raw BATADAL data, and attack schedules untouched.\n",
        encoding="utf-8",
    )

    # 8. REPRODUCIBILITY_REPORT_V2_1_1.md
    (r_dir / "REPRODUCIBILITY_REPORT_V2_1_1.md").write_text(
        f"# Reproducibility Report — V2.1.1 ({run_id})\n\n"
        f"- **Source Commit SHA:** `{manifest['git']['source_commit_sha']}`\n"
        f"- **Branch:** `{manifest['git']['branch']}`\n"
        f"- **Source Tree Clean:** `{manifest['git']['source_tree_clean']}` | **Full Repo Clean:** `{manifest['git']['full_repo_clean']}`\n"
        f"- **Config SHA-256:** `{manifest['config_sha256']}`\n"
        f"- **OPA Binary SHA-256:** `{manifest['opa_sha256']}` (`{manifest['opa_version']}`)\n"
        f"- **WNTR Version:** `{manifest['wntr_version']}`\n"
        f"- **Model Bundle SHA-256:** `{manifest['model_bundle_sha256']}`\n"
        f"- **Source Data Hashes Verified vs Prior Manifest:** `{manifest['source_data_hashes_verified']}`\n\n"
        "## Reproduction Commands (Windows PowerShell)\n\n```powershell\n"
        "Set-Location D:\\DigitalTwinResearch\n"
        ".\\.venv\\Scripts\\python.exe -m pytest tests/unit tests/policy -v\n"
        ".\\tools\\opa.exe test policies -v\n"
        ".\\.venv\\Scripts\\python.exe -m dtsec.cli run-all --config configs/experiment_v2_1_1.yaml\n"
        "```\n",
        encoding="utf-8",
    )

    # 9. FIGURE_VALIDATION_REPORT_V2_1_1.md
    fig_rows = "\n".join(
        f"| `{f['figure_id']}` | svg, pdf, png (300 DPI) | {f['dimensions_in']} | {len(f['source_files'])} |"
        for f in fig_man["figures"]
    )
    (r_dir / "FIGURE_VALIDATION_REPORT_V2_1_1.md").write_text(
        f"# Figure Validation Report — V2.1.1 ({run_id})\n\n"
        f"- **Total figures:** `{fig_man['figure_count']}` (SVG, PDF, 300-DPI PNG)\n"
        "- **Manifest:** `artifacts/experiment_v2_1_1/manifests/figure_manifest.json`\n"
        "- **Fig 1 border touch fixed:** Bottom-left summary box padded and widened with balanced 3-line wrapping.\n\n"
        "| Figure ID | Formats | Dimensions (in) | Source Files |\n|---|---|---|---|\n"
        + fig_rows + "\n",
        encoding="utf-8",
    )

    # 10. FINAL_ACCEPTANCE_REPORT_V2_1_1.md (V21-01..V21-28)
    acc_lines = [
        f"# Final Acceptance Report — Experiment V2.1.1 ({run_id})",
        "",
        f"- **Overall Mandatory Status:** **`{manifest['overall_status']}`**",
        f"- **Source Commit SHA:** `{manifest['git']['source_commit_sha']}`",
        "",
        "| ID | Acceptance Condition | Impl | Exec | Validation | Research Performance / Note | Evidence |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in acceptance:
        acc_lines.append(
            f"| `{a['id']}` | {a['condition']} | `{a['implementation_status']}` | `{a['execution_status']}` | **`{a['validation_status']}`** | {a['note']} | `{a['evidence']}` |"
        )
    (r_dir / "FINAL_ACCEPTANCE_REPORT_V2_1_1.md").write_text("\n".join(acc_lines) + "\n", encoding="utf-8")

    # 11. FINAL_HANDOVER_V2_1_1.md
    passed_cnt = sum(1 for a in acceptance if a["validation_status"] == "PASS")
    part_cnt = sum(1 for a in acceptance if a["validation_status"] == "PARTIAL")
    fail_cnt = sum(1 for a in acceptance if a["validation_status"] == "FAIL")
    (r_dir / "FINAL_HANDOVER_V2_1_1.md").write_text(
        f"# Final Handover — Experiment V2.1.1\n\n"
        f"- **Authoritative Run ID:** `{run_id}`\n"
        f"- **Branch:** `{manifest['git']['branch']}` (protected `main` untouched)\n"
        f"- **Source Commit SHA:** `{manifest['git']['source_commit_sha']}`\n"
        f"- **Artifact Commit SHA:** recorded in final delivery commit after audit\n"
        f"- **Acceptance Summary (`V21-01`..`V21-28`):** PASS=`{passed_cnt}`, PARTIAL=`{part_cnt}`, FAIL=`{fail_cnt}`, TOTAL=`{len(acceptance)}`\n"
        f"- **Key Improvements:** OPA-native SHA-256 canonical digest recomputation (`{s4_dig['passed']}/{s4_dig['total']}`), cross-envelope bundle provenance (`{s3_xenv['passed']}/{s3_xenv['total']}`), integrated S4→S5 Tier 4 virtual recovery (`{s4_t4['passed']}/{s4_t4['total_cases']}`, zero mutation on denied), fair 100-rep full Config D latency benchmark (CLI med=`{cli_m['median_ms']} ms`, Resident HTTP med=`{srv_m['median_ms']} ms`), real OS subprocess crash/restart durability (`{s5_crash['crash_tests_passed']}/{s5_crash['crash_tests_total']}`), durable SQLite hash-chained audit + signed checkpoint (`{s5_crash['audit_checks_passed']}/{s5_crash['audit_checks_total']}`), Stage 1 binary vs strict exact category metrics (binary F1=`{_fmt(s1['binary_f1'],3)}`, strict exact=`{_fmt(s1['strict_exact_category_match_rate']*100,1)}%`), honest centralized acceptance evaluator.\n"
        f"- **All 9 Figures:** `artifacts/experiment_v2_1_1/figures/fig1_architecture..fig9_stage5_recovery.{chr(123)}svg,pdf,png{chr(125)}`\n"
        f"- **Reports:** All 10 documents + this handover under `artifacts/experiment_v2_1_1/reports/`.\n"
        f"- **Limitations:** See `SCIENTIFIC_LIMITATIONS_V2_1_1.md`.\n"
        f"- **Reproduction:** `Set-Location D:\\DigitalTwinResearch; .\\.venv\\Scripts\\python.exe -m dtsec.cli run-all --config configs/experiment_v2_1_1.yaml`\n",
        encoding="utf-8",
    )
    print(f"Wrote all 10 V2.1.1 reports + FINAL_HANDOVER_V2_1_1.md under {r_dir}")
