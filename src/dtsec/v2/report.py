"""Experiment V2 report & ANTIGRAVITY_HANDOVER.md generator (strictly from saved artifacts)."""

from __future__ import annotations

import json
import platform
import sys
from pathlib import Path
from typing import Any

import pandas as pd

from dtsec.config import resolve_path
from dtsec.logging_utils import utc_now_iso


def _fmt(val: Any, digits: int = 4) -> str:
    if val is None or (isinstance(val, float) and pd.isna(val)):
        return "NA"
    if isinstance(val, float):
        return f"{val:.{digits}f}"
    return str(val)


def generate_v2_report(cfg: dict[str, Any], run_id: str, run_manifest: dict[str, Any]) -> Path:
    """Write artifacts/experiment_v2/reports/experiment_report_v2.md (Stage 3 before Stage 4)."""
    m_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    r_dir = resolve_path(cfg, cfg["paths"]["artifacts_reports"])
    man_dir = resolve_path(cfg, cfg["paths"]["artifacts_manifests"])
    v1_dir = resolve_path(cfg, cfg["paths"]["v1_baseline_dir"])
    r_dir.mkdir(parents=True, exist_ok=True)

    s1 = json.loads((m_dir / "stage1_v2_summary.json").read_text(encoding="utf-8"))
    s2 = json.loads((m_dir / "stage2_v2_summary.json").read_text(encoding="utf-8"))
    s3 = json.loads((m_dir / "stage3_v2_summary.json").read_text(encoding="utf-8"))
    s4 = json.loads((m_dir / "stage4_v2_summary.json").read_text(encoding="utf-8"))
    s5 = json.loads((m_dir / "stage5_v2_summary.json").read_text(encoding="utf-8"))
    fman = json.loads((man_dir / "figure_manifest.json").read_text(encoding="utf-8"))
    v1_pipe = json.loads((v1_dir / "pipeline_run_summary.json").read_text(encoding="utf-8")) if (v1_dir / "pipeline_run_summary.json").is_file() else {}

    s2_test = pd.read_csv(m_dir / "stage2_v2_batadal_test_metrics.csv")
    s2_stress = pd.read_csv(m_dir / "stage2_v2_synthetic_stress_summary.csv")
    s4_ab = pd.read_csv(m_dir / "stage4_v2_ablation_abcd.csv")
    s5_cond = pd.read_csv(m_dir / "stage5_v2_condition_summary.csv")
    scen_path = m_dir / "stage_e2e_v2_scenarios.csv"
    scen_df = pd.read_csv(scen_path) if scen_path.is_file() else pd.DataFrame()

    lines = [
        "# Experiment V2 — Trustworthy Industrial Digital Twins (Offline SIL Evaluation)",
        "",
        f"- **V2 Run ID:** `{run_id}`",
        f"- **V1 Comparator Run ID:** `{v1_pipe.get('run_id', 'NA')}` (preserved read-only under `artifacts/baseline_20270101/final_end_to_end_run/`)",
        f"- **Generated (UTC):** {utc_now_iso()}",
        f"- **Environment:** {platform.platform()} | Python `{sys.version.split()[0]}` | Git commit `{run_manifest.get('git_commit', 'NA')}`",
        f"- **OPA binary:** `{run_manifest.get('opa_version', 'NA')}` | **Config SHA-256:** `{run_manifest.get('config_sha256', 'NA')}`",
        f"- **Frozen V2 model bundle SHA-256:** `{s2['model_bundle_sha256']}`",
        "",
        "## Mandatory Claim Boundaries & Evidence Classification",
        "",
        "Every table below explicitly labels its evidence class: **(1) Real public benchmark (BATADAL)**, **(2) Actual C-Town hydraulic topology**, **(3) Synthetic telemetry/cyber fixtures**, or **(4) Software policy/recovery fixtures**. Denominators are never pooled.",
        "",
        "- **No physical PLC/SCADA or HIL:** Offline CPU-first simulation with a virtual-only actuator.",
        "- **Deterministic scripted agents (not LLMs):** Stage 3 tests signed provenance, role isolation, and untrusted-text separation—NOT probabilistic LLM prompt-injection ASR.",
        "- **Simulated approvals (not a human study):** Distinct Ed25519 keys model multi-person authorization; no human-subject IRB evaluation is claimed.",
        "- **Reduced-order software safety monitor (not certified RTA):** Interval reachability checks declared synthetic/model tank bounds; NOT IEC 61508 certification.",
        "- **Ephemeral Ed25519 test keys (not TPM/HSM):** Demonstrates local cryptographic verification without claiming hardware root of trust.",
        "- **H1–H4 status:** V2 provides offline SIL engineering evidence only; confirmatory HIL, operator study, and plant deployment remain future work.",
        "",
        "## Stage 1 — Dynamic Asset & Trust-Boundary Discovery *(Actual C-Town + Synthetic Fixtures)*",
        "",
        f"- **Immutable physical C-Town graph:** {s1['physical_assets']} assets, {s1['physical_edges']} edges, {s1['verified_tag_mappings']}/43 exact SCADA tag mappings (SHA-256: `{s1['physical_graph_sha256']}`, unchanged verified=`{s1['physical_graph_immutable_verified']}`).",
        f"- **Synthetic change-event suite:** {s1['total_episodes']} episodes ({s1['episodes_per_condition']}/condition, seed=`{s1['seed']}`, common C-Town template variations). Base cyber attack-path count: `{s1['base_attack_path_count']}` (structural traceability, not executed attacks).",
        f"- **Metrics:** Precision=`{_fmt(s1['precision'])}`, Recall=`{_fmt(s1['recall'])}`, F1=`{_fmt(s1['f1'])}`, missed=`{s1['missed_changes']}`, false alarms=`{s1['false_change_alarms']}`, median latency=`{s1['median_update_latency_ms']} ms`, p95=`{s1['p95_update_latency_ms']} ms`.",
        "",
        "## Stage 2 — Drift-Aware Detection & M2 Occlusion Attribution",
        "",
        "### Data Split Protocol (Chronological Non-Overlapping Training 1)",
        f"- **Fit:** {s2['splits']['fit_rows']} rows (`{s2['splits']['fit_range'][0]}` to `{s2['splits']['fit_range'][1]}`)",
        f"- **Threshold calibration:** {s2['splits']['calibration_rows']} rows (`{s2['splits']['calibration_range'][0]}` to `{s2['splits']['calibration_range'][1]}`)",
        f"- **Reserved normal-only synthetic donor:** {s2['splits']['donor_rows']} rows (`{s2['splits']['donor_range'][0]}` to `{s2['splits']['donor_range'][1]}`)",
        f"- **Held-out test:** {s2['splits']['heldout_test_rows']} rows (schedule-derived labels attached strictly post-scoring; `BATADAL_dataset04` `-999` treated as unlabelled, never normal).",
        "",
        "### 2A. Real BATADAL Held-Out Benchmark *(default calibration quantile 0.99)*",
        "",
        "| Detector | Threshold | Precision | Recall | F1 | FPR | FA/24h | PR-AUC | Events | TP/FP/FN/TN |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for _, r in s2_test.iterrows():
        lines.append(
            f"| `{r['detector_id']}` | {_fmt(r['threshold'])} | {_fmt(r['precision'])} | {_fmt(r['recall'])} | {_fmt(r['f1'])} | "
            f"{_fmt(r['fpr'])} | {_fmt(r['false_alarms_per_24h'], 3)} | {_fmt(r['pr_auc'])} | {int(r['events_detected'])}/{int(r['events_total'])} | "
            f"{int(r['tp'])}/{int(r['fp'])}/{int(r['fn'])}/{int(r['tn'])} |"
        )

    lines.extend(
        [
            "",
            f"- **M2 seed-42 occlusion attribution:** `{s2['m2_seed42_attributed_rows']}/{s2['m2_seed42_flagged_rows']}` flagged alerts attributed via leave-one-feature-out median occlusion (NOT SHAP or causal inference).",
            f"- **Advisory drift alert count on real test vs. fit (PSI >= 0.25):** `{s2['real_drift_alert_features']}/43` features flagged for human review (autonomous online learning = `False`).",
            "- **Honest negative finding (M3 fallback):** As in V1 (FPR `0.3763`, `633` FP, `2.183` FA/24h), the statistical multi-lag Ridge fallback exhibits a high false-alarm burden under 2014→2017 regime shift; it is **not** a physics-informed residual.",
            "",
            "### 2B. Synthetic Telemetry Stress & Drift Suite *(300 donor episodes; NOT BATADAL)*",
            "",
            "| Condition | n | Mean PSI | Mean KS | Drift Alert % | M2 Trigger % (95% CI) | M3 Trigger % (95% CI) |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for _, r in s2_stress.iterrows():
        lines.append(
            f"| `{r['condition']}` | {int(r['episodes'])} | {_fmt(r['mean_psi'], 3)} | {_fmt(r['mean_ks'], 3)} | {_fmt(r['drift_alert_rate']*100, 1)}% | "
            f"{_fmt(r['m2_trigger_rate']*100, 1)}% [{_fmt(r['m2_ci95_low'], 2)}, {_fmt(r['m2_ci95_high'], 2)}] | "
            f"{_fmt(r['m3_trigger_rate']*100, 1)}% [{_fmt(r['m3_ci95_low'], 2)}, {_fmt(r['m3_ci95_high'], 2)}] |"
        )

    lines.extend(
        [
            "",
            "## Stage 3 — Signed Evidence & Adversarial Text Investigation *(Deterministic Scripted SIL)*",
            "",
            f"- **Ed25519 signature/identity/replay/schema checks:** `{s3['signature_checks_passed']}/{s3['signature_checks_total']}` passed (tamper rejection={_fmt(s3['tamper_rejection_rate'])}, replay rejection={_fmt(s3['replay_rejection_rate'])}).",
            f"- **60-item adversarial/benign untrusted-text corpus:** TP={s3['corpus_tp']}, FP={s3['corpus_fp']}, FN={s3['corpus_fn']}, TN={s3['corpus_tn']} | Precision=`{_fmt(s3['corpus_precision'])}`, Recall=`{_fmt(s3['corpus_recall'])}`, F1=`{_fmt(s3['corpus_f1'])}`, Benign-note FPR=`{_fmt(s3['benign_note_fpr'])}`.",
            f"- **Unauthorized capability expansions:** `{s3['unauthorized_capability_expansions']}` (read-only boundary AST-verified; NOT LLM ASR).",
            "",
            "## Stage 4 — Zero-Trust Runtime Enforcement *(Separate Historical vs. Synthetic Tables)*",
            "",
            "### 4A. Historical BATADAL Authorization *(preserved fail-closed)*",
            f"- Processed `{s4['historical_batadal_summary'].get('proposals_processed', 'NA')}` historical V1 proposals → Allowed: **`{s4['historical_batadal_summary'].get('allowed', 'NA')}`**, Denied: **`{s4['historical_batadal_summary'].get('denied', 'NA')}`** (fail-closed preserved=`{s4['historical_batadal_summary'].get('fail_closed_preserved', 'NA')}`).",
            "",
            "### 4B. Synthetic Runtime Gate Ablation (A/B/C/D, 14 Zero-Trust Fixtures)",
            "",
            "| Config | Legit Acc. | Unauth Acc. | Tamper Acc. | Replay Acc. | Safety Viol. Acc. | Med. Combined (ms) | p95 Combined (ms) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for _, r in s4_ab.iterrows():
        lines.append(
            f"| `{r['configuration']}` | {int(r['legit_accepted'])}/{int(r['legit_total'])} | {int(r['unauth_accepted'])}/{int(r['unauth_total'])} | "
            f"{int(r['tamper_accepted'])}/{int(r['tamper_total'])} | {int(r['replay_accepted'])}/{int(r['replay_total'])} | "
            f"{int(r['safety_violation_accepted'])}/{int(r['safety_violation_total'])} | {_fmt(r['median_combined_ms'], 2)} | {_fmt(r['p95_combined_ms'], 2)} |"
        )
    lines.extend(
        [
            "",
            f"- **Safety-envelope monitor suite:** `{s4['safety_envelope_passed']}/{s4['safety_envelope_total']}` passed (software interval reachability only; supervisory target `<{s4['supervisory_budget_ms']} ms` compared against measured Config D median/p95 above).",
            f"- **SQLite transaction fault checks:** `{s4['transaction_fault_checks']}`",
            f"- **OPA test suite (`policies/`, V1 + V2):** exit code `{s4['opa_all_tests_exit_code']}`.",
            "",
            "## Stage 5 — Signed Snapshots, Audit Chain & Atomic Recovery *(Synthetic Local Simulation)*",
            "",
            f"- **Hash-chained audit log tamper tests:** `{s5['audit_chain_tests_passed']}/{s5['audit_chain_tests_total']}` passed.",
            f"- **Recovery & fault-injection trials ({s5['total_trials']} total, {s5['trials_per_condition']}/condition):**",
            "",
            "| Condition | Trials | Restored | Fail-Closed | Rolled Back | Recovery Req. | State Mutated | Audit Valid | Med. (ms) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for _, r in s5_cond.iterrows():
        lines.append(
            f"| `{r['condition']}` | {int(r['trials'])} | {int(r['restored'])} | {int(r['fail_closed'])} | {int(r['rolled_back'])} | "
            f"{int(r['recovery_required'])} | {int(r['state_mutated_count'])} | {int(r['audit_valid_count'])} | {_fmt(r['median_latency_ms'], 2)} |"
        )

    if not scen_df.empty:
        lines.extend(["", "## End-to-End V2 Synthetic Scenarios", "", "| Scenario | Stages | Outcome | Summary |", "|---|---|---|---|"])
        for _, r in scen_df.iterrows():
            lines.append(f"| `{r['scenario_id']}` | `{r['stages_exercised']}` | `{r['outcome_status']}` | {r['summary']} |")

    lines.extend(["", "## Publication Figures (`artifacts/experiment_v2/figures/`)", ""])
    for f in fman.get("figures", []):
        lines.append(f"- **`{f['figure_id']}`** (SVG / PDF / 300-DPI PNG): {f['caption']}")

    lines.extend(
        [
            "",
            "## Reproducibility Command (Windows PowerShell)",
            "",
            "```powershell",
            ".\\.venv\\Scripts\\python.exe -m dtsec.cli run-all --config configs/experiment_v2.yaml",
            "```",
            "",
            "## Source Data Hashes",
            "",
        ]
    )
    for k, v in s2.get("source_hashes", {}).items():
        lines.append(f"- `{k}`: `{v}`")

    out = r_dir / "experiment_report_v2.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote V2 experiment report: {out}")
    return out
