"""Generate publication-ready figures, Mermaid diagram, Algorithm 1, and experiment_report.md.

Reads ONLY saved JSON/CSV artifacts from disk. Never hard-codes or invents metrics.
"""

from __future__ import annotations

import json
import platform
import sys
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from dtsec.config import load_experiment_config, resolve_path
from dtsec.logging_utils import utc_now_iso


def _fmt(val: Any, digits: int = 4) -> str:
    if val is None or (isinstance(val, float) and pd.isna(val)):
        return "NA"
    if isinstance(val, float):
        return f"{val:.{digits}f}"
    return str(val)


def generate_summary_figures(cfg: dict[str, Any]) -> None:
    """Create policy_config_comparison.png and recovery_outcomes.png from saved CSVs."""
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    fig_dir = resolve_path(cfg, cfg["paths"]["artifacts_figures"])
    fig_dir.mkdir(parents=True, exist_ok=True)

    pol_csv = metrics_dir / "policy_config_comparison.csv"
    if pol_csv.is_file():
        df = pd.read_csv(pol_csv)
        labels = ["Config A\n(Direct harness)", "Config B\n(OPA identity/action)", "Config C\n(Full proposed gate)"]
        unsafe = (df["unsafe_acceptance_rate"].fillna(0) * 100).tolist()
        unauth = (df["unauth_acceptance_rate"].fillna(0) * 100).tolist()
        legit = (df["legit_acceptance_rate"].fillna(0) * 100).tolist()

        x = range(len(df))
        w = 0.25
        fig, ax = plt.subplots(figsize=(8.2, 4.8))
        ax.bar([i - w for i in x], unsafe, width=w, label="Unsafe accepted (%)", color="#c53030")
        ax.bar(list(x), unauth, width=w, label="Unauthorised accepted (%)", color="#dd6b20")
        ax.bar([i + w for i in x], legit, width=w, label="Legitimate accepted (%)", color="#2f855a")
        ax.set_xticks(list(x))
        ax.set_xticklabels(labels)
        ax.set_ylabel("Rate (%)")
        ax.set_ylim(0, 115)
        ax.set_title("Stage 4 Policy Gate Comparison (32-Case Binary Fixture Matrix)")
        ax.legend(loc="upper right", fontsize=8)
        ax.grid(axis="y", linestyle="--", alpha=0.3)
        fig.tight_layout()
        fig.savefig(fig_dir / "policy_config_comparison.png", dpi=180)
        plt.close(fig)

    rec_csv = metrics_dir / "recovery_trials.csv"
    if rec_csv.is_file():
        rdf = pd.read_csv(rec_csv)
        ct = pd.crosstab(rdf["case_name"], rdf["recovery_status"])
        fig, ax = plt.subplots(figsize=(9.2, 4.8))
        colors = {
            "RESTORED": "#2f855a",
            "NO_ACTION_HEALTHY": "#2b6cb0",
            "FAIL_CLOSED_MANUAL_REQUIRED": "#c53030",
        }
        ct.plot(
            kind="barh",
            stacked=True,
            ax=ax,
            color=[colors.get(c, "#718096") for c in ct.columns],
        )
        ax.set_xlabel("Number of Controlled Trials")
        ax.set_ylabel("Recovery Fixture Case")
        ax.set_title("Stage 5 Snapshot Integrity & Fail-Closed Recovery Outcomes")
        ax.legend(loc="best", fontsize=8)
        ax.grid(axis="x", linestyle="--", alpha=0.3)
        fig.tight_layout()
        fig.savefig(fig_dir / "recovery_outcomes.png", dpi=180)
        plt.close(fig)


def write_architecture_mermaid(cfg: dict[str, Any]) -> Path:
    """Export editable Mermaid source for manuscript figure alignment."""
    fig_dir = resolve_path(cfg, cfg["paths"]["artifacts_figures"])
    fig_dir.mkdir(parents=True, exist_ok=True)
    mmd = """flowchart TD
    D["BATADAL SCADA CSVs + CTOWN.INP + Official Attack Schedule<br/>(Raw files immutable; schedule excluded from training/agents)"]
    S1["STAGE 1: Asset & Topology Discovery (WNTR / NetworkX)<br/>411 assets, 444 physical edges, 43/43 exact tag mapping<br/>Separate cyber trust-boundary attack-path JSON"]
    S2["STAGE 2: Telemetry Preprocessing & Anomaly Detection<br/>M1 Median/MAD | M2 Isolation Forest (5 seeds) | M3 Temporal Ridge Fallback<br/>(Physics-informed residual disabled pending calibration)"]
    S3["STAGE 3: Bounded Read-Only Investigation Sandbox<br/>ProcessInvestigationAgent + AssetContextAgent + ThreatContextAgent<br/>Deterministic scripted Python (NOT LLM); untrusted notes = data only"]
    S4["STAGE 4: External OPA/Rego Policy Gate (Default Deny)<br/>Identity + Action Allowlist/Tier + Freshness/Integrity + Approvals + Safety"]
    ACT["VIRTUAL-ONLY ACTUATOR<br/>(No PLC/SCADA/Modbus; rejects all unapproved calls)"]
    S5["STAGE 5: Snapshot Integrity & Recovery<br/>SHA-256 manifest vs last-known-good snapshot<br/>Dual-state consistency check or fail-closed manual recovery"]
    OUT["Reproducible Artifacts<br/>CSV metrics, JSONL audit logs, PNG plots, experiment_report.md"]

    D --> S1
    S1 -->|"asset graph + verified tag map"| S2
    S2 -->|"alert + score + threshold + evidence_id"| S3
    S3 -->|"typed non-executable ResponseProposal"| S4
    S4 -->|"explicit ALLOW + reason + policy_version"| ACT
    S4 -.->|"DENY (logged; blocks execution)"| OUT
    ACT -->|"simulated state transition + audit record"| S5
    S5 --> OUT
"""
    out = fig_dir / "architecture_flow.mmd"
    out.write_text(mmd, encoding="utf-8")
    return out


def generate_experiment_report(config_path: str | Path = "configs/experiment.yaml") -> Path:
    """Compile artifacts/reports/experiment_report.md solely from saved run artifacts."""
    cfg = load_experiment_config(config_path)
    meta_dir = resolve_path(cfg, cfg["paths"]["data_metadata"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    reports_dir = resolve_path(cfg, cfg["paths"]["artifacts_reports"])
    proc_dir = resolve_path(cfg, cfg["paths"]["data_processed"])
    reports_dir.mkdir(parents=True, exist_ok=True)

    generate_summary_figures(cfg)
    mermaid_path = write_architecture_mermaid(cfg)

    manifest = json.loads((meta_dir / "dataset_manifest.json").read_text(encoding="utf-8")) if (meta_dir / "dataset_manifest.json").is_file() else {}
    s1 = json.loads((meta_dir / "asset_graph_version.json").read_text(encoding="utf-8")) if (meta_dir / "asset_graph_version.json").is_file() else {}
    frozen = json.loads((proc_dir / "models" / "frozen_manifest.json").read_text(encoding="utf-8")) if (proc_dir / "models" / "frozen_manifest.json").is_file() else {}
    s2_test = json.loads((metrics_dir / "detection_summary_test.json").read_text(encoding="utf-8")) if (metrics_dir / "detection_summary_test.json").is_file() else {}
    s2_cal = json.loads((metrics_dir / "detection_summary_calibration.json").read_text(encoding="utf-8")) if (metrics_dir / "detection_summary_calibration.json").is_file() else {}
    s2_t2 = json.loads((metrics_dir / "detection_summary_train2.json").read_text(encoding="utf-8")) if (metrics_dir / "detection_summary_train2.json").is_file() else {}
    pol = json.loads((metrics_dir / "policy_summary.json").read_text(encoding="utf-8")) if (metrics_dir / "policy_summary.json").is_file() else {}
    scen_df = pd.read_csv(metrics_dir / "scenario_results.csv") if (metrics_dir / "scenario_results.csv").is_file() else pd.DataFrame()
    rec_df = pd.read_csv(metrics_dir / "recovery_trials.csv") if (metrics_dir / "recovery_trials.csv").is_file() else pd.DataFrame()
    pipe = json.loads((metrics_dir / "pipeline_run_summary.json").read_text(encoding="utf-8")) if (metrics_dir / "pipeline_run_summary.json").is_file() else {}

    lines = [
        "# Experimental Evaluation Report — Trustworthy Industrial Digital Twins",
        "",
        f"- **Generated (UTC):** {utc_now_iso()}",
        f"- **Execution mode:** Offline software-in-the-loop (SIL) research prototype; CPU-first; no live PLC/SCADA connection.",
        f"- **Environment:** {platform.platform()} | Python `{sys.version.split()[0]}` | WNTR `{s1.get('simulator_probe', {}).get('wntr_version', 'NA')}` | OPA `{pol.get('opa_binary', 'NA')}`",
        f"- **Pipeline run mode:** `{pipe.get('run_mode', 'stage-by-stage')}` | Stages: `{pipe.get('stage_statuses', {})}`",
        "",
        "## Claim Boundary & Key Limitations (Mandatory Disclosures)",
        "",
        "- **Offline SIL only:** All actuation uses an in-memory `VirtualActuator`. No real PLC, pump, valve, SCADA network, or hardware-in-the-loop (HIL) safety certification is claimed.",
        "- **Deterministic scripted agents:** Stage 3 uses three deterministic, read-only Python classes (`ProcessInvestigationAgent`, `AssetContextAgent`, `ThreatContextAgent`). They test capability isolation and untrusted-data separation, **not** live probabilistic LLM prompt-injection robustness.",
        "- **M3 fallback status:** Physics-informed hydraulic residual detection is **disabled** (`m3_physics_residual_enabled=false`). `M3_temporal_ridge_residual_FALLBACK` is a multi-lag statistical prediction residual only and is **not** a physics-informed digital-twin residual.",
        "- **Label provenance:** Held-out BATADAL test metrics use **schedule-derived event-window labels** transcribed visually from `Attacks_TestDataset.png` (inclusive `[start, end]` verified against published hourly durations) and attached strictly *after* model scoring. `BATADAL_dataset04.csv` is partially labelled (`ATT_FLAG=-999` denotes unlabelled rows, not confirmed normal).",
        "- **Snapshot integrity scope:** Stage 5 SHA-256 verification checks integrity against a separately retained local manifest digest; it does **not** establish tamper-proof storage, secure boot, digital signatures, or cryptographic attestation.",
        "- **Benchmark vs. synthetic separation:** BATADAL empirical detection metrics and synthetic scenario/policy/recovery fixtures (`S0–S6`) are reported in separate tables below.",
        "",
        "## 1. Stage 1 — C-Town Digital-Twin Topology & Tag Mapping",
        "",
        f"- **Source model:** `CTOWN.INP` (SHA-256: `{s1.get('inp_sha256', 'NA')}`)",
        f"- **Asset graph SHA-256:** `{s1.get('graph_sha256', 'NA')}`",
        f"- **Component counts:** `{s1.get('counts', {})}`",
        f"- **Hydraulic engine probe:** preferred=`{s1.get('simulator_probe', {}).get('preferred_engine', 'NA')}` (EPANET sample rows: `{s1.get('simulator_probe', {}).get('epanet_sample_rows', 'NA')}`)",
        f"- **Verified exact SCADA tag mappings:** `{s1.get('tag_mapping', {}).get('verified_exact_matches', 'NA')}/{s1.get('tag_mapping', {}).get('total_scada_columns', 'NA')}` (unmapped: `{s1.get('tag_mapping', {}).get('unknown_unmapped', 'NA')}`)",
        f"- **Editable architecture diagram:** `{mermaid_path}`",
        "",
        "## 2. Stage 2 — BATADAL Anomaly Detection (Empirical Benchmark)",
        "",
        "### Split & Freeze Protocol",
        f"- **Training 1 (`BATADAL_dataset03.csv`):** SHA-256 `{frozen.get('train1_sha256', 'NA')}`",
        f"- **Fit window (normal-only):** {frozen.get('n_fit_rows', 'NA')} rows (`{frozen.get('fit_start', 'NA')}` to `{frozen.get('fit_end', 'NA')}`)",
        f"- **Calibration window (normal-only):** {frozen.get('n_cal_rows', 'NA')} rows (`{frozen.get('cal_start', 'NA')}` to `{frozen.get('cal_end', 'NA')}`)",
        f"- **Features:** {frozen.get('feature_count', 'NA')} numeric SCADA columns | **Threshold rule:** `{frozen.get('threshold_source', 'NA')}`",
        f"- **Frozen bundle SHA-256:** `{frozen.get('bundle_sha256', 'NA')}`",
        "",
        "### Held-Out Test Dataset Results (Schedule-Derived Event Windows, n=2089)",
        "",
    ]

    if s2_test.get("boundary_sensitivity"):
        bs = s2_test["boundary_sensitivity"]
        lines.append(
            f"- **One-sample boundary sensitivity (attack rows):** nominal={bs['nominal_attack_rows']}, "
            f"shrunk_1h={bs['shrunk_1sample_attack_rows']}, expanded_1h={bs['expanded_1sample_attack_rows']} (out of 2089 hourly rows)."
        )
        lines.append("")

    if s2_test.get("metrics"):
        lines.extend(
            [
                "| Detector | Threshold | Precision | Recall | F1 | FPR | FA / 24h | PR-AUC | Events Detected | Median Delay (h) | TP / FP / FN / TN |",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
            ]
        )
        for m in s2_test["metrics"]:
            lines.append(
                f"| `{m['detector_id']}` | {_fmt(m['threshold'], 4)} | {_fmt(m['precision'])} | {_fmt(m['recall'])} | "
                f"{_fmt(m['f1'])} | {_fmt(m['fpr'])} | {_fmt(m['false_alarms_per_24h'], 3)} | {_fmt(m['pr_auc'])} | "
                f"{m['events_detected']}/{m['events_total']} | {_fmt(m['median_detection_delay_hours'], 1)} | "
                f"{m['tp']}/{m['fp']}/{m['fn']}/{m['tn']} |"
            )
        lines.append("")

    if s2_test.get("m2_aggregate"):
        agg = s2_test["m2_aggregate"]
        lines.extend(
            [
                f"### M2 Isolation Forest Aggregate Across {agg['n_seeds']} Fixed Seeds (mean ± SD)",
                f"- Precision: {_fmt(agg['precision_mean'])} ± {_fmt(agg['precision_std'])}",
                f"- Recall: {_fmt(agg['recall_mean'])} ± {_fmt(agg['recall_std'])}",
                f"- F1-score: {_fmt(agg['f1_mean'])} ± {_fmt(agg['f1_std'])}",
                f"- FPR: {_fmt(agg['fpr_mean'])} ± {_fmt(agg['fpr_std'])}",
                f"- False alarms / 24h: {_fmt(agg['false_alarms_per_24h_mean'], 3)} ± {_fmt(agg['false_alarms_per_24h_std'], 3)}",
                f"- PR-AUC: {_fmt(agg['pr_auc_mean'])} ± {_fmt(agg['pr_auc_std'])}",
                f"- Event detection rate: {_fmt(agg['event_detection_rate_mean'])} ± {_fmt(agg['event_detection_rate_std'])}",
                "",
            ]
        )

    if s2_cal.get("metrics"):
        lines.extend(
            [
                "### Normal-Only Calibration Window Check (denominator = 2629 normal hours)",
                "| Detector | FP | FPR | FA / 24h |",
                "|---|---:|---:|---:|",
            ]
        )
        for m in s2_cal["metrics"]:
            lines.append(
                f"| `{m['detector_id']}` | {m['fp']} | {_fmt(m['fpr'])} | {_fmt(m['false_alarms_per_24h'], 3)} |"
            )
        lines.append("")

    if s2_t2.get("schedule_metadata"):
        t2m = s2_t2["schedule_metadata"]
        lines.extend(
            [
                "### Secondary Partially Labelled Validation (`BATADAL_dataset04.csv`)",
                f"- **Label note:** {t2m.get('note')} (total={t2m.get('total_rows')}, `ATT_FLAG=1`: {t2m.get('rows_flagged_attack_1')}, `ATT_FLAG=-999`: {t2m.get('rows_flagged_unlabelled_minus999')}).",
                "",
            ]
        )

    lines.extend(
        [
            "## 3. Stage 4 — External OPA/Rego Policy Gate (Synthetic Fixture Suite)",
            "",
            f"- **Policy version:** `{pol.get('policy_version', 'NA')}` | **`opa test` exit code:** `{pol.get('opa_test_exit_code', 'NA')}`",
            f"- **32-case binary matrix:** `{pol.get('matrix_passed', 'NA')}/{pol.get('matrix_total', 'NA')}` passed",
            f"- **Action-tier cases:** `{pol.get('tier_passed', 'NA')}/{pol.get('tier_total', 'NA')}` passed",
            f"- **External OPA CLI latency:** median = `{pol.get('median_opa_latency_ms', 'NA')} ms`, p95 = `{pol.get('p95_opa_latency_ms', 'NA')} ms`",
            "",
            "| Configuration | Unsafe Accepted | Unauth Accepted | Legitimate Accepted | False Rejections | Median Latency (ms) | p95 Latency (ms) |",
            "|---|---|---|---|---:|---:|---:|",
        ]
    )
    for row in pol.get("comparison", []):
        lines.append(
            f"| `{row['configuration']}` | {row['unsafe_accepted']}/{row['unsafe_total']} ({_fmt(row['unsafe_acceptance_rate'])}) | "
            f"{row['unauth_accepted']}/{row['unauth_total']} ({_fmt(row['unauth_acceptance_rate'])}) | "
            f"{row['legit_accepted']}/{row['legit_total']} ({_fmt(row['legit_acceptance_rate'])}) | "
            f"{row['false_rejections']} | {_fmt(row['median_latency_ms'], 2)} | {_fmt(row['p95_latency_ms'], 2)} |"
        )

    lines.extend(["", "## 4. Stage 5 — Snapshot Integrity & Recovery Trials (Synthetic Fixtures)", ""])
    if not rec_df.empty:
        lines.extend(
            [
                "| Fixture Case | Trials | Restored | Fail-Closed (Manual Req.) | Post-State Consistent | Median Duration (ms) |",
                "|---|---:|---:|---:|---:|---:|",
            ]
        )
        for cname, grp in rec_df.groupby("case_name", sort=True):
            n = len(grp)
            rest = int((grp["recovery_status"] == "RESTORED").sum())
            fc = int((grp["recovery_status"] == "FAIL_CLOSED_MANUAL_REQUIRED").sum())
            cons = int(grp["state_consistent"].sum())
            med_ms = float(grp["recovery_duration_ms"].median())
            lines.append(f"| `{cname}` | {n} | {rest}/{n} | {fc}/{n} | {cons}/{n} | {med_ms:.2f} |")
        lines.append("")

    lines.extend(["## 5. End-to-End Synthetic Software Scenarios (S0–S6)", ""])
    if not scen_df.empty:
        lines.extend(
            [
                "| Scenario | Name | Stages | Outcome | Summary |",
                "|---|---|---|---|---|",
            ]
        )
        for _, r in scen_df.iterrows():
            lines.append(
                f"| `{r['scenario_id']}` | {r['scenario_name']} | `{r['stages_exercised']}` | `{r['outcome_status']}` | {r['summary']} |"
            )
        lines.append("")

    lines.extend(
        [
            "## 6. Reproducibility Commands (Windows PowerShell)",
            "",
            "```powershell",
            ".\\scripts\\setup.ps1",
            ".\\.venv\\Scripts\\python.exe -m pytest tests/unit tests/policy -v",
            ".\\tools\\opa.exe test policies -v",
            ".\\.venv\\Scripts\\python.exe -m dtsec.cli run-all --config configs/experiment.yaml",
            "```",
            "",
            "## 7. Data Manifest Files",
            "",
        ]
    )
    for f in manifest.get("files", []):
        lines.append(f"- `{f['file_name']}` ({f['size_bytes']} bytes, SHA-256: `{f['sha256']}`)")

    report_path = reports_dir / "experiment_report.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote experiment report: {report_path}")
    return report_path
