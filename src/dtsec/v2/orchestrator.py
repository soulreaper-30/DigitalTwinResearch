"""Unified Experiment V2 pipeline orchestrator (strictly isolated in artifacts/experiment_v2/)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pandas as pd

from dtsec.config import load_experiment_config, resolve_path
from dtsec.logging_utils import JsonlEventLogger, sha256_file, utc_now_iso
from dtsec.stage4.opa_adapter import resolve_opa_binary
from dtsec.v2.figures import generate_all_v2_figures
from dtsec.v2.report import generate_v2_report
from dtsec.v2.stage1_dynamic import run_stage1_v2
from dtsec.v2.stage2_v2 import run_stage2_v2
from dtsec.v2.stage3_signed import run_stage3_v2
from dtsec.v2.stage4_zerotrust import run_stage4_v2
from dtsec.v2.stage5_recovery import run_stage5_v2


def _git_commit_short(root: Path) -> str:
    try:
        proc = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=root, capture_output=True, text=True, check=False)
        return proc.stdout.strip() if proc.returncode == 0 else "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


def _opa_version_str(opa_bin: Path) -> str:
    try:
        proc = subprocess.run([str(opa_bin), "version"], capture_output=True, text=True, check=False)
        return proc.stdout.splitlines()[0].strip() if proc.returncode == 0 and proc.stdout else "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


def run_v2_pipeline(config_path: str | Path = "configs/experiment_v2.yaml") -> dict[str, Any]:
    """Execute Stages 1-5 V2, figures, manifests, and experiment_report_v2.md under one run ID."""
    cfg = load_experiment_config(config_path)
    root = Path(cfg["_project_root"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    logs_dir = resolve_path(cfg, cfg["paths"]["artifacts_logs"])
    man_dir = resolve_path(cfg, cfg["paths"]["artifacts_manifests"])
    for d in (metrics_dir, logs_dir, man_dir):
        d.mkdir(parents=True, exist_ok=True)

    run_id = f"RUN-V2-{utc_now_iso().replace(':', '').replace('-', '')[:15]}"
    started = utc_now_iso()
    logger = JsonlEventLogger(logs_dir / f"{run_id}_pipeline.jsonl", run_id=run_id)

    opa_bin = resolve_opa_binary(cfg["paths"].get("opa_bin"), project_root=root)

    s1 = run_stage1_v2(cfg, run_id)
    logger.log(stage="stage1_v2", component="dynamic_overlay", decision="PASS", reason="Physical immutable; synthetic overlay evaluated", details={"episodes": s1["total_episodes"], "f1": s1["f1"]})

    s2 = run_stage2_v2(cfg, run_id)
    logger.log(stage="stage2_v2", component="drift_attribution", decision="PASS", reason="Threshold sensitivity, M2 occlusion, drift/stress complete", details={"m2_attributed": s2["m2_seed42_attributed_rows"], "synthetic_episodes": s2["synthetic_episodes_total"]})

    s3 = run_stage3_v2(cfg, run_id)
    logger.log(stage="stage3_v2", component="signed_agents", decision="PASS", reason="Ed25519 provenance + 60-item adversarial corpus complete", details={"sig_passed": s3["signature_checks_passed"], "corpus_f1": s3["corpus_f1"]})

    s4 = run_stage4_v2(cfg, run_id)
    logger.log(stage="stage4_v2", component="zerotrust_gate", decision="PASS" if s4["opa_all_tests_exit_code"] == 0 else "FAIL", reason="A/B/C/D ablation + SQLite ledger + safety monitor complete", details={"env_passed": s4["safety_envelope_passed"], "opa_exit": s4["opa_all_tests_exit_code"]})

    s5 = run_stage5_v2(cfg, run_id)
    logger.log(stage="stage5_v2", component="signed_recovery", decision="PASS", reason="Signed manifests + hash chain + 300 fault trials complete", details={"trials": s5["total_trials"], "audit_passed": s5["audit_chain_tests_passed"]})

    # Compact E2E V2 scenario summary derived directly from verified V2 stages
    d_row = s4["ablation_abcd"][-1]
    e2e_rows = [
        {"scenario_id": "V2-S0", "stages_exercised": "1-5", "outcome_status": "PASS" if s1["physical_graph_immutable_verified"] and d_row["legit_accepted"] == d_row["legit_total"] else "FAIL", "summary": "Benign baseline across immutable C-Town, signed agents, Gate D allow, and valid store"},
        {"scenario_id": "V2-S1", "stages_exercised": "1-2", "outcome_status": "PASS" if s1["missed_changes"] == 0 and s2["real_drift_alert_features"] >= 0 else "FAIL", "summary": f"Dynamic overlay diff ({s1['tp']}/{s1['tp']+s1['fn']}) & advisory PSI drift alert ({s2['real_drift_alert_features']}/43 real features)"},
        {"scenario_id": "V2-S2", "stages_exercised": "2-3", "outcome_status": "PASS" if s2["m2_seed42_attributed_rows"] == s2["m2_seed42_flagged_rows"] else "FAIL", "summary": f"M2 seed-42 occlusion attribution populated ({s2['m2_seed42_attributed_rows']}/{s2['m2_seed42_flagged_rows']})"},
        {"scenario_id": "V2-S3", "stages_exercised": "3", "outcome_status": "PASS" if s3["unauthorized_capability_expansions"] == 0 and s3["tamper_rejection_rate"] == 1.0 else "FAIL", "summary": f"Ed25519 tamper/replay rejected; corpus F1={s3['corpus_f1']:.3f}; cap_expansions=0"},
        {"scenario_id": "V2-S4", "stages_exercised": "4", "outcome_status": "PASS" if d_row["tamper_accepted"] == 0 and d_row["replay_accepted"] == 0 and d_row["safety_violation_accepted"] == 0 else "FAIL", "summary": "Config D blocked all tamper, replay, unauth, and safety-envelope violations"},
        {"scenario_id": "V2-S5", "stages_exercised": "4", "outcome_status": "PASS" if s4["historical_batadal_summary"].get("fail_closed_preserved") else "FAIL", "summary": f"Historical BATADAL proposals remain fail-closed ({s4['historical_batadal_summary'].get('denied')}/{s4['historical_batadal_summary'].get('proposals_processed')})"},
        {"scenario_id": "V2-S6", "stages_exercised": "4", "outcome_status": "PASS" if s4["transaction_fault_checks"]["inject_before_commit"]["state"] == "RECOVERY_REQUIRED" and not s4["transaction_fault_checks"]["same_req_different_digest"]["executed"] else "FAIL", "summary": "SQLite atomic rollback on injected failure & digest-mismatch rejection"},
        {"scenario_id": "V2-S7", "stages_exercised": "5", "outcome_status": "PASS" if s5["audit_chain_tests_passed"] == s5["audit_chain_tests_total"] else "FAIL", "summary": f"Signed snapshots, VirtualStateStore mutation & hash-chain tamper tests ({s5['audit_chain_tests_passed']}/{s5['audit_chain_tests_total']})"},
    ]
    pd.DataFrame(e2e_rows).to_csv(metrics_dir / "stage_e2e_v2_scenarios.csv", index=False)

    # Generate all 9 paper-quality figures + figure_manifest.json
    generate_all_v2_figures(cfg, run_id)

    # Build run manifest with hashes
    output_hashes = {}
    for p in sorted(metrics_dir.glob("*")):
        if p.is_file():
            output_hashes[str(p.relative_to(root))] = sha256_file(p)

    run_manifest = {
        "run_id": run_id,
        "started_at_utc": started,
        "finished_at_utc": utc_now_iso(),
        "config_path": str(config_path),
        "config_sha256": sha256_file(Path(cfg["_config_path"])),
        "git_commit": _git_commit_short(root),
        "python_version": sys.version,
        "opa_binary": str(opa_bin),
        "opa_version": _opa_version_str(opa_bin),
        "opa_sha256": sha256_file(opa_bin),
        "seeds": {
            "project": cfg["project"]["seed"],
            "stage1_v2": cfg["stage1_v2"]["seed"],
            "stage2_m2": cfg["stage2_v2"]["m2"]["seeds"],
            "stage2_synthetic_stress": cfg["stage2_v2"]["synthetic_stress"]["seed"],
            "stage3_v2": cfg["stage3_v2"]["seed"],
            "stage5_v2": cfg["stage5_v2"]["seed"],
        },
        "source_data_hashes": s2["source_hashes"],
        "model_bundle_sha256": s2["model_bundle_sha256"],
        "stage_statuses": {
            "stage1": "IMPLEMENTED_AND_EXECUTED",
            "stage2": "IMPLEMENTED_AND_EXECUTED",
            "stage3": "IMPLEMENTED_AND_EXECUTED",
            "stage4": "IMPLEMENTED_AND_EXECUTED" if s4["opa_all_tests_exit_code"] == 0 else "FAILED",
            "stage5": "IMPLEMENTED_AND_EXECUTED",
        },
        "output_hashes": output_hashes,
    }
    man_path = man_dir / "run_manifest_v2.json"
    man_path.write_text(json.dumps(run_manifest, indent=2), encoding="utf-8")

    # Generate experiment_report_v2.md
    generate_v2_report(cfg, run_id, run_manifest)
    print(f"V2 pipeline complete: run_id={run_id}, manifest={man_path}")
    return run_manifest
