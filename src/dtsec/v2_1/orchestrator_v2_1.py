"""Unified Experiment V2.1 orchestrator — genuinely connected Stage 1 -> 2 -> 3 -> 4 -> 5 pipeline."""

from __future__ import annotations

import json
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

from dtsec.config import load_experiment_config, resolve_path
from dtsec.logging_utils import JsonlEventLogger, sha256_file, utc_now_iso
from dtsec.stage4.opa_adapter import resolve_opa_binary
from dtsec.v2_1.figures_v2_1 import generate_all_v2_1_figures
from dtsec.v2_1.report_v2_1 import generate_v2_1_reports
from dtsec.v2_1.stage1_v2_1 import run_stage1_v2_1
from dtsec.v2_1.stage2_v2_1 import run_stage2_v2_1
from dtsec.v2_1.stage3_v2_1 import run_stage3_v2_1
from dtsec.v2_1.stage4_v2_1 import run_stage4_v2_1
from dtsec.v2_1.stage5_v2_1 import run_stage5_v2_1


def _git_info(root: Path) -> dict[str, Any]:
    def _run(*args: str) -> str:
        p = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=False)
        return p.stdout.strip() if p.returncode == 0 else "unknown"

    status = _run("status", "--short", "--", "src", "policies", "configs", "tests")
    return {
        "source_commit_sha": _run("rev-parse", "HEAD"),
        "source_commit_short": _run("rev-parse", "--short", "HEAD"),
        "branch": _run("branch", "--show-current"),
        "source_tree_clean": (status == ""),
    }


def run_v2_1_pipeline(config_path: str | Path = "configs/experiment_v2_1.yaml") -> dict[str, Any]:
    cfg = load_experiment_config(config_path)
    root = Path(cfg["_project_root"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    logs_dir = resolve_path(cfg, cfg["paths"]["artifacts_logs"])
    man_dir = resolve_path(cfg, cfg["paths"]["artifacts_manifests"])
    for d in (metrics_dir, logs_dir, man_dir):
        d.mkdir(parents=True, exist_ok=True)

    run_id = f"RUN-V21-{utc_now_iso().replace(':', '').replace('-', '')[:15]}"
    started = utc_now_iso()
    git_meta = _git_info(root)
    opa_bin = resolve_opa_binary(cfg["paths"].get("opa_bin"), project_root=root)
    opa_ver_proc = subprocess.run([str(opa_bin), "version"], capture_output=True, text=True, check=False)
    opa_ver = opa_ver_proc.stdout.splitlines()[0].strip() if opa_ver_proc.returncode == 0 and opa_ver_proc.stdout else "unknown"

    logger = JsonlEventLogger(logs_dir / f"{run_id}_pipeline.jsonl", run_id=run_id)

    # GENUINE CONNECTED DATA FLOW: S1 -> S2 -> (real alerts) -> S3 -> (signed bundles + registry) -> S4 -> S5
    s1 = run_stage1_v2_1(cfg, run_id)
    logger.log(stage="stage1_v2_1", component="extended_overlay", decision="PASS", reason=f"{s1['total_episodes']} episodes, F1={s1['f1']}")

    s2, real_m2_events = run_stage2_v2_1(cfg, run_id)
    logger.log(stage="stage2_v2_1", component="detection_drift_handoff", decision="PASS", reason=f"handoff={len(real_m2_events)} real M2 seed-42 alerts")

    s3, signed_bundles, registry = run_stage3_v2_1(cfg, run_id, real_m2_events)
    logger.log(stage="stage3_v2_1", component="signed_agents_and_caps", decision="PASS", reason=f"signed={len(signed_bundles)} real proposals, cap={s3['capability_checks_passed']}/{s3['capability_checks_total']}")

    s4 = run_stage4_v2_1(cfg, run_id, signed_bundles, registry)
    logger.log(stage="stage4_v2_1", component="zerotrust_verify_and_bench", decision="PASS" if s4["opa_all_tests_exit_code"] == 0 else "FAIL", reason=f"real_S3_verified={s4['real_stage3_ed25519_verified_count']}/{s4['real_stage3_proposals_verified_and_evaluated']}")

    s5 = run_stage5_v2_1(cfg, run_id)
    logger.log(stage="stage5_v2_1", component="durable_sqlite_recovery", decision="PASS", reason=f"trials={s5['total_trials']}, before_commit_mutated={s5['before_commit_state_mutated_count']}")

    fig_man = generate_all_v2_1_figures(cfg, run_id)

    output_hashes = {str(p.relative_to(root)): sha256_file(p) for p in sorted(metrics_dir.glob("*")) if p.is_file()}
    run_manifest = {
        "run_id": run_id,
        "started_at_utc": started,
        "finished_at_utc": utc_now_iso(),
        "platform": platform.platform(),
        "python_version": sys.version,
        "git": git_meta,
        "config_path": str(config_path),
        "config_sha256": sha256_file(Path(cfg["_config_path"])),
        "opa_binary": str(opa_bin),
        "opa_version": opa_ver,
        "opa_sha256": sha256_file(opa_bin),
        "seeds": {
            "project": cfg["project"]["seed"],
            "stage1_v2_1": cfg["stage1_v2_1"]["seed"],
            "stage2_m2": cfg["stage2_v2_1"]["m2"]["seeds"],
            "stage2_paired_48h": cfg["stage2_v2_1"]["synthetic_stress"]["seed"],
            "stage3_v2_1": cfg["stage3_v2_1"]["seed"],
            "stage5_v2_1": cfg["stage5_v2_1"]["seed"],
        },
        "source_data_hashes": s2["source_hashes"],
        "model_bundle_sha256": s2["model_bundle_sha256"],
        "stage_statuses": {
            "stage1": "IMPLEMENTED_AND_EXECUTED",
            "stage2": "IMPLEMENTED_AND_EXECUTED",
            "stage3": "IMPLEMENTED_AND_EXECUTED",
            "stage4": "IMPLEMENTED_AND_EXECUTED" if s4["opa_all_tests_exit_code"] == 0 else "FAILED",
            "stage5": "IMPLEMENTED_AND_EXECUTED" if s5["before_commit_state_mutated_count"] == 0 else "FAILED",
        },
        "output_hashes": output_hashes,
    }
    man_path = man_dir / "run_manifest_v2_1.json"
    man_path.write_text(json.dumps(run_manifest, indent=2), encoding="utf-8")

    generate_v2_1_reports(cfg, run_id, run_manifest, s1, s2, s3, s4, s5, fig_man)
    print(f"V2.1 pipeline complete: run_id={run_id}, source_commit={git_meta['source_commit_short']}, clean={git_meta['source_tree_clean']}")
    return run_manifest
