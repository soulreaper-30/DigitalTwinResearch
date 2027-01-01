"""End-to-end typed pipeline orchestrator calling Stages 1-5 in sequence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from dtsec.config import load_experiment_config, resolve_path
from dtsec.data.audit import run_dataset_audit
from dtsec.data.download import download_batadal_files
from dtsec.logging_utils import JsonlEventLogger, utc_now_iso
from dtsec.scenarios.runner import run_scenarios
from dtsec.stage1.network import build_stage1_artifacts
from dtsec.stage2.pipeline import evaluate_detectors, train_and_freeze_detectors
from dtsec.stage4.evaluate import run_policy_evaluation


def run_pipeline(
    config_path: str | Path = "configs/experiment.yaml",
    stages: list[int] | None = None,
    download: bool = False,
) -> dict[str, Any]:
    """Run all implemented stages (or explicit partial subset labeled as partial)."""
    cfg = load_experiment_config(config_path)
    logs_dir = resolve_path(cfg, cfg["paths"]["artifacts_logs"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    logs_dir.mkdir(parents=True, exist_ok=True)
    metrics_dir.mkdir(parents=True, exist_ok=True)

    run_id = f"RUN-PIPE-{utc_now_iso().replace(':', '').replace('-', '')[:15]}"
    logger = JsonlEventLogger(logs_dir / f"{run_id}_pipeline.jsonl", run_id=run_id)
    selected = stages if stages else [1, 2, 3, 4, 5]
    is_partial = stages is not None and set(selected) != {1, 2, 3, 4, 5}

    summary: dict[str, Any] = {
        "run_id": run_id,
        "started_at_utc": utc_now_iso(),
        "run_mode": "partial" if is_partial else "end_to_end_software_in_the_loop",
        "stages_requested": selected,
        "stage_statuses": {},
    }

    if download:
        download_batadal_files(config_path)
    audit = run_dataset_audit(config_path)
    logger.log(stage="data", component="dataset_audit", decision="PASS", reason=f"Audited {len(audit['datasets'])} CSV(s)")

    if 1 in selected:
        s1 = build_stage1_artifacts(config_path)
        summary["stage_statuses"]["stage1"] = "IMPLEMENTED_AND_EXECUTED"
        logger.log(stage="stage1", component="wntr_asset_graph", decision="PASS", reason="C-Town INP loaded and mapped", details=s1["counts"])
    else:
        summary["stage_statuses"]["stage1"] = "SKIPPED"

    if 2 in selected:
        train_and_freeze_detectors(config_path)
        eval_cal = evaluate_detectors(config_path, split="calibration")
        eval_t2 = evaluate_detectors(config_path, split="train2")
        eval_test = evaluate_detectors(config_path, split="test")
        summary["stage_statuses"]["stage2"] = (
            "IMPLEMENTED_AND_EXECUTED" if eval_test["labels_available"] else "PARTIAL_PENDING_SCHEDULE_LABELS"
        )
        logger.log(
            stage="stage2",
            component="detectors",
            decision="PASS" if eval_test["labels_available"] else "PARTIAL",
            reason="Frozen M1/M2/M3-fallback evaluated",
            details={"test_labels_available": eval_test["labels_available"], "cal_rows": len(eval_cal["metrics"]), "t2_rows": len(eval_t2["metrics"])},
        )
    else:
        summary["stage_statuses"]["stage2"] = "SKIPPED"

    if 4 in selected:
        pol = run_policy_evaluation(config_path)
        ok_pol = pol["opa_test_exit_code"] == 0 and pol["matrix_passed"] == pol["matrix_total"]
        summary["stage_statuses"]["stage4"] = "IMPLEMENTED_AND_EXECUTED" if ok_pol else "FAILED"
        logger.log(stage="stage4", component="opa_policy_gate", decision="PASS" if ok_pol else "FAIL", reason=f"matrix={pol['matrix_passed']}/{pol['matrix_total']}")
    else:
        summary["stage_statuses"]["stage4"] = "SKIPPED"

    if 3 in selected or 5 in selected:
        scen_rows = run_scenarios(config_path)
        passed = sum(1 for r in scen_rows if r["expected_outcome_met"])
        summary["stage_statuses"]["stage3"] = "IMPLEMENTED_AND_EXECUTED" if passed == len(scen_rows) else "FAILED"
        summary["stage_statuses"]["stage5"] = "IMPLEMENTED_AND_EXECUTED" if passed == len(scen_rows) else "FAILED"
        logger.log(stage="scenarios_3_4_5", component="scenario_runner", decision="PASS" if passed == len(scen_rows) else "FAIL", reason=f"{passed}/{len(scen_rows)} scenarios passed")

    summary["finished_at_utc"] = utc_now_iso()
    out_path = metrics_dir / "pipeline_run_summary.json"
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Regenerate summary figures, Mermaid source, and experiment_report.md from saved artifacts
    from dtsec.pipeline.report import generate_experiment_report
    generate_experiment_report(config_path)

    print(f"Pipeline run complete ({summary['run_mode']}): {summary['stage_statuses']}")
    return summary
