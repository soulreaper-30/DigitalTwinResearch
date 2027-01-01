"""End-to-end typed pipeline orchestrator calling Stages 1-5 in sequence."""

from __future__ import annotations
import csv

from dtsec.stage3.batadal_integration import run_investigation
from dtsec.stage4.batadal_authorization import run_authorization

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

    # ---------------------------------------------------------
    # STAGE 3: Actual BATADAL detection-to-agent investigation
    # ---------------------------------------------------------
    if 3 in selected:
        s3 = run_investigation(
            split="test",
            limit=0,
        )

        s3_processed = int(s3["records_processed"])
        s3_expected = int(s3["records_after_detector_filter"])

        s3_ok = (
            s3_processed > 0
            and s3_processed == s3_expected
        )

        summary["stage_statuses"]["stage3"] = (
            "IMPLEMENTED_AND_EXECUTED" if s3_ok else "FAILED"
        )

        summary["stage3_batadal"] = {
            "records_available": s3["available_detection_records"],
            "records_processed": s3_processed,
            "proposals_generated": s3_processed,
            "detector_counts": s3["detector_counts"],
            "assets_loaded": s3["asset_snapshots_loaded"],
            "verified_mappings": s3["asset_audit"]["verified_exact_mappings"],
            "records_without_feature_attribution": s3["records_without_feature_attribution"],
            "ground_truth_labels_supplied": False,
            "cryptographic_signature_verified": False,
            "live_freshness_asserted": False,
        }

        logger.log(
            stage="stage3",
            component="batadal_read_only_investigation",
            decision="PASS" if s3_ok else "FAIL",
            reason=(
                f"BATADAL investigation: "
                f"{s3_processed}/{s3_expected}; "
                f"proposals={s3_processed}"
            ),
            details=summary["stage3_batadal"],
        )
    else:
        summary["stage_statuses"]["stage3"] = "SKIPPED"

    # ---------------------------------------------------------
    # STAGE 4: Policy evaluation + actual proposal authorization
    # ---------------------------------------------------------
    if 4 in selected:
        # A. Existing 41-fixture policy comparison
        pol = run_policy_evaluation(config_path)

        policy_ok = (
            pol["opa_test_exit_code"] == 0
            and pol["matrix_total"] > 0
            and pol["matrix_passed"] == pol["matrix_total"]
            and pol["tier_total"] > 0
            and pol["tier_passed"] == pol["tier_total"]
        )

        # B. Actual Stage 3 coordinator proposals through OPA
        auth = run_authorization(
            split="test",
            limit=0,
        )

        auth_processed = int(auth["proposals_processed"])
        auth_available = int(auth["available_proposals"])

        auth_complete = (
            auth_processed > 0
            and auth_processed == auth_available
            and auth["unique_request_ids"] == auth_processed
            and auth["allowed"] + auth["denied"] == auth_processed
            and auth["action_execution_performed"] is False
        )

        # Historical proposals must remain fail-closed because
        # required trust attestations were not established.
        historical_fail_closed = (
            auth["allowed"] == 0
            and auth["denied"] == auth_processed
        )

        stage4_ok = (
            policy_ok
            and auth_complete
            and historical_fail_closed
        )

        summary["stage_statuses"]["stage4"] = (
            "IMPLEMENTED_AND_EXECUTED" if stage4_ok else "FAILED"
        )

        summary["stage4_validation"] = {
            "policy_matrix_passed": pol["matrix_passed"],
            "policy_matrix_total": pol["matrix_total"],
            "tier_cases_passed": pol["tier_passed"],
            "tier_cases_total": pol["tier_total"],
            "historical_proposals_processed": auth_processed,
            "historical_proposals_allowed": auth["allowed"],
            "historical_proposals_denied": auth["denied"],
            "historical_fail_closed": historical_fail_closed,
            "unique_request_ids": auth["unique_request_ids"],
            "median_opa_latency_ms": auth["median_opa_latency_ms"],
            "p95_opa_latency_ms": auth["p95_opa_latency_ms"],
            "action_execution_performed": auth["action_execution_performed"],
        }

        logger.log(
            stage="stage4",
            component="opa_policy_and_batadal_authorization",
            decision="PASS" if stage4_ok else "FAIL",
            reason=(
                f"Matrix={pol['matrix_passed']}/{pol['matrix_total']}; "
                f"tier={pol['tier_passed']}/{pol['tier_total']}; "
                f"historical proposals={auth_processed}; "
                f"allowed={auth['allowed']}; denied={auth['denied']}"
            ),
            details=summary["stage4_validation"],
        )
    else:
        summary["stage_statuses"]["stage4"] = "SKIPPED"

    # ---------------------------------------------------------
    # STAGE 5: Synthetic software-in-the-loop recovery validation
    # ---------------------------------------------------------
    if 5 in selected:
        # Preserve the existing S0-S6 synthetic scenario suite.
        scen_rows = run_scenarios(config_path)

        scenario_passed = sum(
            1 for row in scen_rows
            if row["expected_outcome_met"]
        )

        # Only S0, S5 and S6 explicitly exercise Stage 5.
        stage5_scenarios = [
            row for row in scen_rows
            if row["scenario_id"] in {"S0", "S5", "S6"}
        ]

        stage5_scenarios_passed = sum(
            1 for row in stage5_scenarios
            if row["expected_outcome_met"]
        )

        # Inspect the repeated recovery experiment generated by
        # run_scenarios(), without treating all outcomes as RESTORED.
        recovery_path = metrics_dir / "recovery_trials.csv"
        recovery_rows: list[dict[str, str]] = []

        if recovery_path.is_file():
            with recovery_path.open(
                "r",
                encoding="utf-8-sig",
                newline="",
            ) as handle:
                recovery_rows = list(csv.DictReader(handle))

        expected_recovery_status = {
            "valid_snapshot_modified_twin": "RESTORED",
            "valid_snapshot_changed_config": "RESTORED",
            "tampered_snapshot_file": "FAIL_CLOSED_MANUAL_REQUIRED",
            "missing_manifest": "FAIL_CLOSED_MANUAL_REQUIRED",
            "inconsistent_snapshot_payload": "FAIL_CLOSED_MANUAL_REQUIRED",
        }

        recovery_cases_present = {
            row.get("case_name", "")
            for row in recovery_rows
        }

        recovery_outcomes_valid = (
            len(recovery_rows) > 0
            and set(expected_recovery_status).issubset(
                recovery_cases_present
            )
            and all(
                expected_recovery_status.get(row.get("case_name"))
                == row.get("recovery_status")
                for row in recovery_rows
            )
        )

        stage5_ok = (
            len(stage5_scenarios) == 3
            and stage5_scenarios_passed == 3
            and recovery_outcomes_valid
        )

        summary["stage_statuses"]["stage5"] = (
            "IMPLEMENTED_AND_EXECUTED" if stage5_ok else "FAILED"
        )

        summary["stage5_validation"] = {
            "synthetic_scenarios_total": len(scen_rows),
            "synthetic_scenarios_passed": scenario_passed,
            "stage5_scenarios_total": len(stage5_scenarios),
            "stage5_scenarios_passed": stage5_scenarios_passed,
            "recovery_trials": len(recovery_rows),
            "recovery_outcomes_validated": recovery_outcomes_valid,
            "validation_environment": "SYNTHETIC_SOFTWARE_IN_THE_LOOP",
            "physical_plant_execution": False,
        }

        logger.log(
            stage="stage5",
            component="synthetic_snapshot_recovery",
            decision="PASS" if stage5_ok else "FAIL",
            reason=(
                f"Stage 5 scenarios="
                f"{stage5_scenarios_passed}/{len(stage5_scenarios)}; "
                f"recovery trials={len(recovery_rows)}"
            ),
            details=summary["stage5_validation"],
        )
    else:
        summary["stage_statuses"]["stage5"] = "SKIPPED"
    summary["finished_at_utc"] = utc_now_iso()
    out_path = metrics_dir / "pipeline_run_summary.json"
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Regenerate summary figures, Mermaid source, and experiment_report.md from saved artifacts
    from dtsec.pipeline.report import generate_experiment_report
    generate_experiment_report(config_path)

    print(f"Pipeline run complete ({summary['run_mode']}): {summary['stage_statuses']}")
    return summary
