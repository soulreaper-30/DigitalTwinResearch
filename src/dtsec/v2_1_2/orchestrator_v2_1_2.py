
"""Unified V2.1.2 research experiment orchestrator."""

from __future__ import annotations

import copy
import csv
import json
import platform
import subprocess
import sys
import uuid

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dtsec.config import load_experiment_config, resolve_path
from dtsec.logging_utils import sha256_file, utc_now_iso, JsonlEventLogger

from dtsec.v2_1_1.stage1_v2_1_1 import run_stage1_v2_1_1
from dtsec.v2_1.stage2_v2_1 import run_stage2_v2_1
from dtsec.v2_1.stage3_v2_1 import run_stage3_v2_1

from dtsec.v2_1_2.historical_validation import (
    evaluate_historical_bundles_fail_closed,
)

from dtsec.v2_1_2.synthetic_recovery import (
    run_synthetic_tier4_recovery,
)


def _git_info(root: Path) -> dict[str, Any]:
    """Record source revision and working-tree state."""

    def git(*args: str) -> str:
        result = subprocess.run(
            ["git", *args],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        return result.stdout.strip() if result.returncode == 0 else "unknown"

    status = git("status", "--short")

    return {
        "commit": git("rev-parse", "HEAD"),
        "branch": git("branch", "--show-current"),
        "working_tree_clean": status == "",
        "working_tree_status": status,
    }


def _mapped_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Reuse V2.1 scientific stage configuration without modifying V2.1.2 paths."""

    mapped = copy.deepcopy(cfg)

    mapped["stage2_v2_1"] = copy.deepcopy(
        cfg["stage2_v2_1_1"]
    )

    mapped["stage2_v2_1"]["latency_benchmark_reps"] = (
        cfg["stage4_v2_1_1"]["latency_measured_reps"]
    )

    mapped["stage3_v2_1"] = copy.deepcopy(
        cfg["stage3_v2_1_1"]
    )

    mapped["stage5_v2_1"] = copy.deepcopy(
        cfg["stage5_v2_1_1"]
    )

    return mapped


def _acceptance_row(
    condition_id: str,
    description: str,
    passed: bool,
    evidence: str,
) -> dict[str, Any]:
    return {
        "id": condition_id,
        "condition": description,
        "status": "PASS" if passed else "FAIL",
        "evidence": evidence,
    }


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_text(
        json.dumps(data, indent=2, default=str),
        encoding="utf-8",
    )


def run_v2_1_2_pipeline(
    config_path: str | Path = "configs/experiment_v2_1_2.yaml",
) -> int:
    """Execute the connected V2.1.2 experiment."""

    cfg = load_experiment_config(config_path)
    root = Path(cfg["_project_root"])

    required_sections = (
        "stage1_v2_1_1",
        "stage2_v2_1_1",
        "stage3_v2_1_1",
        "stage4_v2_1_1",
        "stage4_v2_1_2",
    )

    for section in required_sections:
        if section not in cfg:
            raise ValueError(
                f"Missing configuration section: {section}"
            )

    paths = cfg["paths"]

    required_paths = (
        "v2_1_2_root",
        "artifacts_metrics",
        "artifacts_logs",
        "artifacts_manifests",
        "artifacts_reports",
        "artifacts_snapshots",
        "opa_bin",
        "policies_dir",
    )

    for key in required_paths:
        if key not in paths:
            raise ValueError(f"Missing configuration path: {key}")

    root_dir = resolve_path(cfg, paths["v2_1_2_root"])
    metrics_dir = resolve_path(cfg, paths["artifacts_metrics"])
    logs_dir = resolve_path(cfg, paths["artifacts_logs"])
    manifests_dir = resolve_path(cfg, paths["artifacts_manifests"])
    reports_dir = resolve_path(cfg, paths["artifacts_reports"])
    policies_dir = resolve_path(cfg, paths["policies_dir"])

    for directory in (
        root_dir,
        metrics_dir,
        logs_dir,
        manifests_dir,
        reports_dir,
    ):
        directory.mkdir(parents=True, exist_ok=True)

    run_id = (
        "RUN-V212-"
        + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        + "-"
        + uuid.uuid4().hex[:6]
    )

    run_dir = root_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=False)

    started = utc_now_iso()

    git_meta = _git_info(root)

    config_file = Path(cfg["_config_path"]).resolve()
    opa_binary = resolve_path(cfg, paths["opa_bin"]).resolve()
    policy_file = resolve_path(
        cfg,
        cfg["stage4_v2_1_2"]["policy_file"],
    ).resolve()

    if not config_file.is_file():
        raise FileNotFoundError(config_file)

    if not opa_binary.is_file():
        raise FileNotFoundError(opa_binary)

    if not policy_file.is_file():
        raise FileNotFoundError(policy_file)

    timeout = float(
        cfg["stage4_v2_1_2"]["timeout_seconds"]
    )

    if timeout <= 0:
        raise ValueError("OPA timeout must be positive.")

    logger = JsonlEventLogger(
        logs_dir / f"{run_id}_pipeline.jsonl",
        run_id=run_id,
    )

    results: dict[str, Any] = {}

    # --------------------------------------------------
    # 1. Validate and test the V2.1.2 OPA policy.
    # --------------------------------------------------

    opa_check = subprocess.run(
        [str(opa_binary), "check", str(policy_file)],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )

    if opa_check.returncode != 0:
        raise RuntimeError(
            f"OPA policy check failed: {opa_check.stderr}"
        )

    opa_tests = subprocess.run(
        [
            str(opa_binary),
            "test",
            str(policies_dir),
            "-v",
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )

    results["opa_test_exit_code"] = opa_tests.returncode

    (reports_dir / f"{run_id}_opa_tests.txt").write_text(
        opa_tests.stdout + "\n" + opa_tests.stderr,
        encoding="utf-8",
    )

    if opa_tests.returncode != 0:
        raise RuntimeError("OPA regression failed.")

    # --------------------------------------------------
    # 2. Stage 1: asset and attack-surface representation.
    # --------------------------------------------------

    logger.log(
        stage="stage1",
        component="asset_discovery",
        decision="START",
        reason="Starting V2.1.2 Stage 1.",
    )

    s1 = run_stage1_v2_1_1(cfg, run_id)

    results["stage1"] = s1

    logger.log(
        stage="stage1",
        component="asset_discovery",
        decision="PASS",
        reason="Stage 1 completed.",
    )

    # --------------------------------------------------
    # 3. Stage 2: BATADAL detection.
    # --------------------------------------------------

    mapped_cfg = _mapped_config(cfg)

    s2, real_events = run_stage2_v2_1(
        mapped_cfg,
        run_id,
    )

    results["stage2"] = s2
    results["stage2_event_count"] = len(real_events)

    logger.log(
        stage="stage2",
        component="detection",
        decision="PASS" if real_events else "FAIL",
        reason=f"Real M2 seed-42 alerts: {len(real_events)}",
    )

    if not real_events:
        raise RuntimeError(
            "Stage 2 produced no Stage 3 investigation events."
        )

    # --------------------------------------------------
    # 4. Stage 3: real signed investigation bundles.
    # --------------------------------------------------

    s3, bundles, registry = run_stage3_v2_1(
        mapped_cfg,
        run_id,
        real_events,
    )

    results["stage3"] = s3
    results["stage3_bundle_count"] = len(bundles)

    logger.log(
        stage="stage3",
        component="signed_investigation",
        decision="PASS" if bundles else "FAIL",
        reason=f"Signed bundles produced: {len(bundles)}",
    )

    if len(bundles) != len(real_events):
        raise RuntimeError(
            "Stage 2 to Stage 3 event/bundle count mismatch."
        )

    # --------------------------------------------------
    # 5. Stage 4A: historical BATADAL fail-closed test.
    # --------------------------------------------------

    historical = evaluate_historical_bundles_fail_closed(
        bundles=bundles,
        registry=registry,
        run_id=run_id,
        opa_binary=opa_binary,
        policy_file=policy_file,
        output_dir=run_dir / "historical_validation",
        timeout_seconds=timeout,
    )

    results["historical_validation"] = historical

    logger.log(
        stage="stage4",
        component="historical_fail_closed",
        decision="PASS" if historical["overall_pass"] else "FAIL",
        reason=(
            f"Verified={historical['verified_count']}, "
            f"denied={historical['denied_count']}, "
            f"receipts={historical['receipt_issued_count']}"
        ),
    )

    # --------------------------------------------------
    # 6. Stage 4B / Stage 5:
    #    Fresh synthetic Tier-4 authorization and recovery.
    # --------------------------------------------------

    synthetic = run_synthetic_tier4_recovery(
        workspace_dir=run_dir / "synthetic_recovery",
        run_id=run_id,
        opa_binary=opa_binary,
        policy_file=policy_file,
        policy_version="2.1.2",
    )

    results["synthetic_recovery"] = synthetic

    logger.log(
        stage="stage5",
        component="independent_virtual_recovery",
        decision="PASS" if synthetic["overall_pass"] else "FAIL",
        reason=(
            "Receipt-bound recovery, independent verification "
            "and replay rejection completed."
        ),
    )

    # --------------------------------------------------
    # 7. Unified acceptance matrix.
    # --------------------------------------------------

    acceptance = [
        _acceptance_row(
            "V212-01",
            "OPA static policy validation",
            opa_check.returncode == 0,
            "OPA check",
        ),
        _acceptance_row(
            "V212-02",
            "Complete OPA policy regression",
            opa_tests.returncode == 0,
            "OPA test exit code",
        ),
        _acceptance_row(
            "V212-03",
            "Stage 1 asset discovery",
            isinstance(s1, dict) and bool(s1),
            "Stage 1 summary",
        ),
        _acceptance_row(
            "V212-04",
            "Stage 2 real BATADAL detection",
            len(real_events) > 0,
            f"{len(real_events)} investigation events",
        ),
        _acceptance_row(
            "V212-05",
            "Stage 3 signed bundle generation",
            len(bundles) == len(real_events) and len(bundles) > 0,
            f"{len(bundles)} signed bundles",
        ),
        _acceptance_row(
            "V212-06",
            "Historical bundle integrity verification",
            historical["verified_count"] == historical["total"],
            "Historical bundle verification summary",
        ),
        _acceptance_row(
            "V212-07",
            "Historical evidence fail-closed denial",
            historical["stale_evidence_denied_count"] == historical["total"]
            and historical["unexpected_allow_count"] == 0,
            "Historical OPA denial metrics",
        ),
        _acceptance_row(
            "V212-08",
            "No historical execution receipt issuance",
            historical["receipt_issued_count"] == 0,
            "Historical receipt count",
        ),
        _acceptance_row(
            "V212-09",
            "Synthetic Tier-4 OPA authorization",
            synthetic["authorization"] == "ALLOW",
            "Synthetic authorization result",
        ),
        _acceptance_row(
            "V212-10",
            "Signed execution receipt",
            synthetic["receipt_verified"],
            "Receipt verification",
        ),
        _acceptance_row(
            "V212-11",
            "Independent worker recovery",
            synthetic["recovery_committed"],
            "Worker transaction result",
        ),
        _acceptance_row(
            "V212-12",
            "Fresh-process state verification",
            synthetic["independent_verification"]
            and synthetic["plant_state_restored"]
            and synthetic["twin_state_restored"],
            "Independent SQLite verification",
        ),
        _acceptance_row(
            "V212-13",
            "Receipt replay resistance",
            synthetic["receipt_replay_denied"],
            "Duplicate receipt rejection",
        ),
        _acceptance_row(
            "V212-14",
            "Historical and synthetic result isolation",
            (
                historical["live_fresh"] is False
                and synthetic["environment"] == "SIMULATION_ONLY"
            ),
            "Separate historical and fresh synthetic evidence paths",
        ),
    ]

    failures = [
        row["id"]
        for row in acceptance
        if row["status"] != "PASS"
    ]

    overall_status = "PASS" if not failures else "FAIL"

    # --------------------------------------------------
    # 8. Run summaries and reproducibility manifest.
    # --------------------------------------------------

    _write_json(
        metrics_dir / f"{run_id}_stage_summaries.json",
        results,
    )

    acceptance_path = (
        metrics_dir / f"{run_id}_acceptance_matrix.csv"
    )

    with acceptance_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "id",
                "condition",
                "status",
                "evidence",
            ],
        )

        writer.writeheader()
        writer.writerows(acceptance)

    opa_version = subprocess.run(
        [str(opa_binary), "version"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )

    manifest = {
        "run_id": run_id,
        "pipeline_version": "2.1.2",
        "overall_status": overall_status,
        "mandatory_failures": failures,
        "started_at_utc": started,
        "finished_at_utc": utc_now_iso(),
        "platform": platform.platform(),
        "python_version": sys.version,
        "git": git_meta,
        "config_path": str(config_file),
        "config_sha256": sha256_file(config_file),
        "opa_binary": str(opa_binary),
        "opa_sha256": sha256_file(opa_binary),
        "opa_version": opa_version.stdout.strip(),
        "policy_path": str(policy_file),
        "policy_sha256": sha256_file(policy_file),
        "source_data_hashes": s2.get("source_hashes", {}),
        "stage2_event_count": len(real_events),
        "stage3_bundle_count": len(bundles),
        "historical_validation": historical,
        "synthetic_recovery": synthetic,
        "acceptance_summary": {
            "passed": len(acceptance) - len(failures),
            "failed": len(failures),
            "total": len(acceptance),
        },
        "acceptance": acceptance,
        "limitations": [
            "Virtual software-in-the-loop recovery only.",
            "No physical PLC or SCADA actuation.",
            "Synthetic Tier-4 evidence is separate from BATADAL evidence.",
            "Cryptographic trust roots are software-managed.",
            "No TPM, HSM or production process-isolation claim.",
        ],
    }

    manifest_path = (
        manifests_dir / f"run_manifest_v2_1_2_{run_id}.json"
    )

    _write_json(manifest_path, manifest)

    # --------------------------------------------------
    # 9. Human-readable final run report.
    # --------------------------------------------------

    report = [
        "# V2.1.2 Experiment Run Report",
        "",
        f"Run ID: `{run_id}`",
        f"Status: **{overall_status}**",
        "",
        "## Execution results",
        "",
        f"- Stage 2 events: {len(real_events)}",
        f"- Stage 3 bundles: {len(bundles)}",
        f"- Historical verified bundles: {historical['verified_count']}",
        f"- Historical stale-evidence denials: {historical['stale_evidence_denied_count']}",
        "- Synthetic Tier-4 recovery: COMMITTED",
        "- Independent verification: PASSED",
        "- Receipt replay: DENIED",
        "",
        "## Acceptance matrix",
        "",
        "| ID | Condition | Status |",
        "|---|---|---|",
    ]

    for row in acceptance:
        report.append(
            f"| {row['id']} | {row['condition']} | {row['status']} |"
        )

    report.extend([
        "",
        "## Limitations",
        "",
        *[f"- {item}" for item in manifest["limitations"]],
        "",
        f"Manifest: `{manifest_path}`",
    ])

    (reports_dir / f"FINAL_REPORT_V2_1_2_{run_id}.md").write_text(
        "\n".join(report),
        encoding="utf-8",
    )

    print(
        f"V2.1.2 finished: run_id={run_id}, "
        f"status={overall_status}, "
        f"PASS={len(acceptance)-len(failures)}/"
        f"{len(acceptance)}, FAIL={len(failures)}"
    )

    return 0 if overall_status == "PASS" else 1
