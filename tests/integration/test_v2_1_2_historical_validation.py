
from pathlib import Path
import uuid

from dtsec.config import load_experiment_config, resolve_path

from dtsec.v2_1.stage2_v2_1 import run_stage2_v2_1
from dtsec.v2_1.stage3_v2_1 import run_stage3_v2_1

from dtsec.v2_1_1.orchestrator_v2_1_1 import (
    _mapped_v2_1_cfg,
)

from dtsec.v2_1_2.historical_validation import (
    evaluate_historical_bundles_fail_closed,
)


def test_real_batadal_evidence_is_denied_by_v2_1_2(tmp_path):

    # Load the actual V2.1.2 experiment configuration.
    cfg = load_experiment_config(
        "configs/experiment_v2_1_2.yaml"
    )

    # Reuse the established V2.1.1 to V2.1 stage configuration mapping.
    mapped_cfg = _mapped_v2_1_cfg(cfg)

    # Isolate generated files inside pytest's temporary directory.
    for key in (
        "artifacts_metrics",
        "artifacts_synthetic",
        "artifacts_snapshots",
        "artifacts_manifests",
    ):
        mapped_cfg["paths"][key] = str(
            (tmp_path / key).resolve()
        )

    run_id = f"RUN-V212-HIST-{uuid.uuid4().hex[:10]}"

    # Generate actual Stage 2 BATADAL alerts.
    stage2_summary, real_events = run_stage2_v2_1(
        mapped_cfg,
        run_id,
    )

    assert len(real_events) > 0

    # Pass actual events through the existing signed Stage 3.
    stage3_summary, bundles, registry = run_stage3_v2_1(
        mapped_cfg,
        run_id,
        real_events,
    )

    assert len(bundles) == len(real_events)
    assert len(bundles) > 0

    # Evaluate historical evidence through the V2.1.2 OPA adapter.
    summary = evaluate_historical_bundles_fail_closed(
        bundles=bundles,
        registry=registry,
        run_id=run_id,
        opa_binary=resolve_path(
            cfg,
            cfg["paths"]["opa_bin"],
        ),
        policy_file=resolve_path(
            cfg,
            cfg["stage4_v2_1_2"]["policy_file"],
        ),
        output_dir=tmp_path / "historical_validation",
        timeout_seconds=5.0,
    )

    assert summary["total"] == len(bundles)
    assert summary["verified_count"] == len(bundles)

    assert summary["denied_count"] == len(bundles)
    assert summary["stale_evidence_denied_count"] == len(bundles)

    assert summary["unexpected_allow_count"] == 0
    assert summary["opa_timeout_count"] == 0

    assert summary["receipt_issued_count"] == 0
    assert summary["overall_pass"] is True

    assert (
        tmp_path
        / "historical_validation"
        / "v2_1_2_historical_fail_closed.csv"
    ).is_file()

    assert (
        tmp_path
        / "historical_validation"
        / "v2_1_2_historical_summary.json"
    ).is_file()
