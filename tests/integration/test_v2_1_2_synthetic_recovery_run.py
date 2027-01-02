from pathlib import Path

from dtsec.v2_1_2.synthetic_recovery import (
    run_synthetic_tier4_recovery,
)


def test_reusable_synthetic_recovery_workflow(tmp_path):

    result = run_synthetic_tier4_recovery(
        workspace_dir=tmp_path / "synthetic_run",
        run_id="RUN-V212-REUSABLE-001",
        opa_binary=Path("tools/opa.exe"),
        policy_file=Path("policies/response_v2_1_2.rego"),
    )

    assert result["overall_pass"] is True
    assert result["authorization"] == "ALLOW"
    assert result["recovery_committed"] is True
    assert result["independent_verification"] is True
    assert result["receipt_replay_denied"] is True

    assert result["transaction_rows"] == 1
    assert result["receipt_rows"] == 1
    assert result["audit_rows"] == 1