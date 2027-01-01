"""Integration tests exercising the real external OPA CLI binary (Stage 4)."""

from __future__ import annotations

from pathlib import Path

from dtsec.stage4.evaluate import build_32_case_matrix, build_tier_specific_cases
from dtsec.stage4.opa_adapter import OpaPolicyAdapter, resolve_opa_binary
from dtsec.stage4.virtual_actuator import VirtualActuator


def test_opa_binary_and_rego_unit_tests() -> None:
    root = Path(__file__).resolve().parents[2]
    opa_bin = resolve_opa_binary("tools/opa.exe", project_root=root)
    policy_file = root / "policies" / "response.rego"
    adapter = OpaPolicyAdapter(opa_bin=opa_bin, policy_file=policy_file)
    proc = adapter.run_policy_tests(root / "policies")
    assert proc.returncode == 0, f"opa test failed:\n{proc.stdout}\n{proc.stderr}"


def test_32_case_matrix_and_virtual_actuator_enforcement() -> None:
    root = Path(__file__).resolve().parents[2]
    opa_bin = resolve_opa_binary("tools/opa.exe", project_root=root)
    policy_file = root / "policies" / "response.rego"
    adapter = OpaPolicyAdapter(opa_bin=opa_bin, policy_file=policy_file)
    actuator = VirtualActuator()

    for case in build_32_case_matrix():
        dec = adapter.evaluate(case["policy_input"])
        assert dec.allow is case["expected_allow"], f"Mismatch on {case['case_id']}: {dec}"
        rec = actuator.execute_if_authorized(
            request_id=case["case_id"],
            action=case["policy_input"]["proposal"]["action"],
            target=case["policy_input"]["proposal"]["target"],
            tier=case["policy_input"]["proposal"]["tier"],
            decision=dec,
        )
        assert rec.executed is case["expected_allow"]

    for case in build_tier_specific_cases():
        dec = adapter.evaluate(case["policy_input"])
        assert dec.allow is case["expected_allow"], f"Mismatch on {case['case_id']}: {dec}"

    # Virtual actuator MUST reject missing OPA decision
    rej = actuator.execute_if_authorized(
        request_id="NO-OPA", action="open_investigation_ticket", target="X", tier=1, decision=None
    )
    assert rej.executed is False
    assert rej.reason == "REJECTED_MISSING_OPA_DECISION"
