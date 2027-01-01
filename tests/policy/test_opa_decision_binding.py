from pathlib import Path

import pytest

from dtsec.stage4.opa_adapter import (
    OpaPolicyAdapter,
    build_policy_input,
    resolve_opa_binary,
)
from dtsec.stage4.virtual_actuator import VirtualActuator


def make_adapter():
    root = Path(__file__).resolve().parents[2]

    return OpaPolicyAdapter(
        opa_bin=resolve_opa_binary("tools/opa.exe", project_root=root),
        policy_file=root / "policies" / "response.rego",
    )


def make_valid_input(request_id="OPA-REQ-001"):
    return build_policy_input(
        request_id=request_id,
        agent_id="process_agent",
        agent_role="investigator",
        action="open_investigation_ticket",
        target="INC-001",
        tier=1,
        integrity_valid=True,
        fresh=True,
        quality_valid=True,
        ot_operator=False,
        safety_engineer=False,
        constraints_satisfied=True,
    )


def test_real_opa_decision_executes_matching_request():
    adapter = make_adapter()
    actuator = VirtualActuator()

    policy_input = make_valid_input()
    decision = adapter.evaluate(policy_input)

    assert decision.allow is True
    assert decision.request_id == "OPA-REQ-001"
    assert decision.action == "open_investigation_ticket"
    assert decision.target == "INC-001"
    assert decision.tier == 1

    result = actuator.execute_if_authorized(
        request_id="OPA-REQ-001",
        action="open_investigation_ticket",
        target="INC-001",
        tier=1,
        decision=decision,
    )

    assert result.executed is True
    assert "INC-001" in actuator.simulated_state["tickets_open"]


@pytest.mark.parametrize(
    "field,replacement",
    [
        ("request_id", "OPA-REQ-002"),
        ("action", "tag_alert_for_review"),
        ("target", "INC-002"),
        ("tier", 2),
    ],
)
def test_real_opa_decision_rejects_modified_request(field, replacement):
    adapter = make_adapter()
    actuator = VirtualActuator()

    policy_input = make_valid_input()
    decision = adapter.evaluate(policy_input)

    assert decision.allow is True

    request = {
        "request_id": policy_input["request_id"],
        "action": policy_input["proposal"]["action"],
        "target": policy_input["proposal"]["target"],
        "tier": policy_input["proposal"]["tier"],
        "decision": decision,
    }

    request[field] = replacement

    result = actuator.execute_if_authorized(**request)

    assert result.executed is False
    assert result.reason == "REJECTED_DECISION_BINDING_MISMATCH"
    assert actuator.simulated_state["tickets_open"] == []


def test_real_opa_decision_cannot_be_replayed():
    adapter = make_adapter()
    actuator = VirtualActuator()

    policy_input = make_valid_input()
    decision = adapter.evaluate(policy_input)

    first = actuator.execute_if_authorized(
        request_id="OPA-REQ-001",
        action="open_investigation_ticket",
        target="INC-001",
        tier=1,
        decision=decision,
    )

    second = actuator.execute_if_authorized(
        request_id="OPA-REQ-001",
        action="open_investigation_ticket",
        target="INC-001",
        tier=1,
        decision=decision,
    )

    assert first.executed is True
    assert second.executed is False
    assert second.reason == "REJECTED_REPLAYED_OR_DUPLICATE_REQUEST"


def test_real_opa_denial_never_executes():
    adapter = make_adapter()
    actuator = VirtualActuator()

    policy_input = make_valid_input()
    policy_input["evidence"]["integrity_valid"] = False

    decision = adapter.evaluate(policy_input)

    assert decision.allow is False

    result = actuator.execute_if_authorized(
        request_id=policy_input["request_id"],
        action=policy_input["proposal"]["action"],
        target=policy_input["proposal"]["target"],
        tier=policy_input["proposal"]["tier"],
        decision=decision,
    )

    assert result.executed is False
    assert result.reason.startswith("REJECTED_BY_OPA")
    assert actuator.simulated_state["tickets_open"] == []