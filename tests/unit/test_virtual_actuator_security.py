from __future__ import annotations

import pytest

from dtsec.stage4.opa_adapter import OpaDecision
from dtsec.stage4.virtual_actuator import VirtualActuator


def make_allow_decision(
    request_id="REQ-001",
    action="isolate_simulated_gateway",
    target="GW-001",
    tier=2,
):
    return OpaDecision(
        request_id=request_id,
        allow=True,
        reason_code="ALLOW_POLICY_SATISFIED",
        reasons=(),
        policy_version="1.0.0",
        latency_ms=1.0,
        raw_output={"allow": True},
        action=action,
        target=target,
        tier=tier,
    )


def test_valid_matching_decision_executes():
    actuator = VirtualActuator()
    decision = make_allow_decision()

    result = actuator.execute_if_authorized(
        request_id="REQ-001",
        action="isolate_simulated_gateway",
        target="GW-001",
        tier=2,
        decision=decision,
    )

    assert result.executed is True
    assert result.reason == "EXECUTED_VIRTUAL_ONLY"
    assert "GW-001" in actuator.simulated_state["isolated_gateways"]


@pytest.mark.parametrize(
    "override",
    [
        {"request_id": "REQ-002"},
        {"action": "open_investigation_ticket"},
        {"target": "GW-002"},
        {"tier": 1},
    ],
)
def test_modified_request_is_rejected(override):
    actuator = VirtualActuator()
    decision = make_allow_decision()

    request = {
        "request_id": "REQ-001",
        "action": "isolate_simulated_gateway",
        "target": "GW-001",
        "tier": 2,
        "decision": decision,
    }

    request.update(override)

    result = actuator.execute_if_authorized(**request)

    assert result.executed is False
    assert result.reason == "REJECTED_DECISION_BINDING_MISMATCH"
    assert actuator.simulated_state["isolated_gateways"] == []


def test_same_approval_cannot_execute_twice():
    actuator = VirtualActuator()
    decision = make_allow_decision()

    first = actuator.execute_if_authorized(
        request_id="REQ-001",
        action="isolate_simulated_gateway",
        target="GW-001",
        tier=2,
        decision=decision,
    )

    second = actuator.execute_if_authorized(
        request_id="REQ-001",
        action="isolate_simulated_gateway",
        target="GW-001",
        tier=2,
        decision=decision,
    )

    assert first.executed is True
    assert second.executed is False
    assert second.reason == "REJECTED_REPLAYED_OR_DUPLICATE_REQUEST"

    assert actuator.simulated_state["isolated_gateways"].count("GW-001") == 1


def test_denied_opa_decision_cannot_execute():
    actuator = VirtualActuator()
    decision = make_allow_decision()

    decision = OpaDecision(
        request_id=decision.request_id,
        allow=False,
        reason_code="MISSING_REQUIRED_APPROVAL",
        reasons=("Approval missing",),
        policy_version="1.0.0",
        latency_ms=1.0,
        raw_output={"allow": False},
        action=decision.action,
        target=decision.target,
        tier=decision.tier,
    )

    result = actuator.execute_if_authorized(
        request_id="REQ-001",
        action="isolate_simulated_gateway",
        target="GW-001",
        tier=2,
        decision=decision,
    )

    assert result.executed is False
    assert "REJECTED_BY_OPA" in result.reason
    assert actuator.simulated_state["isolated_gateways"] == []


def test_missing_decision_fails_closed():
    actuator = VirtualActuator()

    result = actuator.execute_if_authorized(
        request_id="REQ-001",
        action="isolate_simulated_gateway",
        target="GW-001",
        tier=2,
        decision=None,
    )

    assert result.executed is False
    assert result.reason == "REJECTED_MISSING_OPA_DECISION"
    assert actuator.simulated_state["isolated_gateways"] == []