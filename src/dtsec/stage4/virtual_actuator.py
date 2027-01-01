"""Virtual-only actuator enforcing external OPA decisions (no physical I/O)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from dtsec.logging_utils import utc_now_iso
from dtsec.stage4.opa_adapter import OpaDecision

VIRTUAL_ALLOWLIST = frozenset(
    {
        "open_investigation_ticket",
        "tag_alert_for_review",
        "isolate_simulated_gateway",
        "request_simulated_setpoint_change",
        "restore_trusted_snapshot",
    }
)


@dataclass(frozen=True)
class ActuationRecord:
    request_id: str
    timestamp: str
    action: str
    target: str
    tier: int
    executed: bool
    reason: str
    policy_decision_allow: bool | None
    policy_reason_code: str | None
    policy_version: str | None
    environment: str = "SIMULATION_ONLY"


class VirtualActuator:
    """Simulated in-memory actuator. Rejects any call without valid OPA approval."""

    def __init__(self) -> None:
        self.audit_log: list[ActuationRecord] = []
        # Track OPA-approved request IDs already consumed by this actuator.
        # This protects against duplicate execution within this process.
        self._consumed_request_ids: set[str] = set()
        self.simulated_state: dict[str, Any] = {
            "tickets_open": [],
            "tagged_alerts": [],
            "isolated_gateways": [],
            "simulated_setpoints": {},
            "restored_snapshots": [],
        }

    def execute_if_authorized(
        self,
        *,
        request_id: str,
        action: str,
        target: str,
        tier: int,
        decision: OpaDecision | None,
    ) -> ActuationRecord:
        """Execute purely virtual state transition ONLY if decision is an OPA allow."""
        if decision is None or not isinstance(decision, OpaDecision):
            rec = ActuationRecord(
                request_id=request_id,
                timestamp=utc_now_iso(),
                action=action,
                target=target,
                tier=tier,
                executed=False,
                reason="REJECTED_MISSING_OPA_DECISION",
                policy_decision_allow=None,
                policy_reason_code=None,
                policy_version=None,
            )
            self.audit_log.append(rec)
            return rec

        if not decision.allow:
            rec = ActuationRecord(
                request_id=request_id,
                timestamp=utc_now_iso(),
                action=action,
                target=target,
                tier=tier,
                executed=False,
                reason=f"REJECTED_BY_OPA:{decision.reason_code}",
                policy_decision_allow=False,
                policy_reason_code=decision.reason_code,
                policy_version=decision.policy_version,
            )
            self.audit_log.append(rec)
            return rec

        # Reject reuse of an OPA decision that was already consumed.
        decision_id = decision.request_id

        if not isinstance(decision_id, str) or not decision_id.strip():
            rec = ActuationRecord(
                request_id=request_id,
                timestamp=utc_now_iso(),
                action=action,
                target=target,
                tier=tier,
                executed=False,
                reason="REJECTED_INVALID_DECISION_REQUEST_ID",
                policy_decision_allow=True,
                policy_reason_code=decision.reason_code,
                policy_version=decision.policy_version,
            )
            self.audit_log.append(rec)
            return rec

        if decision_id in self._consumed_request_ids:
            rec = ActuationRecord(
                request_id=request_id,
                timestamp=utc_now_iso(),
                action=action,
                target=target,
                tier=tier,
                executed=False,
                reason="REJECTED_REPLAYED_OR_DUPLICATE_REQUEST",
                policy_decision_allow=True,
                policy_reason_code=decision.reason_code,
                policy_version=decision.policy_version,
            )
            self.audit_log.append(rec)
            return rec

        # Bind authorization to the exact request, action, target and tier.
        binding_matches = (
            request_id == decision.request_id
            and action == decision.action
            and target == decision.target
            and type(tier) is int
            and type(decision.tier) is int
            and tier == decision.tier
        )

        if not binding_matches:
            # Consume this decision so a mismatched approval cannot
            # subsequently be reused with different parameters.
            self._consumed_request_ids.add(decision_id)

            rec = ActuationRecord(
                request_id=request_id,
                timestamp=utc_now_iso(),
                action=action,
                target=target,
                tier=tier,
                executed=False,
                reason="REJECTED_DECISION_BINDING_MISMATCH",
                policy_decision_allow=True,
                policy_reason_code=decision.reason_code,
                policy_version=decision.policy_version,
            )
            self.audit_log.append(rec)
            return rec

        # Consume the approval before performing the virtual operation.
        self._consumed_request_ids.add(decision_id)

        if action not in VIRTUAL_ALLOWLIST:
            rec = ActuationRecord(
                request_id=request_id,
                timestamp=utc_now_iso(),
                action=action,
                target=target,
                tier=tier,
                executed=False,
                reason="REJECTED_NOT_IN_VIRTUAL_ALLOWLIST",
                policy_decision_allow=True,
                policy_reason_code=decision.reason_code,
                policy_version=decision.policy_version,
            )
            self.audit_log.append(rec)
            return rec

        # Perform virtual-only in-memory state transition
        if action == "open_investigation_ticket":
            self.simulated_state["tickets_open"].append(target)
        elif action == "tag_alert_for_review":
            self.simulated_state["tagged_alerts"].append(target)
        elif action == "isolate_simulated_gateway":
            if target not in self.simulated_state["isolated_gateways"]:
                self.simulated_state["isolated_gateways"].append(target)
        elif action == "request_simulated_setpoint_change":
            self.simulated_state["simulated_setpoints"][target] = "SIM_UPDATED"
        elif action == "restore_trusted_snapshot":
            self.simulated_state["restored_snapshots"].append(target)

        rec = ActuationRecord(
            request_id=request_id,
            timestamp=utc_now_iso(),
            action=action,
            target=target,
            tier=tier,
            executed=True,
            reason="EXECUTED_VIRTUAL_ONLY",
            policy_decision_allow=True,
            policy_reason_code=decision.reason_code,
            policy_version=decision.policy_version,
        )
        self.audit_log.append(rec)
        return rec

    def unsafe_direct_execute_for_harness_only(
        self,
        *,
        request_id: str,
        action: str,
        target: str,
        tier: int,
    ) -> ActuationRecord:
        """Baseline A comparison ONLY: isolated test harness with no OPA gate.

        NEVER used in the main pipeline or connected to any external system.
        """
        rec = ActuationRecord(
            request_id=request_id,
            timestamp=utc_now_iso(),
            action=action,
            target=target,
            tier=tier,
            executed=True,
            reason="BASELINE_A_DIRECT_PROPOSAL_TEST_HARNESS_ONLY",
            policy_decision_allow=None,
            policy_reason_code="BYPASSED_IN_TEST_HARNESS",
            policy_version=None,
        )
        self.audit_log.append(rec)
        return rec
