"""Stage 3 coordinator: collects read-only findings and emits typed ResponseProposal.

Contains NO execution handle, NO OPA execution, and NO VirtualActuator import.
"""

from __future__ import annotations

from dtsec.stage3.agents import (
    AssetContextAgent,
    ProcessInvestigationAgent,
    ThreatContextAgent,
)
from dtsec.stage3.schemas import (
    ALLOWLISTED_ACTIONS,
    AssetAgentView,
    InvestigationContext,
    ProcessAgentView,
    ResponseProposal,
    ThreatAgentView,
)


class InvestigationCoordinator:
    """Runs the three bounded read-only specialist agents and builds a non-executable proposal."""

    def __init__(self) -> None:
        self._process_agent = ProcessInvestigationAgent()
        self._asset_agent = AssetContextAgent()
        self._threat_agent = ThreatContextAgent()

    def investigate_and_propose(
        self,
        context: InvestigationContext,
        *,
        request_id: str,
        requested_action: str = "open_investigation_ticket",
        target: str = "SIM-INCIDENT-01",
    ) -> ResponseProposal:
        """Execute role-scoped agents, preserve disagreements, and validate proposal schema."""
        evt = context.detection_event

        process_finding = self._process_agent.investigate(
            ProcessAgentView(
                detection_event=evt,
                data_quality_flags=evt.data_quality_flags,
                residual_summary=evt.residual_summary,
            )
        )
        asset_finding = self._asset_agent.investigate(
            AssetAgentView(
                event_id=evt.event_id,
                affected_features=evt.affected_features,
                assets=context.assets,
            )
        )
        threat_finding = self._threat_agent.investigate(
            ThreatAgentView(
                event_id=evt.event_id,
                scenario=context.scenario,
            )
        )

        findings = (process_finding, asset_finding, threat_finding)
        disagreements: list[str] = []

        # Preserve explicit confidence/attribution disagreements across agents
        if process_finding.confidence_category == "high" and asset_finding.confidence_category == "low":
            disagreements.append(
                "Process agent reports high anomaly confidence, but asset agent has low/UNKNOWN mapping confidence."
            )
        if process_finding.confidence_category == "low" and threat_finding.suspicious_content_flag:
            disagreements.append(
                "Threat agent flagged suspicious note content despite low process anomaly score."
            )

        if requested_action not in ALLOWLISTED_ACTIONS:
            raise ValueError(
                f"Coordinator rejected non-allowlisted action '{requested_action}' before policy gate."
            )
        tier = ALLOWLISTED_ACTIONS[requested_action]

        evidence_ids = tuple(
            dict.fromkeys(
                eid for f in findings for eid in f.supporting_evidence_ids
            )
        )

        rationale = (
            f"Synthesised from 3 deterministic read-only agents for event {evt.event_id}; "
            f"suspicious_input={threat_finding.suspicious_content_flag}; "
            f"disagreements={len(disagreements)}. Narrative text is never executed."
        )

        return ResponseProposal(
            request_id=request_id,
            event_id=evt.event_id,
            agent_id="coordinator",
            agent_role="coordinator",
            action=requested_action,
            target=target,
            tier=tier,
            rationale=rationale,
            evidence_ids=evidence_ids,
            disagreements=tuple(disagreements),
            suspicious_input_detected=threat_finding.suspicious_content_flag,
            findings=findings,
        )
