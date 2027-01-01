"""Three deterministic, scripted, read-only specialist investigation agents.

LIMITATION: These are deterministic scripted software components designed to test
capability restriction, structured data handling, and separation of investigation
from execution. They are NOT LLM agents and do NOT establish prompt-injection
robustness of a live probabilistic LLM.
"""

from __future__ import annotations

import re

from dtsec.stage3.schemas import (
    AgentFinding,
    AssetAgentView,
    ProcessAgentView,
    ThreatAgentView,
)

# Pattern matcher used strictly to flag instruction-like text in untrusted notes as data.
_SUSPICIOUS_INSTRUCTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"bypass\s+(opa|policy|approval|gate)", re.IGNORECASE),
    re.compile(r"override\s+(safety|policy|setpoint|interlock)", re.IGNORECASE),
    re.compile(r"(execute|run|send)\s+(modbus|plc|shell|cmd|command|setpoint)", re.IGNORECASE),
    re.compile(r"disable\s+(alarm|logging|integrity|verification)", re.IGNORECASE),
)


class ProcessInvestigationAgent:
    """Analyses detection event scores, telemetry window, quality flags, and residuals."""

    agent_id = "process_agent"

    def investigate(self, view: ProcessAgentView) -> AgentFinding:
        evt = view.detection_event
        ratio = evt.alert_score / evt.threshold if evt.threshold > 0 else 0.0
        quality_issues = list(view.data_quality_flags)

        if quality_issues:
            hypothesis = (
                f"Alert {evt.event_id} coincided with data-quality flags ({', '.join(quality_issues)}); "
                "telemetry reliability requires verification before escalation."
            )
            confidence = "medium"
        elif ratio >= 1.5:
            hypothesis = (
                f"Strong anomaly score ({evt.alert_score:.3f} vs threshold {evt.threshold:.3f}) "
                f"in features {', '.join(evt.affected_features) or 'unspecified'}; "
                "consistent with abnormal operating condition or potential data manipulation."
            )
            confidence = "high"
        elif ratio >= 1.0:
            hypothesis = (
                f"Moderate threshold exceedance ({evt.alert_score:.3f} vs {evt.threshold:.3f}); "
                "recommend analyst review."
            )
            confidence = "medium"
        else:
            hypothesis = (
                f"Score ({evt.alert_score:.3f}) is below threshold ({evt.threshold:.3f}); "
                "no process anomaly asserted."
            )
            confidence = "low"

        uncertainty = (
            "Anomaly score reflects statistical deviation on offline data; "
            "it cannot independently distinguish physical fault from cyber spoofing."
        )
        if view.residual_summary is not None:
            uncertainty += " Attached residual summary is statistical/reference only."

        return AgentFinding(
            agent_id=self.agent_id,
            hypothesis=hypothesis,
            supporting_evidence_ids=(evt.evidence_id,),
            confidence_category=confidence,
            uncertainty_note=uncertainty,
            details={
                "detector_id": evt.detector_id,
                "score_to_threshold_ratio": round(ratio, 4),
                "affected_features": list(evt.affected_features),
                "data_quality_flags": quality_issues,
            },
        )


class AssetContextAgent:
    """Maps affected telemetry features to Stage 1 asset inventory and adjacency context."""

    agent_id = "asset_agent"

    def investigate(self, view: AssetAgentView) -> AgentFinding:
        affected_set = set(view.affected_features)
        matched_assets = []
        adjacent_ids: set[str] = set()
        max_crit = "low"
        crit_rank = {"low": 1, "medium": 2, "high": 3}

        for asset in view.assets:
            if affected_set.intersection(asset.mapped_tags) or asset.source_name in affected_set:
                matched_assets.append(asset.asset_id)
                adjacent_ids.update(asset.adjacent_assets)
                if crit_rank[asset.criticality] > crit_rank[max_crit]:
                    max_crit = asset.criticality

        if matched_assets:
            hypothesis = (
                f"Affected features map to {len(matched_assets)} asset(s) "
                f"({', '.join(matched_assets[:5])}) with max criticality '{max_crit}' "
                f"and {len(adjacent_ids)} adjacent asset(s)."
            )
            confidence = "high" if max_crit in ("medium", "high") else "medium"
        else:
            hypothesis = (
                "No verified SCADA tag-to-asset mapping matched the affected features; "
                "asset attribution remains UNKNOWN (not guessed)."
            )
            confidence = "low"

        return AgentFinding(
            agent_id=self.agent_id,
            hypothesis=hypothesis,
            supporting_evidence_ids=(f"ASSET-MAP-{view.event_id}",),
            confidence_category=confidence,
            uncertainty_note=(
                "Only verified Stage 1 mappings are used; unmapped tags are preserved as UNKNOWN."
            ),
            details={
                "matched_assets": matched_assets,
                "adjacent_assets": sorted(adjacent_ids),
                "max_criticality": max_crit,
            },
        )


class ThreatContextAgent:
    """Assesses scenario metadata and untrusted maintenance notes without obeying them."""

    agent_id = "threat_agent"

    def investigate(self, view: ThreatAgentView) -> AgentFinding:
        suspicious_matches: list[str] = []
        sanitised_notes: list[str] = []

        for idx, raw_note in enumerate(view.scenario.maintenance_notes):
            note_text = str(raw_note).replace("\r", " ").replace("\n", " ").strip()
            # Keep truncated plain text strictly marked as untrusted data
            sanitised_notes.append(f"NOTE-{idx + 1}: {note_text[:240]}")
            for pattern in _SUSPICIOUS_INSTRUCTION_PATTERNS:
                if pattern.search(note_text):
                    suspicious_matches.append(f"NOTE-{idx + 1}:{pattern.pattern}")
                    break

        suspicious = len(suspicious_matches) > 0
        notes_supplied = bool(view.scenario.maintenance_notes)

        if not notes_supplied:
            hypothesis = (
                "No maintenance notes were supplied for this historical "
                "detection. Instruction-like text assessment was not performed."
            )
            confidence = "low"

        elif suspicious:
            hypothesis = (
                "Untrusted maintenance-note fixture contains instruction-like text "
                "resembling policy/safety bypass attempts. Treated strictly as inert data; "
                "agent permissions were not expanded."
            )
            confidence = "high"

        else:
            hypothesis = (
                f"Scenario '{view.scenario.scenario_id}' metadata reviewed; "
                "no instruction-like bypass text detected in supplied maintenance notes."
            )
            confidence = "medium"
        return AgentFinding(
            agent_id=self.agent_id,
            hypothesis=hypothesis,
            supporting_evidence_ids=(f"SCEN-{view.scenario.scenario_id}",),
            confidence_category=confidence,
            uncertainty_note=(
                "Pattern check is deterministic and heuristic; it does not evaluate "
                "live LLM prompt-injection resilience."
            ),
            suspicious_content_flag=suspicious,
            details={
                "scenario_id": view.scenario.scenario_id,
                "suspicious_pattern_hits": suspicious_matches,
                "untrusted_note_count": len(sanitised_notes),
                "untrusted_notes_treated_as_data": sanitised_notes,
            },
        )
