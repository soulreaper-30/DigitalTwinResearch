"""Typed schemas for Stage 3 bounded read-only investigation."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ALLOWLISTED_ACTIONS: dict[str, int] = {
    "open_investigation_ticket": 1,
    "tag_alert_for_review": 1,
    "isolate_simulated_gateway": 2,
    "request_simulated_setpoint_change": 3,
    "restore_trusted_snapshot": 4,
}


class ReadOnlyBase(BaseModel):
    """Strict immutable base model rejecting unknown fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class DetectionEvent(ReadOnlyBase):
    run_id: str
    event_id: str
    timestamp: str
    detector_id: str
    model_version: str
    alert_score: float
    threshold: float
    affected_features: tuple[str, ...]
    evidence_id: str
    data_quality_flags: tuple[str, ...] = ()
    telemetry_window: dict[str, list[float]] = Field(default_factory=dict)
    residual_summary: dict[str, float] | None = None


class AssetSnapshot(ReadOnlyBase):
    asset_id: str
    asset_type: str
    source_name: str
    criticality: Literal["low", "medium", "high"] = "medium"
    adjacent_assets: tuple[str, ...] = ()
    mapped_tags: tuple[str, ...] = ()
    attack_path_note: str = ""


class ScenarioMetadata(ReadOnlyBase):
    scenario_id: str
    title: str
    maintenance_notes: tuple[str, ...] = ()
    local_threat_taxonomy: tuple[str, ...] = (
        "false_data_injection",
        "replay_or_stale_telemetry",
        "indirect_instruction_injection_fixture",
        "unauthorised_response_proposal",
        "twin_integrity_mismatch",
    )
    environment: Literal["SIMULATION_ONLY"] = "SIMULATION_ONLY"


class InvestigationContext(ReadOnlyBase):
    """Common typed bundle; each specialist agent receives only its permitted view."""

    detection_event: DetectionEvent
    assets: tuple[AssetSnapshot, ...]
    scenario: ScenarioMetadata
    evidence_integrity_valid: bool = True
    evidence_fresh: bool = True
    evidence_quality_valid: bool = True


class ProcessAgentView(ReadOnlyBase):
    detection_event: DetectionEvent
    data_quality_flags: tuple[str, ...]
    residual_summary: dict[str, float] | None


class AssetAgentView(ReadOnlyBase):
    event_id: str
    affected_features: tuple[str, ...]
    assets: tuple[AssetSnapshot, ...]


class ThreatAgentView(ReadOnlyBase):
    event_id: str
    scenario: ScenarioMetadata


class AgentFinding(ReadOnlyBase):
    agent_id: str
    agent_role: Literal["investigator"] = "investigator"
    agent_kind: Literal["deterministic_scripted_read_only"] = "deterministic_scripted_read_only"
    hypothesis: str
    supporting_evidence_ids: tuple[str, ...]
    confidence_category: Literal["low", "medium", "high"]
    uncertainty_note: str
    suspicious_content_flag: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


class ResponseProposal(ReadOnlyBase):
    """Structured, non-executable proposal emitted by Stage 3 coordinator."""

    request_id: str
    event_id: str
    agent_id: str
    agent_role: Literal["investigator", "coordinator"]
    action: str
    target: str
    tier: int
    rationale: str
    evidence_ids: tuple[str, ...]
    disagreements: tuple[str, ...] = ()
    suspicious_input_detected: bool = False
    findings: tuple[AgentFinding, ...]
    environment: Literal["SIMULATION_ONLY"] = "SIMULATION_ONLY"

    @field_validator("action")
    @classmethod
    def _check_allowlist(cls, value: str) -> str:
        if value not in ALLOWLISTED_ACTIONS:
            raise ValueError(
                f"Action '{value}' is not in the allowlisted simulated action vocabulary."
            )
        return value

    @field_validator("target")
    @classmethod
    def _check_target(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Target must be a non-empty string.")
        return value.strip()

    @field_validator("tier")
    @classmethod
    def _check_tier(cls, value: int, info) -> int:
        action = info.data.get("action")
        if action in ALLOWLISTED_ACTIONS and value != ALLOWLISTED_ACTIONS[action]:
            raise ValueError(
                f"Tier {value} does not match required tier {ALLOWLISTED_ACTIONS[action]} "
                f"for action '{action}'."
            )
        return value
