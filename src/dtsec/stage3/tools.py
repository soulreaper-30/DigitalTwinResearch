"""Read-only tool adapters for Stage 3 specialist agents.

Strictly read-only: no actuator, OPA, shell, network, or file-write capabilities.
"""

from __future__ import annotations

from dtsec.stage3.schemas import (
    AssetSnapshot,
    DetectionEvent,
    InvestigationContext,
    ScenarioMetadata,
)


class ReadOnlyToolAdapter:
    """Exposes immutable read-only slices of an InvestigationContext."""

    def __init__(self, context: InvestigationContext) -> None:
        self._context = context

    def get_detection_event(self) -> DetectionEvent:
        return self._context.detection_event

    def get_telemetry_window(self, feature: str) -> tuple[float, ...]:
        values = self._context.detection_event.telemetry_window.get(feature, [])
        return tuple(float(v) for v in values)

    def get_asset(self, asset_id: str) -> AssetSnapshot | None:
        for asset in self._context.assets:
            if asset.asset_id == asset_id:
                return asset
        return None

    def list_assets(self) -> tuple[AssetSnapshot, ...]:
        return self._context.assets

    def get_scenario_context(self) -> ScenarioMetadata:
        return self._context.scenario
