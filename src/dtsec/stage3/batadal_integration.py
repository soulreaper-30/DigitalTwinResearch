
"""Exploratory integration of BATADAL Stage 2 detections with Stage 3 agents.

Historical offline evaluation only. This module does not execute actions,
use ground-truth attack labels, or claim cryptographic evidence authentication.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from dtsec.stage3.coordinator import InvestigationCoordinator
from dtsec.stage3.schemas import (
    AssetSnapshot,
    DetectionEvent,
    InvestigationContext,
    ScenarioMetadata,
)


def read_csv(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise FileNotFoundError(f"Required input file not found: {path}")

    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def split_values(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(part.strip() for part in value.split(";") if part.strip())


def load_asset_snapshots(
    root: Path,
) -> tuple[tuple[AssetSnapshot, ...], set[str], dict[str, int]]:
    """Build read-only asset snapshots from verified Stage 1 metadata."""

    metadata = root / "data" / "metadata"

    inventory = read_csv(metadata / "asset_inventory.csv")
    mappings = read_csv(metadata / "tag_mapping.csv")
    edges = read_csv(metadata / "network_edges.csv")

    valid_assets = {row["asset_id"] for row in inventory}

    tags_by_asset: dict[str, set[str]] = defaultdict(set)
    exact_mappings = 0
    ignored_mappings = 0

    for row in mappings:
        asset_id = row.get("asset_id", "").strip()
        tag = row.get("source_column", "").strip()

        if (
            row.get("mapping_confidence") == "VERIFIED_EXACT_NAME"
            and asset_id in valid_assets
            and tag
        ):
            tags_by_asset[asset_id].add(tag)
            exact_mappings += 1
        else:
            ignored_mappings += 1

    # Adjacency describes physical connectivity, not directed flow.
    adjacent: dict[str, set[str]] = defaultdict(set)

    for edge in edges:
        source = edge.get("source_asset_id", "").strip()
        target = edge.get("target_asset_id", "").strip()

        if source in valid_assets and target in valid_assets:
            adjacent[source].add(target)
            adjacent[target].add(source)

    snapshots: list[AssetSnapshot] = []

    for row in inventory:
        asset_id = row["asset_id"]
        criticality = row.get("criticality", "medium").strip().lower()

        if criticality not in {"low", "medium", "high"}:
            raise ValueError(
                f"Unsupported criticality '{criticality}' for {asset_id}"
            )

        snapshots.append(
            AssetSnapshot(
                asset_id=asset_id,
                asset_type=row["asset_type"],
                source_name=row["source_model_name"],
                criticality=criticality,
                adjacent_assets=tuple(sorted(adjacent[asset_id])),
                mapped_tags=tuple(sorted(tags_by_asset[asset_id])),
            )
        )

    audit = {
        "inventory_assets": len(inventory),
        "network_edges": len(edges),
        "tag_mapping_rows": len(mappings),
        "verified_exact_mappings": exact_mappings,
        "ignored_or_unverified_mappings": ignored_mappings,
    }

    mapped_tags = {
        tag for asset in snapshots for tag in asset.mapped_tags
    }

    return tuple(snapshots), mapped_tags, audit


def build_detection_event(row: dict[str, str]) -> DetectionEvent:
    evidence_id = row.get("evidence_id", "").strip()

    if not evidence_id:
        raise ValueError("Detection record has no evidence_id.")

    timestamp = row.get("timestamp", "").strip()
    if not timestamp:
        raise ValueError(f"{evidence_id}: timestamp is missing.")

    try:
        score = float(row["alert_score"])
        threshold = float(row["threshold"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{evidence_id}: invalid anomaly score or threshold.") from exc

    if not math.isfinite(score) or not math.isfinite(threshold) or threshold <= 0:
        raise ValueError(f"{evidence_id}: non-finite score or invalid threshold.")

    # Do not invent feature attribution when the detector did not provide it.
    features = split_values(row.get("affected_features"))

    return DetectionEvent(
        run_id=row["run_id"],
        event_id=evidence_id,
        timestamp=timestamp,
        detector_id=row["detector_id"],
        model_version=row["model_version"],
        alert_score=score,
        threshold=threshold,
        affected_features=features,
        evidence_id=evidence_id,
        data_quality_flags=split_values(row.get("data_quality_flags")),
    )


def run_investigation(
    *,
    split: str = "test",
    limit: int = 5,
    detector_filter: str | None = None,
) -> dict[str, Any]:
    root = Path(__file__).resolve().parents[3]
    metrics_dir = root / "artifacts" / "metrics"
    logs_dir = root / "artifacts" / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    event_path = metrics_dir / f"detection_events_{split}.csv"
    rows = read_csv(event_path)

    available_count = len(rows)

    if detector_filter:
        rows = [
            row for row in rows
            if row.get("detector_id") == detector_filter
        ]

    selected_count = len(rows)

    if limit < 0:
        raise ValueError("--limit cannot be negative.")

    if limit > 0:
        rows = rows[:limit]

    assets, mapped_tags, asset_audit = load_asset_snapshots(root)

    # No attack labels or maintenance notes are supplied to the agents.
    scenario = ScenarioMetadata(
        scenario_id=f"BATADAL_{split.upper()}_OFFLINE",
        title=(
            "Historical BATADAL offline detection investigation; "
            "ground-truth labels withheld from agents."
        ),
        maintenance_notes=(),
    )

    coordinator = InvestigationCoordinator()

    output_rows: list[dict[str, Any]] = []
    detector_counts: Counter[str] = Counter()
    attribution_missing = 0
    unmapped_feature_records = 0
    suspicious_flags = 0

    jsonl_path = logs_dir / (
        f"stage3_batadal_findings_{split}_limit{limit}.jsonl"
        if limit > 0
        else f"stage3_batadal_findings_{split}_all.jsonl"
    )

    with jsonl_path.open("w", encoding="utf-8") as jsonl:
        for row in rows:
            event = build_detection_event(row)
            detector_counts[event.detector_id] += 1

            if not event.affected_features:
                attribution_missing += 1

            unknown_features = tuple(
                feature for feature in event.affected_features
                if feature not in mapped_tags
            )

            if unknown_features:
                unmapped_feature_records += 1

            context = InvestigationContext(
                detection_event=event,
                assets=assets,
                scenario=scenario,
                # Historical rows are not asserted to be live-fresh or signed.
                evidence_integrity_valid=False,
                evidence_fresh=False,
                evidence_quality_valid=not bool(event.data_quality_flags),
            )

            proposal = coordinator.investigate_and_propose(
                context,
                request_id=f"ST3-{event.event_id}",
                requested_action="open_investigation_ticket",
                target=event.event_id,
            )

            findings = {
                finding.agent_id: finding
                for finding in proposal.findings
            }

            process = findings["process_agent"]
            asset = findings["asset_agent"]
            threat = findings["threat_agent"]

            matched_assets = asset.details.get("matched_assets", [])
            suspicious = threat.suspicious_content_flag

            if suspicious:
                suspicious_flags += 1

            output_rows.append(
                {
                    "run_id": event.run_id,
                    "event_id": event.event_id,
                    "timestamp": event.timestamp,
                    "detector_id": event.detector_id,
                    "evidence_id": event.evidence_id,
                    "alert_score": event.alert_score,
                    "threshold": event.threshold,
                    "affected_features": ";".join(event.affected_features),
                    "unmapped_features": ";".join(unknown_features),
                    "matched_assets": ";".join(matched_assets),
                    "asset_criticality": asset.details.get("max_criticality", "unknown"),
                    "process_confidence": process.confidence_category,
                    "process_hypothesis": process.hypothesis,
                    "asset_confidence": asset.confidence_category,
                    "asset_hypothesis": asset.hypothesis,
                    "threat_confidence": threat.confidence_category,
                    "threat_hypothesis": threat.hypothesis,
                    "suspicious_content_flag": suspicious,
                    "proposal_request_id": proposal.request_id,
                    "proposal_action": proposal.action,
                    "proposal_target": proposal.target,
                    "proposal_tier": proposal.tier,
                    "proposal_evidence_ids": ";".join(proposal.evidence_ids),
                    "disagreements": ";".join(proposal.disagreements),
                }
            )

            record = {
                "source": {
                    "run_id": event.run_id,
                    "event_id": event.event_id,
                    "timestamp": event.timestamp,
                    "detector_id": event.detector_id,
                    "evidence_id": event.evidence_id,
                },
                "provenance_limits": {
                    "cryptographic_signature_verified": False,
                    "live_freshness_asserted": False,
                    "ground_truth_labels_supplied_to_agents": False,
                    "maintenance_notes_supplied": False,
                },
                "agent_findings": [
                    finding.model_dump(mode="json")
                    for finding in proposal.findings
                ],
                "response_proposal": proposal.model_dump(mode="json"),
            }

            jsonl.write(json.dumps(record, ensure_ascii=False) + "\n")

    csv_path = metrics_dir / (
        f"stage3_batadal_investigations_{split}_limit{limit}.csv"
        if limit > 0
        else f"stage3_batadal_investigations_{split}_all.csv"
    )

    fieldnames = list(output_rows[0].keys()) if output_rows else []

    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        if fieldnames:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(output_rows)

    summary = {
        "split": split,
        "available_detection_records": available_count,
        "records_after_detector_filter": selected_count,
        "records_processed": len(output_rows),
        "limit": limit,
        "detector_counts": dict(detector_counts),
        "asset_audit": asset_audit,
        "asset_snapshots_loaded": len(assets),
        "mapped_tag_count": len(mapped_tags),
        "records_without_feature_attribution": attribution_missing,
        "records_with_unmapped_features": unmapped_feature_records,
        "suspicious_note_flags": suspicious_flags,
        "maintenance_notes_supplied": False,
        "ground_truth_labels_supplied_to_agents": False,
        "cryptographic_signature_verification": False,
        "live_freshness_asserted": False,
        "proposal_execution": False,
        "csv_output": str(csv_path),
        "jsonl_output": str(jsonl_path),
    }

    summary_path = metrics_dir / (
        f"stage3_batadal_summary_{split}_limit{limit}.json"
        if limit > 0
        else f"stage3_batadal_summary_{split}_all.json"
    )
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(
        f"Stage 3 BATADAL investigation complete: "
        f"{len(output_rows)}/{selected_count} records processed; "
        f"proposals generated={len(output_rows)}"
    )
    print(f"Results: {csv_path}")
    print(f"Findings: {jsonl_path}")
    print(f"Summary: {summary_path}")

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run read-only Stage 3 investigation on BATADAL detections."
    )
    parser.add_argument("--split", choices=["test"], default="test")
    parser.add_argument("--limit", type=int, default=5, help="Use 0 for all selected records.")
    parser.add_argument("--detector", default=None, help="Optional exact detector ID filter.")
    args = parser.parse_args()

    run_investigation(
        split=args.split,
        limit=args.limit,
        detector_filter=args.detector,
    )


if __name__ == "__main__":
    main()
