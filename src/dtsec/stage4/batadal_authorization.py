
"""Stage 3-to-Stage 4 authorization evaluation for historical BATADAL findings.

This module evaluates actual coordinator proposals using external OPA.
Historical evidence is not promoted to trusted or fresh status.
No physical or virtual action is executed.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from collections import Counter
from pathlib import Path
from typing import Any

from dtsec.stage4.opa_adapter import (
    OpaPolicyAdapter,
    build_policy_input,
    resolve_opa_binary,
)


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None

    ordered = sorted(values)
    index = max(0, math.ceil(q * len(ordered)) - 1)
    return round(ordered[min(index, len(ordered) - 1)], 3)


def run_authorization(
    *,
    split: str = "test",
    limit: int = 5,
) -> dict[str, Any]:

    root = Path(__file__).resolve().parents[3]
    metrics_dir = root / "artifacts" / "metrics"
    logs_dir = root / "artifacts" / "logs"

    input_path = logs_dir / f"stage3_batadal_findings_{split}_all.jsonl"

    if not input_path.is_file():
        raise FileNotFoundError(
            f"Stage 3 findings not found: {input_path}"
        )

    if limit < 0:
        raise ValueError("--limit cannot be negative.")

    opa_bin = resolve_opa_binary(
        "tools/opa.exe",
        project_root=root,
    )
    policy_file = root / "policies" / "response.rego"

    adapter = OpaPolicyAdapter(
        opa_bin=opa_bin,
        policy_file=policy_file,
        timeout_seconds=10.0,
        policy_version="1.0.0",
    )

    # Load proposals produced by the actual Stage 3 coordinator.
    source_records: list[dict[str, Any]] = []

    with input_path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSONL at line {line_number}"
                ) from exc

            source_records.append(record)

    available = len(source_records)

    if limit > 0:
        source_records = source_records[:limit]

    rows: list[dict[str, Any]] = []
    latencies: list[float] = []
    deny_reasons: Counter[str] = Counter()
    seen_request_ids: set[str] = set()

    for record in source_records:

        proposal = record.get("response_proposal")
        provenance = record.get("provenance_limits", {})
        source = record.get("source", {})

        if not isinstance(proposal, dict):
            raise ValueError("Missing or invalid response_proposal.")

        request_id = proposal.get("request_id")
        if not isinstance(request_id, str) or not request_id.strip():
            raise ValueError("Missing proposal request ID.")

        if request_id in seen_request_ids:
            raise ValueError(
                f"Duplicate proposal request ID: {request_id}"
            )
        seen_request_ids.add(request_id)

        if proposal.get("environment") != "SIMULATION_ONLY":
            raise ValueError(
                f"Unsupported proposal environment: {request_id}"
            )

        # Trust values are derived from explicit provenance attestations.
        # Missing attestations are never interpreted as successful verification.
        integrity_valid = (
            provenance.get("cryptographic_signature_verified") is True
        )
        fresh = (
            provenance.get("live_freshness_asserted") is True
        )
        quality_valid = (
            provenance.get("data_quality_verified") is True
        )
        constraints_satisfied = (
            provenance.get("runtime_safety_verified") is True
        )

        policy_input = build_policy_input(
            request_id=request_id,
            agent_id=proposal["agent_id"],
            agent_role=proposal["agent_role"],
            action=proposal["action"],
            target=proposal["target"],
            tier=proposal["tier"],
            integrity_valid=integrity_valid,
            fresh=fresh,
            quality_valid=quality_valid,
            ot_operator=False,
            safety_engineer=False,
            constraints_satisfied=constraints_satisfied,
            environment="SIMULATION_ONLY",
        )

        decision = adapter.evaluate(policy_input)
        latencies.append(decision.latency_ms)

        if not decision.allow:
            deny_reasons[decision.reason_code] += 1

        rows.append(
            {
                "request_id": request_id,
                "event_id": source.get("event_id", ""),
                "evidence_id": source.get("evidence_id", ""),
                "detector_id": source.get("detector_id", ""),
                "agent_id": proposal["agent_id"],
                "agent_role": proposal["agent_role"],
                "action": proposal["action"],
                "target": proposal["target"],
                "tier": proposal["tier"],
                "integrity_valid": integrity_valid,
                "fresh": fresh,
                "quality_valid": quality_valid,
                "constraints_satisfied": constraints_satisfied,
                "opa_allow": decision.allow,
                "reason_code": decision.reason_code,
                "reasons": ";".join(decision.reasons),
                "policy_version": decision.policy_version,
                "latency_ms": round(decision.latency_ms, 3),
                "virtual_execution": False,
                "physical_execution": False,
            }
        )

    suffix = f"{split}_limit{limit}" if limit > 0 else f"{split}_all"

    csv_path = metrics_dir / f"stage4_batadal_authorization_{suffix}.csv"
    summary_path = metrics_dir / f"stage4_batadal_authorization_summary_{suffix}.json"

    if rows:
        with csv_path.open(
            "w", encoding="utf-8", newline=""
        ) as handle:
            writer = csv.DictWriter(
                handle,
                fieldnames=list(rows[0].keys()),
            )
            writer.writeheader()
            writer.writerows(rows)

    allowed = sum(1 for row in rows if row["opa_allow"])
    denied = len(rows) - allowed

    summary = {
        "split": split,
        "available_proposals": available,
        "proposals_processed": len(rows),
        "unique_request_ids": len(seen_request_ids),
        "allowed": allowed,
        "denied": denied,
        "deny_reason_counts": dict(deny_reasons),
        "median_opa_latency_ms": percentile(latencies, 0.50),
        "p95_opa_latency_ms": percentile(latencies, 0.95),
        "historical_integrity_verified": False,
        "historical_live_freshness_verified": False,
        "historical_quality_verified": False,
        "runtime_safety_verified": False,
        "action_execution_performed": False,
        "opa_binary": str(opa_bin),
        "policy_file": str(policy_file),
        "csv_output": str(csv_path),
        "summary_output": str(summary_path),
    }

    summary_path.write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8",
    )

    print(
        f"Stage 4 BATADAL authorization complete: "
        f"{len(rows)}/{available} processed; "
        f"allowed={allowed}, denied={denied}"
    )
    print(f"Results: {csv_path}")
    print(f"Summary: {summary_path}")

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate BATADAL Stage 3 proposals through external OPA."
    )
    parser.add_argument("--split", choices=["test"], default="test")
    parser.add_argument(
        "--limit",
        type=int,
        default=5,
        help="Number of proposals; use 0 for all.",
    )

    args = parser.parse_args()

    run_authorization(
        split=args.split,
        limit=args.limit,
    )


if __name__ == "__main__":
    main()
