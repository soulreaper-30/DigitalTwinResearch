
"""V2.1.2 fail-closed validation of historical Stage 3 bundles."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from dtsec.v2.stage3_signed import AgentIdentityRegistry
from dtsec.v2_1.stage3_v2_1 import SignedProposalBundle
from dtsec.v2_1_1.stage3_v2_1_1 import verify_bundle_v2_1_1

from dtsec.v2_1_2.canonical_auth import (
    build_canonical_auth_payload,
    attach_canonical_digest,
    eval_opa_cli_strict,
)


def evaluate_historical_bundles_fail_closed(
    *,
    bundles: list[SignedProposalBundle],
    registry: AgentIdentityRegistry,
    run_id: str,
    opa_binary: Path,
    policy_file: Path,
    output_dir: Path,
    timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    """Verify real historical bundles and require OPA to deny stale evidence."""

    if not bundles:
        raise ValueError("No historical Stage 3 bundles supplied.")

    if timeout_seconds <= 0:
        raise ValueError("OPA timeout must be positive.")

    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    seen_nonces: set[str] = set()
    rows: list[dict[str, Any]] = []

    for index, bundle in enumerate(bundles, start=1):

        verified, verification_reason = verify_bundle_v2_1_1(
            bundle,
            registry,
            seen_nonces,
            required_min_findings=3,
            expected_proposal_capability="emit_proposal_tier1",
        )

        pp = bundle.proposal_envelope.payload
        evidence = bundle.evidence_envelope.payload

        request_id = pp["request_id"]
        agent_id = pp["agent_id"]
        action = pp["action"]
        target = pp["target"]
        tier = pp["tier"]

        agent_record = registry.get(agent_id)

        if not verified:
            rows.append({
                "run_id": run_id,
                "request_id": request_id,
                "evidence_id": pp.get("evidence_id"),
                "bundle_verified": False,
                "bundle_reason": verification_reason,
                "opa_allow": False,
                "opa_reason": "NOT_EVALUATED_INVALID_BUNDLE",
                "stale_evidence_denied": False,
                "bound_digest_matched": False,
                "receipt_issued": False,
            })
            continue

        if agent_record is None or not agent_record.active:
            raise ValueError(
                f"Verified bundle has no active coordinator: {request_id}"
            )

        if action != "open_investigation_ticket" or tier != 1:
            raise ValueError(
                f"Unexpected historical proposal action or tier: {request_id}"
            )

        quality_flags = bundle.event_record.get(
            "data_quality_flags", []
        )

        quality_valid = (
            isinstance(quality_flags, (list, tuple))
            and len(quality_flags) == 0
        )

        # Historical benchmark evidence is deliberately NOT live-fresh.
        policy_input = build_canonical_auth_payload(
            schema_version="2.1.2",
            request_id=request_id,
            run_id=pp["run_id"],
            policy_version="2.1.2",
            agent={
                "id": agent_id,
                "role": agent_record.role,
                "registry_active": agent_record.active,
                "requested_capability": pp["requested_capability"],
            },
            proposal={
                "action": action,
                "target": target,
                "tier": tier,
            },
            evidence={
                "evidence_id": pp["evidence_id"],
                "evidence_digest": bundle.evidence_digest,
                "integrity_valid": True,
                "signature_verified": True,
                "fresh": False,
                "quality_valid": quality_valid,
                "timestamp_utc": evidence.get("timestamp_utc"),
                "expires_at_utc": evidence.get("expires_at_utc"),
            },
            approvals={},
            recovery=None,
            simulation={
                "constraints_satisfied": False,
                "safety_envelope_status": "INDETERMINATE",
            },
            nonce=pp["nonce"],
            environment="SIMULATION_ONLY",
        )

        policy_input = attach_canonical_digest(policy_input)

        decision = eval_opa_cli_strict(
            opa_bin=opa_binary,
            policy_file=policy_file,
            policy_input=policy_input,
            timeout_s=timeout_seconds,
            expected_policy_version="2.1.2",
        )

        stale_reason_present = (
            "INVALID_UNSIGNED_OR_STALE_EVIDENCE"
            in decision.reasons
        )

        bound_digest_matched = (
            decision.bound_request_digest
            == policy_input["request_digest"]
        )

        rows.append({
            "run_id": run_id,
            "request_id": request_id,
            "evidence_id": pp["evidence_id"],
            "bundle_verified": True,
            "bundle_reason": verification_reason,
            "live_fresh": False,
            "opa_allow": decision.allow,
            "opa_reason": decision.reason_code,
            "opa_reasons": list(decision.reasons),
            "stale_evidence_denied": stale_reason_present,
            "bound_digest_matched": bound_digest_matched,
            "opa_latency_ms": round(decision.latency_ms, 3),
            "receipt_issued": False,
        })

    total = len(rows)

    verified_count = sum(
        row["bundle_verified"] for row in rows
    )

    denied_count = sum(
        row["opa_allow"] is False
        and row["opa_reason"] != "NOT_EVALUATED_INVALID_BUNDLE"
        for row in rows
    )

    stale_denied_count = sum(
        row["stale_evidence_denied"] for row in rows
    )

    timeout_count = sum(
        row["opa_reason"] == "OPA_TIMEOUT_FAIL_CLOSED"
        for row in rows
    )

    unexpected_allow_count = sum(
        row["opa_allow"] is True for row in rows
    )

    overall_pass = (
        verified_count == total
        and stale_denied_count == total
        and unexpected_allow_count == 0
        and timeout_count == 0
        and all(row["bound_digest_matched"] for row in rows)
    )

    summary = {
        "run_id": run_id,
        "pipeline_version": "2.1.2",
        "evidence_source": "HISTORICAL_BATADAL_STAGE3",
        "live_fresh": False,
        "total": total,
        "verified_count": verified_count,
        "denied_count": denied_count,
        "stale_evidence_denied_count": stale_denied_count,
        "opa_timeout_count": timeout_count,
        "unexpected_allow_count": unexpected_allow_count,
        "receipt_issued_count": 0,
        "overall_pass": overall_pass,
    }

    csv_path = output_dir / "v2_1_2_historical_fail_closed.csv"
    json_path = output_dir / "v2_1_2_historical_summary.json"

    fieldnames = list(rows[0].keys())

    with csv_path.open(
        "w", newline="", encoding="utf-8"
    ) as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=fieldnames,
        )
        writer.writeheader()

        for row in rows:
            writer.writerow({
                key: (
                    json.dumps(value)
                    if isinstance(value, (list, dict))
                    else value
                )
                for key, value in row.items()
            })

    json_path.write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8",
    )

    return summary
