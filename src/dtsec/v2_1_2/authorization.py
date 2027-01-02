
"""V2.1.2 signed Tier-4 approvals and external OPA authorization."""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dtsec.v2.crypto import (
    EphemeralKeyPair,
    sha256_hex,
    verify_signature,
)
from dtsec.v2_1_2.execution_receipt import (
    ExecutionReceiptError,
    issue_execution_receipt,
    verify_execution_receipt,
)
from dtsec.v2.stage5_recovery import create_signed_snapshot
from dtsec.v2_1.stage4_v2_1 import (
    compute_proposal_digest,
    compute_authorization_digest,
    sign_bound_approval,
    verify_bound_approval,
)
from dtsec.v2_1_1.stage3_v2_1_1 import verify_bundle_v2_1_1
from dtsec.v2_1_2.integration import SyntheticTier4Fixture
from dtsec.v2_1_2.canonical_auth import (
    build_canonical_auth_payload,
    attach_canonical_digest,
    eval_opa_cli_strict,
)


@dataclass(frozen=True)
class VerifiedSnapshot:
    snapshot_id: str
    snapshot_digest: str
    manifest_path: Path
    plant: dict[str, Any]
    twin: dict[str, Any]
    manifest_verified: bool
    file_hashes_verified: bool
    dual_state_consistent: bool
    constraints_satisfied: bool

    @property
    def snapshot_verified(self) -> bool:
        return self.manifest_verified and self.file_hashes_verified


@dataclass(frozen=True)
class Tier4AuthorizationResult:
    decision: Any
    policy_input: dict[str, Any]
    proposal_digest: str
    authorization_digest: str
    approval_envelopes: tuple[dict[str, Any], ...]


def _parse_aware_timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string.")

    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone.")

    return parsed.astimezone(timezone.utc)


def _check_dual_state(
    plant: dict[str, Any],
    twin: dict[str, Any],
    tolerance: float,
) -> bool:

    if plant.get("pump_status") != twin.get("estimated_pump_status"):
        return False

    p_levels = plant.get("tank_levels_m")
    t_levels = twin.get("estimated_tank_levels_m")

    if not isinstance(p_levels, dict) or not isinstance(t_levels, dict):
        return False

    if not p_levels or set(p_levels) != set(t_levels):
        return False

    for key in p_levels:
        p = p_levels[key]
        t = t_levels[key]

        if isinstance(p, bool) or isinstance(t, bool):
            return False

        try:
            p = float(p)
            t = float(t)
        except (TypeError, ValueError):
            return False

        import math

        if not math.isfinite(p) or not math.isfinite(t):
            return False

        if abs(p - t) > tolerance:
            return False

    return True


def create_and_verify_signed_snapshot(
    *,
    snapshot_root: Path,
    manifest_root: Path,
    signer: EphemeralKeyPair,
    snapshot_id: str,
    plant: dict[str, Any],
    twin: dict[str, Any],
    environment_id: str = "SIMULATION_ONLY",
    tolerance: float = 0.05,
    minimum_level_m: float = 0.20,
    maximum_level_m: float = 6.00,
) -> VerifiedSnapshot:
    """Create an actual signed snapshot and independently verify its files."""

    if not isinstance(snapshot_id, str) or not snapshot_id.strip():
        raise ValueError("Invalid snapshot ID.")

    snapshot_root = snapshot_root.resolve()
    manifest_root = manifest_root.resolve()

    snapshot_root.mkdir(parents=True, exist_ok=True)
    manifest_root.mkdir(parents=True, exist_ok=True)

    snapshot_dir = snapshot_root / snapshot_id
    manifest_path = manifest_root / f"{snapshot_id}.signed_manifest.json"

    if snapshot_dir.exists() or manifest_path.exists():
        raise FileExistsError("Refusing to overwrite an existing snapshot.")

    create_signed_snapshot(
        snapshot_root,
        manifest_root,
        signer,
        snapshot_id=snapshot_id,
        version=1,
        env_id=environment_id,
        plant=plant,
        twin=twin,
    )

    return verify_signed_snapshot(
        snapshot_dir=snapshot_dir,
        manifest_path=manifest_path,
        signer_public_key=signer.public_key_b64,
        expected_snapshot_id=snapshot_id,
        expected_environment=environment_id,
        tolerance=tolerance,
        minimum_level_m=minimum_level_m,
        maximum_level_m=maximum_level_m,
    )


def verify_signed_snapshot(
    *,
    snapshot_dir: Path,
    manifest_path: Path,
    signer_public_key: str,
    expected_snapshot_id: str,
    expected_environment: str = "SIMULATION_ONLY",
    tolerance: float = 0.05,
    minimum_level_m: float = 0.20,
    maximum_level_m: float = 6.00,
) -> VerifiedSnapshot:
    """Verify the real signed manifest, exact files and payload digest."""

    import hashlib

    snapshot_dir = snapshot_dir.resolve(strict=True)
    manifest_path = manifest_path.resolve(strict=True)

    if snapshot_dir.is_symlink() or manifest_path.is_symlink():
        raise ValueError("Snapshot symlinks are not accepted.")

    envelope = json.loads(manifest_path.read_text(encoding="utf-8"))

    if not isinstance(envelope, dict) or set(envelope) != {
        "body", "signature_b64"
    }:
        raise ValueError("Invalid manifest envelope.")

    body = envelope["body"]
    signature = envelope["signature_b64"]

    required_fields = {
        "schema_version",
        "snapshot_id",
        "version",
        "environment_id",
        "created_at_utc",
        "twin_config_hash",
        "expected_files",
        "file_hashes",
        "key_id",
        "trust_root_note",
    }

    if not isinstance(body, dict) or set(body) != required_fields:
        raise ValueError("Invalid signed manifest body.")

    if body["snapshot_id"] != expected_snapshot_id:
        raise ValueError("Snapshot ID mismatch.")

    if body["environment_id"] != expected_environment:
        raise ValueError("Snapshot environment mismatch.")

    _parse_aware_timestamp(body["created_at_utc"], "created_at_utc")

    if not verify_signature(body, signature, signer_public_key):
        raise ValueError("Snapshot manifest signature invalid.")

    expected_files = {"plant_state.json", "twin_state.json"}

    if set(body["expected_files"]) != expected_files:
        raise ValueError("Unexpected signed snapshot file set.")

    if {p.name for p in snapshot_dir.iterdir()} != expected_files:
        raise ValueError("Actual snapshot file set differs from manifest.")

    file_bytes = {}

    for name in expected_files:
        path = snapshot_dir / name

        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Unsafe snapshot file: {name}")

        raw = path.read_bytes()
        actual_hash = hashlib.sha256(raw).hexdigest()

        if body["file_hashes"].get(name) != actual_hash:
            raise ValueError(f"Snapshot file hash mismatch: {name}")

        file_bytes[name] = raw

    plant = json.loads(file_bytes["plant_state.json"])
    twin = json.loads(file_bytes["twin_state.json"])

    if not isinstance(plant, dict) or not isinstance(twin, dict):
        raise ValueError("Plant and twin states must be JSON objects.")

    if twin.get("twin_config_hash", "") != body["twin_config_hash"]:
        raise ValueError("Twin configuration hash mismatch.")

    dual_ok = _check_dual_state(plant, twin, tolerance)

    levels = plant.get("tank_levels_m", {})

    constraints_ok = (
        dual_ok
        and minimum_level_m <= maximum_level_m
        and all(
            not isinstance(v, bool)
            and isinstance(v, (int, float))
            and minimum_level_m <= float(v) <= maximum_level_m
            for v in levels.values()
        )
    )

    snapshot_digest = sha256_hex({
        "plant": plant,
        "twin": twin,
    })

    return VerifiedSnapshot(
        snapshot_id=expected_snapshot_id,
        snapshot_digest=snapshot_digest,
        manifest_path=manifest_path,
        plant=plant,
        twin=twin,
        manifest_verified=True,
        file_hashes_verified=True,
        dual_state_consistent=dual_ok,
        constraints_satisfied=constraints_ok,
    )


def _build_signed_approvals(
    fixture: SyntheticTier4Fixture,
    *,
    proposal_digest: str,
    request_id: str,
    action: str,
    target: str,
    tier: int,
    policy_version: str,
    nonce_ledger: set[str],
) -> tuple[dict[str, Any], list[dict[str, Any]], str]:

    roles = (
        ("ot_operator", "operator-001"),
        ("system_owner", "owner-001"),
    )

    records = []
    policy_approvals = {}
    used_ids = set()
    used_keys = set()
    pending_nonces = set()

    now = datetime.now(timezone.utc)

    for role, approver_id in roles:
        keypair = fixture.approver_keys[role]

        if approver_id in used_ids or keypair.key_id in used_keys:
            raise ValueError("Tier-4 approvers must be distinct.")

        used_ids.add(approver_id)
        used_keys.add(keypair.key_id)

        nonce = secrets.token_urlsafe(32)

        if nonce in nonce_ledger or nonce in pending_nonces:
            raise ValueError("Approval nonce replay.")

        pending_nonces.add(nonce)

        record = sign_bound_approval(
            keypair,
            proposal_digest=proposal_digest,
            request_id=request_id,
            action=action,
            target=target,
            tier=tier,
            approver_id=approver_id,
            role=role,
            nonce=nonce,
            ttl_s=180,
        )

        if record.get("key_id") != keypair.key_id:
            raise ValueError("Approval signing key ID mismatch.")

        body = record.get("body", {})

        issued = _parse_aware_timestamp(
            body.get("issued_at_utc"), "approval issued_at_utc"
        )
        expires = _parse_aware_timestamp(
            body.get("expires_at_utc"), "approval expires_at_utc"
        )

        if issued > now.replace(microsecond=0) + __import__(
            "datetime"
        ).timedelta(seconds=5):
            raise ValueError("Approval issuance time is in the future.")

        if expires <= now or expires <= issued:
            raise ValueError("Approval expired or has invalid validity interval.")

        valid, reason = verify_bound_approval(
            record,
            expected_proposal_digest=proposal_digest,
            expected_req_id=request_id,
            expected_action=action,
            expected_target=target,
            expected_tier=tier,
            expected_role=role,
            trusted_pubs={approver_id: keypair.public_key_b64},
        )

        if not valid:
            raise ValueError(f"Approval verification failed: {reason}")

        approval_digest = sha256_hex({
            "body": record["body"],
            "sig": record["sig"],
            "key_id": record["key_id"],
        })

        records.append(record)

        policy_approvals[role] = {
            "verified": True,
            "role": role,
            "approver_id": approver_id,
            "approval_digest": approval_digest,
            "issued_at_utc": body["issued_at_utc"],
            "expires_at_utc": body["expires_at_utc"],
            "nonce": nonce,
            "key_id": keypair.key_id,
            "signature_b64": record["sig"],
        }

    if len(used_ids) != 2 or len(used_keys) != 2:
        raise ValueError("Distinct approver identity validation failed.")

    if len(pending_nonces) != 2:
        raise ValueError("Approval nonces must be distinct.")

    authorization_digest = compute_authorization_digest(
        proposal_digest=proposal_digest,
        approval_envelopes=records,
        policy_version=policy_version,
    )

    nonce_ledger.update(pending_nonces)

    policy_approvals["authorization_digest"] = authorization_digest

    return policy_approvals, records, authorization_digest


def authorize_tier4_with_opa(
    *,
    fixture: SyntheticTier4Fixture,
    snapshot: VerifiedSnapshot,
    opa_binary: Path,
    policy_file: Path,
    stage3_nonce_ledger: set[str] | None = None,
    approval_nonce_ledger: set[str] | None = None,
    policy_version: str = "2.1.2",
) -> Tier4AuthorizationResult:
    """Verify Stage 3 and approvals, then perform strict external OPA authorization."""

    if not snapshot.snapshot_verified:
        raise ValueError("Snapshot integrity verification failed.")

    bundle_nonces = (
        stage3_nonce_ledger
        if stage3_nonce_ledger is not None
        else set()
    )

    approval_nonces = (
        approval_nonce_ledger
        if approval_nonce_ledger is not None
        else set()
    )

    valid, reason = verify_bundle_v2_1_1(
        fixture.bundle,
        fixture.registry,
        bundle_nonces,
        required_min_findings=3,
        expected_proposal_capability="emit_proposal_sim",
    )

    if not valid:
        raise ValueError(f"Stage 3 bundle rejected: {reason}")

    evidence_payload = fixture.bundle.evidence_envelope.payload
    proposal_payload = fixture.bundle.proposal_envelope.payload

    now = datetime.now(timezone.utc)

    issued = _parse_aware_timestamp(
        evidence_payload.get("timestamp_utc"), "evidence timestamp"
    )
    expires = _parse_aware_timestamp(
        evidence_payload.get("expires_at_utc"), "evidence expiry"
    )

    if issued > now + __import__("datetime").timedelta(seconds=5):
        raise ValueError("Evidence timestamp is in the future.")

    if expires <= now or expires <= issued:
        raise ValueError("Evidence is stale.")

    if (now - issued).total_seconds() > 600:
        raise ValueError("Evidence exceeds the maximum freshness window.")

    request_id = proposal_payload["request_id"]
    run_id = proposal_payload["run_id"]
    agent_id = proposal_payload["agent_id"]
    action = proposal_payload["action"]
    target = proposal_payload["target"]
    tier = proposal_payload["tier"]

    if action != "restore_trusted_snapshot" or tier != 4:
        raise ValueError("Proposal is not a Tier-4 snapshot recovery.")

    if target != snapshot.snapshot_id:
        raise ValueError("Proposal target does not match signed snapshot.")

    if evidence_payload["evidence_id"] != proposal_payload["evidence_id"]:
        raise ValueError("Evidence and proposal identifiers differ.")

    agent_record = fixture.registry.get(agent_id)

    if agent_record is None or not agent_record.active:
        raise ValueError("Coordinator identity is not trusted.")

    capability = proposal_payload["requested_capability"]

    if (
        agent_record.role != proposal_payload["role"]
        or capability not in agent_record.permitted_capabilities
    ):
        raise ValueError("Coordinator capability validation failed.")

    proposal_digest = compute_proposal_digest(
        request_id=request_id,
        action=action,
        target=target,
        tier=tier,
        evidence_digest=fixture.bundle.evidence_digest,
        agent_id=agent_id,
        policy_version=policy_version,
    )

    approvals, approval_records, authorization_digest = (
        _build_signed_approvals(
            fixture,
            proposal_digest=proposal_digest,
            request_id=request_id,
            action=action,
            target=target,
            tier=tier,
            policy_version=policy_version,
            nonce_ledger=approval_nonces,
        )
    )

    policy_input = build_canonical_auth_payload(
        schema_version="2.1.2",
        request_id=request_id,
        run_id=run_id,
        policy_version=policy_version,
        agent={
            "id": agent_id,
            "role": agent_record.role,
            "registry_active": agent_record.active,
            "requested_capability": capability,
        },
        proposal={
            "action": action,
            "target": target,
            "tier": tier,
        },
        evidence={
            "evidence_id": evidence_payload["evidence_id"],
            "evidence_digest": fixture.bundle.evidence_digest,
            "integrity_valid": True,
            "signature_verified": True,
            "fresh": True,
            "quality_valid": (
                bool(evidence_payload.get("event_id"))
                and bool(evidence_payload.get("evidence_id"))
                and evidence_payload.get("source")
                == "SYNTHETIC_SOFTWARE_FIXTURE"
                and evidence_payload.get("ground_truth_labels_exposed")
                is False
            ),
            "timestamp_utc": evidence_payload["timestamp_utc"],
            "expires_at_utc": evidence_payload["expires_at_utc"],
        },
        approvals=approvals,
        recovery={
            "snapshot_id": snapshot.snapshot_id,
            "snapshot_digest": snapshot.snapshot_digest,
            "snapshot_verified": snapshot.snapshot_verified,
            "dual_state_consistent": snapshot.dual_state_consistent,
        },
        simulation={
            "constraints_satisfied": snapshot.constraints_satisfied,
            "safety_envelope_status": (
                "ALLOW" if snapshot.constraints_satisfied else "DENY"
            ),
        },
        nonce=secrets.token_urlsafe(32),
        environment="SIMULATION_ONLY",
    )

    policy_input = attach_canonical_digest(policy_input)

    decision = eval_opa_cli_strict(
        opa_bin=opa_binary,
        policy_file=policy_file,
        policy_input=policy_input,
        timeout_s=5.0,
        expected_policy_version=policy_version,
    )

    return Tier4AuthorizationResult(
        decision=decision,
        policy_input=policy_input,
        proposal_digest=proposal_digest,
        authorization_digest=authorization_digest,
        approval_envelopes=tuple(approval_records),
    )

@dataclass(frozen=True)
class ExecutionReceiptHandoff:
    receipt: dict[str, Any]
    verified_body: dict[str, Any]
    issuer_key_id: str
    issuer_public_key: str


def issue_receipt_after_authorization(
    *,
    authorization: Tier4AuthorizationResult,
    snapshot: VerifiedSnapshot,
    issuer_keypair: EphemeralKeyPair,
    ttl_seconds: int = 90,
) -> ExecutionReceiptHandoff:
    """Issue a signed receipt only after strict, bound OPA authorization."""

    decision = authorization.decision
    policy_input = authorization.policy_input

    if decision.allow is not True:
        raise ExecutionReceiptError(
            "OPA_NOT_ALLOWED",
            "A denied OPA decision cannot issue an execution receipt.",
        )

    if not snapshot.snapshot_verified:
        raise ExecutionReceiptError(
            "SNAPSHOT_NOT_VERIFIED",
            "Cannot issue a receipt for an unverified snapshot.",
        )

    if not snapshot.dual_state_consistent or not snapshot.constraints_satisfied:
        raise ExecutionReceiptError(
            "SNAPSHOT_CONSTRAINTS_FAILED",
            "Snapshot consistency and constraints must both pass.",
        )

    request_id = policy_input["request_id"]
    request_digest = policy_input["request_digest"]

    expected = {
        "request_id": request_id,
        "bound_request_id": request_id,
        "bound_request_digest": request_digest,
        "policy_version": "2.1.2",
        "action": "restore_trusted_snapshot",
        "target": snapshot.snapshot_id,
        "tier": 4,
    }

    for field, value in expected.items():
        actual = getattr(decision, field, None)

        if actual != value:
            raise ExecutionReceiptError(
                "OPA_BINDING_MISMATCH",
                f"Authorization binding mismatch: {field}.",
            )

    recovery = policy_input.get("recovery", {})

    if (
        recovery.get("snapshot_id") != snapshot.snapshot_id
        or recovery.get("snapshot_digest") != snapshot.snapshot_digest
        or recovery.get("snapshot_verified") is not True
        or recovery.get("dual_state_consistent") is not True
    ):
        raise ExecutionReceiptError(
            "SNAPSHOT_BINDING_MISMATCH",
            "Authorization request does not bind the verified snapshot.",
        )

    # Receipt creation is permitted only after every binding above passes.
    receipt = issue_execution_receipt(
        decision=decision,
        request_digest=request_digest,
        proposal_digest=authorization.proposal_digest,
        snapshot_id=snapshot.snapshot_id,
        snapshot_digest=snapshot.snapshot_digest,
        issuer_keypair=issuer_keypair,
        ttl_seconds=ttl_seconds,
    )

    # Independently verify the issued receipt before handing it to Stage 5.
    verified_body = verify_execution_receipt(
        envelope=receipt,
        trusted_issuers={
            issuer_keypair.key_id: issuer_keypair.public_key_b64
        },
        expected_request_id=request_id,
        expected_request_digest=request_digest,
        expected_proposal_digest=authorization.proposal_digest,
        expected_policy_version="2.1.2",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_snapshot_digest=snapshot.snapshot_digest,
    )

    return ExecutionReceiptHandoff(
        receipt=receipt,
        verified_body=verified_body,
        issuer_key_id=issuer_keypair.key_id,
        issuer_public_key=issuer_keypair.public_key_b64,
    )
