
"""Signed, short-lived Stage 4 execution receipts for V2.1.2.

The receipt is issued only after strict OPA response binding succeeds.
The recovery worker verifies it using a separately provisioned trusted
issuer public key. Replay consumption is handled transactionally by
the recovery worker, not by this module.
"""

from __future__ import annotations

import re
import secrets
import uuid

from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from dtsec.v2.crypto import EphemeralKeyPair, verify_signature


RECEIPT_SCHEMA_VERSION = "DTSEC-EXEC-RECEIPT-1.0"
RECOVERY_ACTION = "restore_trusted_snapshot"
RECOVERY_TIER = 4
RECEIPT_AUDIENCE = "dtsec.v2_1_2.recovery_worker"
RECEIPT_ENVIRONMENT = "SIMULATION_ONLY"
MAX_RECEIPT_TTL_SECONDS = 120
CLOCK_SKEW_SECONDS = 5

RECEIPT_BODY_FIELDS = frozenset({
    "schema_version",
    "receipt_id",
    "issuer_key_id",
    "audience",
    "request_id",
    "request_digest",
    "proposal_digest",
    "policy_version",
    "opa_reason_code",
    "action",
    "target",
    "tier",
    "snapshot_id",
    "snapshot_digest",
    "environment",
    "issued_at_utc",
    "expires_at_utc",
    "nonce",
})


class ExecutionReceiptError(ValueError):
    """Raised when an execution receipt fails strict validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _require_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ExecutionReceiptError(
            "INVALID_FIELD",
            f"{field} must be a non-empty string.",
        )
    return value


def _require_digest(value: Any, field: str) -> str:
    value = _require_string(value, field)
    if re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ExecutionReceiptError(
            "INVALID_DIGEST",
            f"{field} must be a lowercase SHA-256 hex digest.",
        )
    return value


def _utc_now(now: datetime | None = None) -> datetime:
    result = now if now is not None else datetime.now(timezone.utc)

    if result.tzinfo is None or result.utcoffset() is None:
        raise ExecutionReceiptError(
            "NAIVE_DATETIME",
            "A timezone-aware UTC datetime is required.",
        )

    return result.astimezone(timezone.utc)


def _parse_utc(value: Any, field: str) -> datetime:
    value = _require_string(value, field)

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ExecutionReceiptError(
            "INVALID_TIMESTAMP",
            f"{field} is not a valid ISO-8601 timestamp.",
        ) from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ExecutionReceiptError(
            "NAIVE_TIMESTAMP",
            f"{field} must contain a timezone.",
        )

    return parsed.astimezone(timezone.utc)


def issue_execution_receipt(
    *,
    decision: Any,
    request_digest: str,
    proposal_digest: str,
    snapshot_id: str,
    snapshot_digest: str,
    issuer_keypair: EphemeralKeyPair,
    ttl_seconds: int = 90,
    now: datetime | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Create a signed receipt from a strictly bound successful OPA decision.

    This function does not independently invoke OPA. The caller must pass
    the OpaDecision returned by the existing strict OPA adapter.
    """

    if getattr(decision, "allow", None) is not True:
        raise ExecutionReceiptError(
            "OPA_NOT_ALLOWED",
            "Cannot issue a receipt for a denied authorization.",
        )

    reason = _require_string(
        getattr(decision, "reason_code", None),
        "reason_code",
    )
    if not reason.startswith("ALLOW_"):
        raise ExecutionReceiptError(
            "INVALID_OPA_REASON",
            "The OPA reason code does not represent an allow decision.",
        )

    request_id = _require_string(
        getattr(decision, "request_id", None),
        "request_id",
    )
    policy_version = _require_string(
        getattr(decision, "policy_version", None),
        "policy_version",
    )

    action = getattr(decision, "action", None)
    target = _require_string(
        getattr(decision, "target", None),
        "target",
    )
    tier = getattr(decision, "tier", None)
    if action != RECOVERY_ACTION:
        raise ExecutionReceiptError(
            "OPA_ACTION_BINDING_MISMATCH",
            "OPA decision action does not match the required recovery action.",
        )

    if isinstance(tier, bool) or tier != RECOVERY_TIER:
        raise ExecutionReceiptError(
            "INVALID_RECOVERY_TIER",
            "Snapshot recovery requires Tier 4.",
        )

    if not hasattr(decision, "bound_request_id"):
        raise ExecutionReceiptError(
            "MISSING_OPA_BINDING",
            "The decision has no bound request identifier.",
        )

    if getattr(decision, "bound_request_id", None) != request_id:
        raise ExecutionReceiptError(
            "REQUEST_BINDING_MISMATCH",
            "Decision request identifier does not match its OPA binding.",
        )
    if getattr(decision, "bound_request_id", None) != request_id:
        raise ExecutionReceiptError(
            "REQUEST_BINDING_MISMATCH",
            "OPA decision request binding does not match.",
        )

    request_digest = _require_digest(request_digest, "request_digest")
    proposal_digest = _require_digest(proposal_digest, "proposal_digest")
    snapshot_digest = _require_digest(snapshot_digest, "snapshot_digest")
    snapshot_id = _require_string(snapshot_id, "snapshot_id")

    if getattr(decision, "bound_request_digest", None) != request_digest:
        raise ExecutionReceiptError(
            "REQUEST_DIGEST_MISMATCH",
            "OPA decision digest binding does not match.",
        )
    if getattr(decision, "action", None) != RECOVERY_ACTION:
        raise ExecutionReceiptError(
            "OPA_ACTION_BINDING_MISMATCH",
            "OPA decision action does not match the recovery action.",
        )

    if getattr(decision, "target", None) != target:
        raise ExecutionReceiptError(
            "OPA_TARGET_BINDING_MISMATCH",
            "OPA decision target does not match the authorized snapshot.",
        )

    bound_tier = getattr(decision, "tier", None)

    if isinstance(bound_tier, bool) or bound_tier != RECOVERY_TIER:
        raise ExecutionReceiptError(
            "OPA_TIER_BINDING_MISMATCH",
            "OPA decision tier does not match Tier 4.",
        )

    if target != snapshot_id:
        raise ExecutionReceiptError(
            "OPA_TARGET_BINDING_MISMATCH",
            "OPA decision target does not match the authorized snapshot ID.",
        )

    if not isinstance(ttl_seconds, (int, float)) or isinstance(ttl_seconds, bool):
        raise ExecutionReceiptError("INVALID_TTL", "TTL must be numeric.")

    if not 0 < ttl_seconds <= MAX_RECEIPT_TTL_SECONDS:
        raise ExecutionReceiptError(
            "INVALID_TTL",
            f"TTL must be between 1 and {MAX_RECEIPT_TTL_SECONDS} seconds.",
        )

    issued = _utc_now(now)
    expires = issued + timedelta(seconds=ttl_seconds)

    if nonce is None:
        nonce = secrets.token_urlsafe(32)

    nonce = _require_string(nonce, "nonce")

    if len(nonce) < 32:
        raise ExecutionReceiptError(
            "WEAK_NONCE",
            "Receipt nonce must contain at least 32 characters.",
        )

    key_id = _require_string(issuer_keypair.key_id, "issuer_key_id")

    body = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "receipt_id": str(uuid.uuid4()),
        "issuer_key_id": key_id,
        "audience": RECEIPT_AUDIENCE,
        "request_id": request_id,
        "request_digest": request_digest,
        "proposal_digest": proposal_digest,
        "policy_version": policy_version,
        "opa_reason_code": reason,
        "action": RECOVERY_ACTION,
        "target": target,
        "tier": RECOVERY_TIER,
        "snapshot_id": snapshot_id,
        "snapshot_digest": snapshot_digest,
        "environment": RECEIPT_ENVIRONMENT,
        "issued_at_utc": issued.isoformat(),
        "expires_at_utc": expires.isoformat(),
        "nonce": nonce,
    }

    return {
        "body": body,
        "signature_b64": issuer_keypair.sign(body),
    }


def verify_execution_receipt(
    *,
    envelope: Any,
    trusted_issuers: Mapping[str, str],
    expected_request_id: str,
    expected_request_digest: str,
    expected_proposal_digest: str,
    expected_policy_version: str,
    expected_snapshot_id: str,
    expected_snapshot_digest: str,
    now: datetime | None = None,
    max_ttl_seconds: int = MAX_RECEIPT_TTL_SECONDS,
) -> dict[str, Any]:
    """Independently verify signature, issuer, expiry and all recovery bindings.

    `trusted_issuers` must come from a worker-controlled trust store,
    never from the untrusted recovery job.
    """

    if not isinstance(envelope, dict) or set(envelope) != {
        "body",
        "signature_b64",
    }:
        raise ExecutionReceiptError(
            "INVALID_ENVELOPE",
            "Receipt envelope has an invalid structure.",
        )

    body = envelope["body"]
    signature = envelope["signature_b64"]

    if not isinstance(body, dict) or set(body) != RECEIPT_BODY_FIELDS:
        raise ExecutionReceiptError(
            "INVALID_RECEIPT_BODY",
            "Receipt body is missing fields or contains unexpected fields.",
        )

    if not isinstance(trusted_issuers, Mapping):
        raise ExecutionReceiptError(
            "INVALID_TRUST_STORE",
            "Trusted issuer registry must be a mapping.",
        )

    key_id = _require_string(body["issuer_key_id"], "issuer_key_id")
    public_key = trusted_issuers.get(key_id)

    if not isinstance(public_key, str) or not public_key:
        raise ExecutionReceiptError(
            "UNTRUSTED_ISSUER",
            "Execution receipt issuer is not trusted.",
        )

    if not isinstance(signature, str) or not verify_signature(
        body,
        signature,
        public_key,
    ):
        raise ExecutionReceiptError(
            "INVALID_SIGNATURE",
            "Execution receipt signature verification failed.",
        )

    if body["schema_version"] != RECEIPT_SCHEMA_VERSION:
        raise ExecutionReceiptError(
            "SCHEMA_VERSION_MISMATCH",
            "Unsupported execution receipt schema.",
        )

    if body["audience"] != RECEIPT_AUDIENCE:
        raise ExecutionReceiptError(
            "AUDIENCE_MISMATCH",
            "Receipt was not issued for this recovery worker.",
        )

    if body["environment"] != RECEIPT_ENVIRONMENT:
        raise ExecutionReceiptError(
            "ENVIRONMENT_MISMATCH",
            "Receipt is not valid for the simulation environment.",
        )

    if body["action"] != RECOVERY_ACTION:
        raise ExecutionReceiptError(
            "ACTION_MISMATCH",
            "Receipt does not authorize snapshot recovery.",
        )

    if isinstance(body["tier"], bool) or body["tier"] != RECOVERY_TIER:
        raise ExecutionReceiptError(
            "TIER_MISMATCH",
            "Receipt does not authorize Tier 4.",
        )

    if not str(body["opa_reason_code"]).startswith("ALLOW_"):
        raise ExecutionReceiptError(
            "OPA_REASON_NOT_ALLOWED",
            "Receipt does not contain an OPA allow reason.",
        )

    _require_string(body["receipt_id"], "receipt_id")
    _require_string(body["request_id"], "request_id")
    _require_string(body["policy_version"], "policy_version")
    _require_string(body["target"], "target")
    _require_string(body["snapshot_id"], "snapshot_id")
    _require_string(body["nonce"], "nonce")

    if len(body["nonce"]) < 32:
        raise ExecutionReceiptError("WEAK_NONCE", "Receipt nonce is too short.")

    for field in (
        "request_digest",
        "proposal_digest",
        "snapshot_digest",
    ):
        _require_digest(body[field], field)

    expected_values = {
        "request_id": expected_request_id,
        "request_digest": expected_request_digest,
        "proposal_digest": expected_proposal_digest,
        "policy_version": expected_policy_version,
        "snapshot_id": expected_snapshot_id,
        "snapshot_digest": expected_snapshot_digest,
        "target": expected_snapshot_id,
    }

    for field, expected in expected_values.items():
        if body[field] != expected:
            raise ExecutionReceiptError(
                "RECEIPT_BINDING_MISMATCH",
                f"Receipt {field} does not match the recovery request.",
            )

    if body["target"] != body["snapshot_id"]:
        raise ExecutionReceiptError(
            "SNAPSHOT_TARGET_MISMATCH",
            "Receipt target and snapshot identifier differ.",
        )

    issued = _parse_utc(body["issued_at_utc"], "issued_at_utc")
    expires = _parse_utc(body["expires_at_utc"], "expires_at_utc")
    current = _utc_now(now)

    if expires <= issued:
        raise ExecutionReceiptError(
            "INVALID_VALIDITY_INTERVAL",
            "Receipt expiry must follow its issuance time.",
        )

    lifetime = (expires - issued).total_seconds()

    if lifetime > max_ttl_seconds:
        raise ExecutionReceiptError(
            "TTL_EXCEEDED",
            "Receipt lifetime exceeds the worker's configured maximum.",
        )

    if issued > current + timedelta(seconds=CLOCK_SKEW_SECONDS):
        raise ExecutionReceiptError(
            "ISSUED_IN_FUTURE",
            "Receipt issuance time is in the future.",
        )

    if current >= expires:
        raise ExecutionReceiptError(
            "RECEIPT_EXPIRED",
            "Execution receipt has expired.",
        )

    return dict(body)

