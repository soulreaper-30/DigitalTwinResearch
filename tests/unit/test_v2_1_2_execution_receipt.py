
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest

from dtsec.stage4.opa_adapter import OpaDecision
from dtsec.v2.crypto import generate_keypair
from dtsec.v2_1_2.execution_receipt import (
    ExecutionReceiptError,
    issue_execution_receipt,
    verify_execution_receipt,
)


NOW = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

REQUEST_ID = "REQ-T4-001"
REQUEST_DIGEST = "a" * 64
PROPOSAL_DIGEST = "b" * 64
SNAPSHOT_ID = "SNAP-T4-001"
SNAPSHOT_DIGEST = "c" * 64
POLICY_VERSION = "2.1.1"


def make_decision(**overrides) -> OpaDecision:
    values = {
        "request_id": REQUEST_ID,
        "allow": True,
        "reason_code": "ALLOW_POLICY_V2_1_1_SATISFIED",
        "reasons": (),
        "policy_version": POLICY_VERSION,
        "latency_ms": 1.2,
        "raw_output": {},
        "action": "restore_trusted_snapshot",
        "target": SNAPSHOT_ID,
        "tier": 4,
        "bound_request_id": REQUEST_ID,
        "bound_request_digest": REQUEST_DIGEST,
    }
    values.update(overrides)
    return OpaDecision(**values)


@pytest.fixture
def issuer():
    return generate_keypair("KID-V212-STAGE4")


@pytest.fixture
def trusted_issuers(issuer):
    return {issuer.key_id: issuer.public_key_b64}


def issue_valid_receipt(issuer, decision=None, **overrides):
    values = {
        "decision": decision or make_decision(),
        "request_digest": REQUEST_DIGEST,
        "proposal_digest": PROPOSAL_DIGEST,
        "snapshot_id": SNAPSHOT_ID,
        "snapshot_digest": SNAPSHOT_DIGEST,
        "issuer_keypair": issuer,
        "ttl_seconds": 90,
        "now": NOW,
        "nonce": "N" * 48,
    }
    values.update(overrides)
    return issue_execution_receipt(**values)


def verify_receipt(envelope, trusted_issuers, **overrides):
    values = {
        "envelope": envelope,
        "trusted_issuers": trusted_issuers,
        "expected_request_id": REQUEST_ID,
        "expected_request_digest": REQUEST_DIGEST,
        "expected_proposal_digest": PROPOSAL_DIGEST,
        "expected_policy_version": POLICY_VERSION,
        "expected_snapshot_id": SNAPSHOT_ID,
        "expected_snapshot_digest": SNAPSHOT_DIGEST,
        "now": NOW,
    }
    values.update(overrides)
    return verify_execution_receipt(**values)


def expect_receipt_error(expected_code, callback):
    with pytest.raises(ExecutionReceiptError) as exc:
        callback()
    assert exc.value.code == expected_code


def test_valid_execution_receipt_is_issued_and_verified(issuer, trusted_issuers):
    envelope = issue_valid_receipt(issuer)

    body = verify_receipt(envelope, trusted_issuers)

    assert body["request_id"] == REQUEST_ID
    assert body["action"] == "restore_trusted_snapshot"
    assert body["tier"] == 4
    assert body["snapshot_id"] == SNAPSHOT_ID
    assert body["snapshot_digest"] == SNAPSHOT_DIGEST
    assert body["issuer_key_id"] == issuer.key_id
    assert body["nonce"] == "N" * 48


def test_receipt_contains_only_the_expected_envelope_fields(issuer):
    envelope = issue_valid_receipt(issuer)

    assert set(envelope) == {"body", "signature_b64"}
    assert isinstance(envelope["signature_b64"], str)
    assert len(envelope["signature_b64"]) > 0


def test_denied_opa_decision_cannot_issue_receipt(issuer):
    decision = make_decision(
        allow=False,
        reason_code="MISSING_REQUIRED_APPROVAL",
    )

    expect_receipt_error(
        "OPA_NOT_ALLOWED",
        lambda: issue_valid_receipt(issuer, decision),
    )


def test_non_allow_reason_cannot_issue_receipt(issuer):
    decision = make_decision(reason_code="DENY_DEFAULT")

    expect_receipt_error(
        "INVALID_OPA_REASON",
        lambda: issue_valid_receipt(issuer, decision),
    )


@pytest.mark.parametrize(
    ("changes", "error_code"),
    [
        ({"request_id": "REQ-OTHER"}, "REQUEST_BINDING_MISMATCH"),
        ({"bound_request_id": "REQ-OTHER"}, "REQUEST_BINDING_MISMATCH"),
        (
            {"bound_request_digest": "f" * 64},
            "REQUEST_DIGEST_MISMATCH",
        ),
        (
            {"action": "open_investigation_ticket"},
            "OPA_ACTION_BINDING_MISMATCH",
        ),
        (
            {"target": "SNAP-OTHER"},
            "OPA_TARGET_BINDING_MISMATCH",
        ),
        ({"tier": 2}, "INVALID_RECOVERY_TIER"),
        ({"tier": True}, "INVALID_RECOVERY_TIER"),
    ],
)
def test_mismatched_opa_decision_cannot_issue_receipt(
    issuer, changes, error_code
):
    decision = make_decision(**changes)

    expect_receipt_error(
        error_code,
        lambda: issue_valid_receipt(issuer, decision),
    )


def test_wrong_snapshot_target_cannot_issue_receipt(issuer):
    expect_receipt_error(
        "OPA_TARGET_BINDING_MISMATCH",
        lambda: issue_valid_receipt(issuer, snapshot_id="SNAP-OTHER"),
    )


@pytest.mark.parametrize("ttl", [0, -1, 121, True, "90"])
def test_invalid_receipt_ttl_is_rejected(issuer, ttl):
    expect_receipt_error(
        "INVALID_TTL",
        lambda: issue_valid_receipt(issuer, ttl_seconds=ttl),
    )


def test_short_nonce_is_rejected(issuer):
    expect_receipt_error(
        "WEAK_NONCE",
        lambda: issue_valid_receipt(issuer, nonce="short"),
    )


def test_naive_issuance_datetime_is_rejected(issuer):
    expect_receipt_error(
        "NAIVE_DATETIME",
        lambda: issue_valid_receipt(
            issuer,
            now=datetime(2027, 1, 1, 12, 0, 0),
        ),
    )


def test_expired_receipt_is_rejected(issuer, trusted_issuers):
    envelope = issue_valid_receipt(
        issuer,
        now=NOW - timedelta(minutes=5),
        ttl_seconds=60,
    )

    expect_receipt_error(
        "RECEIPT_EXPIRED",
        lambda: verify_receipt(envelope, trusted_issuers),
    )


def test_future_issued_receipt_is_rejected(issuer, trusted_issuers):
    envelope = issue_valid_receipt(
        issuer,
        now=NOW + timedelta(minutes=1),
    )

    expect_receipt_error(
        "ISSUED_IN_FUTURE",
        lambda: verify_receipt(envelope, trusted_issuers),
    )


def test_unknown_issuer_is_rejected(issuer):
    envelope = issue_valid_receipt(issuer)

    expect_receipt_error(
        "UNTRUSTED_ISSUER",
        lambda: verify_receipt(envelope, {}),
    )


def test_modified_receipt_body_is_rejected(issuer, trusted_issuers):
    envelope = issue_valid_receipt(issuer)
    tampered = copy.deepcopy(envelope)
    tampered["body"]["snapshot_digest"] = "d" * 64

    expect_receipt_error(
        "INVALID_SIGNATURE",
        lambda: verify_receipt(tampered, trusted_issuers),
    )


def test_modified_signature_is_rejected(issuer, trusted_issuers):
    envelope = issue_valid_receipt(issuer)
    tampered = copy.deepcopy(envelope)
    tampered["signature_b64"] = "invalid-signature"

    expect_receipt_error(
        "INVALID_SIGNATURE",
        lambda: verify_receipt(tampered, trusted_issuers),
    )


def test_wrong_snapshot_digest_is_rejected(issuer, trusted_issuers):
    envelope = issue_valid_receipt(issuer)

    expect_receipt_error(
        "RECEIPT_BINDING_MISMATCH",
        lambda: verify_receipt(
            envelope,
            trusted_issuers,
            expected_snapshot_digest="d" * 64,
        ),
    )


def test_wrong_proposal_digest_is_rejected(issuer, trusted_issuers):
    envelope = issue_valid_receipt(issuer)

    expect_receipt_error(
        "RECEIPT_BINDING_MISMATCH",
        lambda: verify_receipt(
            envelope,
            trusted_issuers,
            expected_proposal_digest="d" * 64,
        ),
    )


def test_wrong_request_id_is_rejected(issuer, trusted_issuers):
    envelope = issue_valid_receipt(issuer)

    expect_receipt_error(
        "RECEIPT_BINDING_MISMATCH",
        lambda: verify_receipt(
            envelope,
            trusted_issuers,
            expected_request_id="REQ-OTHER",
        ),
    )


def test_wrong_policy_version_is_rejected(issuer, trusted_issuers):
    envelope = issue_valid_receipt(issuer)

    expect_receipt_error(
        "RECEIPT_BINDING_MISMATCH",
        lambda: verify_receipt(
            envelope,
            trusted_issuers,
            expected_policy_version="9.9.9",
        ),
    )


def test_extra_receipt_body_field_is_rejected(issuer, trusted_issuers):
    envelope = issue_valid_receipt(issuer)
    altered = copy.deepcopy(envelope)
    altered["body"]["unexpected"] = True

    expect_receipt_error(
        "INVALID_RECEIPT_BODY",
        lambda: verify_receipt(altered, trusted_issuers),
    )


def test_missing_envelope_field_is_rejected(issuer, trusted_issuers):
    envelope = issue_valid_receipt(issuer)
    del envelope["signature_b64"]

    expect_receipt_error(
        "INVALID_ENVELOPE",
        lambda: verify_receipt(envelope, trusted_issuers),
    )


def test_policy_version_and_request_digest_are_signed(issuer, trusted_issuers):
    envelope = issue_valid_receipt(issuer)
    altered = copy.deepcopy(envelope)
    altered["body"]["policy_version"] = "1.0.0"

    expect_receipt_error(
        "INVALID_SIGNATURE",
        lambda: verify_receipt(altered, trusted_issuers),
    )


def test_receipt_nonce_is_generated_uniquely(issuer):
    first = issue_execution_receipt(
        decision=make_decision(),
        request_digest=REQUEST_DIGEST,
        proposal_digest=PROPOSAL_DIGEST,
        snapshot_id=SNAPSHOT_ID,
        snapshot_digest=SNAPSHOT_DIGEST,
        issuer_keypair=issuer,
        now=NOW,
    )
    second = issue_execution_receipt(
        decision=make_decision(),
        request_digest=REQUEST_DIGEST,
        proposal_digest=PROPOSAL_DIGEST,
        snapshot_id=SNAPSHOT_ID,
        snapshot_digest=SNAPSHOT_DIGEST,
        issuer_keypair=issuer,
        now=NOW,
    )

    assert first["body"]["nonce"] != second["body"]["nonce"]
    assert first["body"]["receipt_id"] != second["body"]["receipt_id"]
