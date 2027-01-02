from __future__ import annotations

from pathlib import Path

import pytest

from dtsec.v2_1_2.canonical_auth import (
    attach_canonical_digest,
    build_canonical_auth_payload,
    eval_opa_cli_strict,
    verify_opa_response_binding,
)


ROOT = Path(__file__).resolve().parents[2]
OPA = ROOT / "tools" / "opa.exe"
POLICY = ROOT / "policies" / "response_v2_1_2.rego"


def make_request():
    body = build_canonical_auth_payload(
        schema_version="2.1.2",
        request_id="REQ-V212-ADAPTER-001",
        run_id="RUN-V212-ADAPTER-001",
        policy_version="2.1.2",
        agent={
            "id": "coordinator",
            "role": "coordinator",
            "registry_active": True,
            "requested_capability": "emit_proposal_sim",
        },
        proposal={
            "action": "restore_trusted_snapshot",
            "target": "SNAP-V212-ADAPTER",
            "tier": 4,
        },
        evidence={
            "evidence_id": "EV-V212-001",
            "evidence_digest": "a" * 64,
            "integrity_valid": True,
            "signature_verified": True,
            "fresh": True,
            "quality_valid": True,
        },
        approvals={
            "ot_operator": {
                "verified": True,
                "approver_id": "operator_alice",
                "role": "ot_operator",
                "approval_digest": "b" * 64,
                "expires_at_utc": "2030-01-01T00:00:00+00:00",
            },
            "system_owner": {
                "verified": True,
                "approver_id": "owner_carol",
                "role": "system_owner",
                "approval_digest": "c" * 64,
                "expires_at_utc": "2030-01-01T00:00:00+00:00",
            },
        },
        recovery={
            "snapshot_id": "SNAP-V212-ADAPTER",
            "snapshot_digest": "d" * 64,
            "snapshot_verified": True,
            "dual_state_consistent": True,
        },
        simulation={
            "constraints_satisfied": True,
            "safety_envelope_status": "ALLOW",
        },
        nonce="NONCE-V212-ADAPTER-001",
        environment="SIMULATION_ONLY",
    )

    return attach_canonical_digest(body)


def response_for(request):
    proposal = request["proposal"]

    return {
        "allow": True,
        "reason_code": "ALLOW_POLICY_V2_1_2_SATISFIED",
        "reasons": [],
        "policy_version": "2.1.2",
        "bound_request_id": request["request_id"],
        "bound_request_digest": request["request_digest"],
        "bound_action": proposal["action"],
        "bound_target": proposal["target"],
        "bound_tier": proposal["tier"],
    }


def verify_response(value, request):
    proposal = request["proposal"]

    return verify_opa_response_binding(
        value=value,
        expected_req_id=request["request_id"],
        expected_digest=request["request_digest"],
        expected_policy_version="2.1.2",
        expected_action=proposal["action"],
        expected_target=proposal["target"],
        expected_tier=proposal["tier"],
        latency_ms=1.0,
    )


def test_canonical_digest_is_attached_correctly():
    request = make_request()

    assert len(request["request_digest"]) == 64

    assert request["request_digest"] == (
        attach_canonical_digest({
            key: request[key]
            for key in request
            if key != "request_digest"
        })["request_digest"]
    )


def test_real_opa_allows_valid_tier4_request():
    assert OPA.is_file()
    assert POLICY.is_file()

    decision = eval_opa_cli_strict(
        OPA,
        POLICY,
        make_request(),
    )

    assert decision.allow is True, decision
    assert decision.reason_code == "ALLOW_POLICY_V2_1_2_SATISFIED"
    assert decision.policy_version == "2.1.2"
    assert decision.action == "restore_trusted_snapshot"
    assert decision.tier == 4
    assert decision.bound_request_id is not None
    assert decision.bound_request_digest is not None


def test_modified_request_with_old_digest_fails_closed():
    request = make_request()
    request["proposal"]["target"] = "SNAP-ATTACKER"

    decision = eval_opa_cli_strict(
        OPA,
        POLICY,
        request,
    )

    assert decision.allow is False
    assert decision.reason_code == "PYTHON_CANONICAL_DIGEST_MISMATCH"


@pytest.mark.parametrize(
    ("field", "replacement", "expected_code"),
    [
        (
            "bound_request_id",
            "REQ-ATTACKER",
            "OPA_BOUND_REQUEST_ID_MISMATCH",
        ),
        (
            "bound_request_digest",
            "f" * 64,
            "OPA_BOUND_DIGEST_MISMATCH",
        ),
        (
            "policy_version",
            "2.1.1",
            "OPA_POLICY_VERSION_MISMATCH",
        ),
        (
            "bound_action",
            "open_investigation_ticket",
            "OPA_BOUND_ACTION_MISMATCH",
        ),
        (
            "bound_target",
            "SNAP-ATTACKER",
            "OPA_BOUND_TARGET_MISMATCH",
        ),
        (
            "bound_tier",
            2,
            "OPA_BOUND_TIER_MISMATCH",
        ),
    ],
)
def test_response_binding_rejects_substitution(
    field,
    replacement,
    expected_code,
):
    request = make_request()
    response = response_for(request)
    response[field] = replacement

    decision = verify_response(response, request)

    assert decision.allow is False
    assert decision.reason_code == expected_code


@pytest.mark.parametrize("bad_tier", [4.0, True])
def test_response_binding_rejects_non_integer_tier(bad_tier):
    request = make_request()
    response = response_for(request)
    response["bound_tier"] = bad_tier

    decision = verify_response(response, request)

    assert decision.allow is False
    assert decision.reason_code == "OPA_INVALID_BOUND_TIER_TYPE"


def test_response_binding_rejects_missing_fields():
    request = make_request()
    response = response_for(request)
    del response["bound_request_digest"]

    decision = verify_response(response, request)

    assert decision.allow is False
    assert decision.reason_code == "OPA_MISSING_RESPONSE_FIELDS"


def test_response_binding_rejects_allow_reason_inconsistency():
    request = make_request()
    response = response_for(request)
    response["reason_code"] = "DENY_DEFAULT"

    decision = verify_response(response, request)

    assert decision.allow is False
    assert decision.reason_code == "OPA_ALLOW_REASON_INCONSISTENT"


def test_response_binding_rejects_non_string_reasons():
    request = make_request()
    response = response_for(request)
    response["reasons"] = [123]

    decision = verify_response(response, request)

    assert decision.allow is False
    assert decision.reason_code == "OPA_INVALID_REASON_ELEMENT"
