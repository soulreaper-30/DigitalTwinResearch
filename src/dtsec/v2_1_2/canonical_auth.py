"""V2.1.2 canonical authorization payload and strict external OPA adapter."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any

from dtsec.stage4.opa_adapter import OpaDecision
from dtsec.v2.crypto import sha256_hex


CANONICAL_FIELDS = (
    "schema_version",
    "request_id",
    "run_id",
    "policy_version",
    "agent",
    "proposal",
    "evidence",
    "approvals",
    "recovery",
    "simulation",
    "nonce",
    "environment",
)

OPA_DECISION_QUERY = "data.dtsec.authz_v2_1_2.decision"
EXPECTED_POLICY_VERSION = "2.1.2"


def build_canonical_auth_payload(
    *,
    schema_version: str,
    request_id: str,
    run_id: str,
    policy_version: str,
    agent: dict[str, Any],
    proposal: dict[str, Any],
    evidence: dict[str, Any],
    approvals: dict[str, Any],
    recovery: dict[str, Any] | None,
    simulation: dict[str, Any],
    nonce: str,
    environment: str = "SIMULATION_ONLY",
) -> dict[str, Any]:
    """Build the exact canonical request structure shared with Rego."""

    return {
        "schema_version": schema_version,
        "request_id": request_id,
        "run_id": run_id,
        "policy_version": policy_version,
        "agent": agent,
        "proposal": proposal,
        "evidence": evidence,
        "approvals": approvals,
        "recovery": recovery,
        "simulation": simulation,
        "nonce": nonce,
        "environment": environment,
    }


def attach_canonical_digest(payload: dict[str, Any]) -> dict[str, Any]:
    """Attach SHA-256 over the exact canonical authorization fields."""

    canonical = {
        field: payload.get(field, None)
        for field in CANONICAL_FIELDS
    }

    return {
        **canonical,
        "request_digest": sha256_hex(canonical),
    }


def _closed_decision(
    request_id: str,
    code: str,
    detail: str,
    expected_policy_version: str,
    latency_ms: float = 0.0,
    raw_output: dict[str, Any] | None = None,
) -> OpaDecision:
    """Construct a fail-closed decision for adapter-side failures."""

    return OpaDecision(
        request_id=request_id,
        allow=False,
        reason_code=code,
        reasons=(detail,),
        policy_version=expected_policy_version,
        latency_ms=latency_ms,
        raw_output=raw_output or {},
    )


def verify_opa_response_binding(
    *,
    value: Any,
    expected_req_id: str,
    expected_digest: str,
    expected_policy_version: str,
    expected_action: str,
    expected_target: str,
    expected_tier: int,
    latency_ms: float,
) -> OpaDecision:
    """Verify every OPA response binding; reject missing or inconsistent fields."""

    if not isinstance(value, dict):
        return _closed_decision(
            expected_req_id,
            "OPA_INVALID_DECISION_SHAPE",
            "OPA decision must be a JSON object.",
            expected_policy_version,
            latency_ms,
        )

    required = {
        "allow",
        "reason_code",
        "reasons",
        "policy_version",
        "bound_request_id",
        "bound_request_digest",
        "bound_action",
        "bound_target",
        "bound_tier",
    }

    missing = required - set(value)

    if missing:
        return _closed_decision(
            expected_req_id,
            "OPA_MISSING_RESPONSE_FIELDS",
            f"Missing fields: {sorted(missing)}",
            expected_policy_version,
            latency_ms,
            value,
        )

    if not isinstance(value["allow"], bool):
        return _closed_decision(
            expected_req_id,
            "OPA_INVALID_ALLOW_TYPE",
            "OPA allow must be a JSON boolean.",
            expected_policy_version,
            latency_ms,
            value,
        )

    if not isinstance(value["reason_code"], str) or not value["reason_code"]:
        return _closed_decision(
            expected_req_id,
            "OPA_INVALID_REASON_CODE",
            "OPA reason_code must be a non-empty string.",
            expected_policy_version,
            latency_ms,
            value,
        )

    if not isinstance(value["reasons"], list):
        return _closed_decision(
            expected_req_id,
            "OPA_INVALID_REASONS",
            "OPA reasons must be a JSON array.",
            expected_policy_version,
            latency_ms,
            value,
        )

    if any(not isinstance(reason, str) for reason in value["reasons"]):
        return _closed_decision(
            expected_req_id,
            "OPA_INVALID_REASON_ELEMENT",
            "Every OPA reason must be a string.",
            expected_policy_version,
            latency_ms,
            value,
        )

    for field in (
        "policy_version",
        "bound_request_id",
        "bound_request_digest",
        "bound_action",
        "bound_target",
    ):
        if not isinstance(value[field], str):
            return _closed_decision(
                expected_req_id,
                "OPA_INVALID_BINDING_TYPE",
                f"OPA field {field} must be a string.",
                expected_policy_version,
                latency_ms,
                value,
            )

    if type(value["bound_tier"]) is not int:
        return _closed_decision(
            expected_req_id,
            "OPA_INVALID_BOUND_TIER_TYPE",
            "OPA bound_tier must be an integer, not a boolean or float.",
            expected_policy_version,
            latency_ms,
            value,
        )

    if value["bound_request_id"] != expected_req_id:
        code = "OPA_BOUND_REQUEST_ID_MISMATCH"
    elif value["bound_request_digest"] != expected_digest:
        code = "OPA_BOUND_DIGEST_MISMATCH"
    elif value["policy_version"] != expected_policy_version:
        code = "OPA_POLICY_VERSION_MISMATCH"
    elif value["bound_action"] != expected_action:
        code = "OPA_BOUND_ACTION_MISMATCH"
    elif value["bound_target"] != expected_target:
        code = "OPA_BOUND_TARGET_MISMATCH"
    elif value["bound_tier"] != expected_tier:
        code = "OPA_BOUND_TIER_MISMATCH"
    else:
        code = ""

    if code:
        return _closed_decision(
            expected_req_id,
            code,
            "OPA response does not match the submitted authorization request.",
            expected_policy_version,
            latency_ms,
            value,
        )

    reason_code = value["reason_code"]

    if value["allow"] and not reason_code.startswith("ALLOW_"):
        return _closed_decision(
            expected_req_id,
            "OPA_ALLOW_REASON_INCONSISTENT",
            "An OPA allow decision must contain an ALLOW_ reason code.",
            expected_policy_version,
            latency_ms,
            value,
        )

    if not value["allow"] and reason_code.startswith("ALLOW_"):
        return _closed_decision(
            expected_req_id,
            "OPA_DENY_REASON_INCONSISTENT",
            "An OPA deny decision cannot contain an ALLOW_ reason code.",
            expected_policy_version,
            latency_ms,
            value,
        )

    return OpaDecision(
        request_id=expected_req_id,
        allow=value["allow"] is True,
        reason_code=reason_code,
        reasons=tuple(
            str(reason)
            for reason in value["reasons"]
        ),
        policy_version=expected_policy_version,
        latency_ms=latency_ms,
        raw_output=value,
        action=expected_action,
        target=expected_target,
        tier=expected_tier,
        bound_request_id=expected_req_id,
        bound_request_digest=expected_digest,
    )


def eval_opa_cli_strict(
    opa_bin: str | Path,
    policy_file: str | Path,
    policy_input: dict[str, Any],
    timeout_s: float = 5.0,
    expected_policy_version: str = EXPECTED_POLICY_VERSION,
) -> OpaDecision:
    """Evaluate the V2.1.2 policy using external OPA; never use a Python fallback."""

    started = time.perf_counter()
    request_id = str(policy_input.get("request_id", ""))

    proposal = policy_input.get("proposal")

    if not isinstance(proposal, dict):
        return _closed_decision(
            request_id,
            "INVALID_PROPOSAL",
            "Authorization proposal must be a JSON object.",
            expected_policy_version,
        )

    action = proposal.get("action")
    target = proposal.get("target")
    tier = proposal.get("tier")

    if (
        not isinstance(action, str)
        or not isinstance(target, str)
        or isinstance(tier, bool)
        or not isinstance(tier, int)
    ):
        return _closed_decision(
            request_id,
            "INVALID_PROPOSAL_BINDING",
            "Proposal action, target or tier has an invalid type.",
            expected_policy_version,
        )

    if policy_input.get("policy_version") != expected_policy_version:
        return _closed_decision(
            request_id,
            "INPUT_POLICY_VERSION_MISMATCH",
            "Request policy version differs from the configured version.",
            expected_policy_version,
        )

    canonical = {
        field: policy_input.get(field, None)
        for field in CANONICAL_FIELDS
    }

    expected_digest = sha256_hex(canonical)

    if policy_input.get("request_digest") != expected_digest:
        return _closed_decision(
            request_id,
            "PYTHON_CANONICAL_DIGEST_MISMATCH",
            "Request digest does not match its canonical fields.",
            expected_policy_version,
        )

    opa_path = Path(opa_bin)
    policy_path = Path(policy_file)

    if not opa_path.is_file():
        return _closed_decision(
            request_id,
            "OPA_BINARY_MISSING",
            f"External OPA binary does not exist: {opa_path}",
            expected_policy_version,
        )

    if not policy_path.is_file():
        return _closed_decision(
            request_id,
            "OPA_POLICY_MISSING",
            f"V2.1.2 Rego policy does not exist: {policy_path}",
            expected_policy_version,
        )

    command = [
        str(opa_path),
        "eval",
        "--format",
        "json",
        "--data",
        str(policy_path),
        "--stdin-input",
        OPA_DECISION_QUERY,
    ]

    try:
        completed = subprocess.run(
            command,
            input=json.dumps(policy_input, ensure_ascii=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        latency = (time.perf_counter() - started) * 1000.0
        return _closed_decision(
            request_id,
            "OPA_TIMEOUT_FAIL_CLOSED",
            "External OPA evaluation exceeded its timeout.",
            expected_policy_version,
            latency,
        )
    except OSError as exc:
        latency = (time.perf_counter() - started) * 1000.0
        return _closed_decision(
            request_id,
            "OPA_EXECUTION_FAILED",
            str(exc),
            expected_policy_version,
            latency,
        )

    latency = (time.perf_counter() - started) * 1000.0

    if completed.returncode != 0:
        return _closed_decision(
            request_id,
            "OPA_EXEC_ERROR_FAIL_CLOSED",
            completed.stderr.strip() or "OPA returned a non-zero exit code.",
            expected_policy_version,
            latency,
        )

    try:
        output = json.loads(completed.stdout)
        value = output["result"][0]["expressions"][0]["value"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
        return _closed_decision(
            request_id,
            "OPA_MALFORMED_OUTPUT_FAIL_CLOSED",
            str(exc),
            expected_policy_version,
            latency,
        )

    return verify_opa_response_binding(
        value=value,
        expected_req_id=request_id,
        expected_digest=expected_digest,
        expected_policy_version=expected_policy_version,
        expected_action=action,
        expected_target=target,
        expected_tier=tier,
        latency_ms=latency,
    )
