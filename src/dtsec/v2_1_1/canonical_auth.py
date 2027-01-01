"""Shared canonical authorization payload & strict OPA binding client (V2.1.1).

Python's canonical_json_bytes() (UTF-8, sorted keys, compact separators, ensure_ascii=False)
matches OPA 1.23.3's `crypto.sha256(json.marshal(canonical_auth_payload))` byte-for-byte.
"""

from __future__ import annotations

import json
import subprocess
import time
from typing import Any

import requests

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
    """Return a copy of payload with SHA-256 request_digest computed over exact canonical fields."""
    canonical = {k: payload.get(k, None) for k in CANONICAL_FIELDS}
    digest = sha256_hex(canonical)
    return {**canonical, "request_digest": digest}


def verify_opa_response_binding(
    *,
    value: dict[str, Any],
    expected_req_id: str,
    expected_digest: str,
    expected_policy_version: str,
    expected_action: str,
    expected_target: str,
    expected_tier: int,
    latency_ms: float,
) -> OpaDecision:
    """Strictly verify all OPA bound response fields; fail closed on any mismatch or missing field."""
    if not isinstance(value, dict):
        return OpaDecision(expected_req_id, False, "OPA_INVALID_DECISION_SHAPE", ("not dict",), expected_policy_version, latency_ms, {})
    req_fields = ("allow", "reason_code", "reasons", "policy_version", "bound_request_id", "bound_request_digest", "bound_action", "bound_target", "bound_tier")
    missing = [f for f in req_fields if f not in value]
    if missing:
        return OpaDecision(expected_req_id, False, "OPA_MISSING_RESPONSE_FIELDS", (",".join(missing),), str(value.get("policy_version", "")), latency_ms, value)

    if value["bound_request_id"] != expected_req_id:
        return OpaDecision(expected_req_id, False, "OPA_BOUND_REQUEST_ID_MISMATCH", (str(value["bound_request_id"]),), str(value["policy_version"]), latency_ms, value)
    if value["bound_request_digest"] != expected_digest:
        return OpaDecision(expected_req_id, False, "OPA_BOUND_DIGEST_MISMATCH", (str(value["bound_request_digest"]),), str(value["policy_version"]), latency_ms, value)
    if value["policy_version"] != expected_policy_version:
        return OpaDecision(expected_req_id, False, "OPA_POLICY_VERSION_MISMATCH", (str(value["policy_version"]),), str(value["policy_version"]), latency_ms, value)
    if value["bound_action"] != expected_action or value["bound_target"] != expected_target or value["bound_tier"] != expected_tier:
        return OpaDecision(expected_req_id, False, "OPA_BOUND_PROPOSAL_MISMATCH", ("action/target/tier mismatch",), str(value["policy_version"]), latency_ms, value)

    return OpaDecision(
        request_id=expected_req_id,
        allow=bool(value["allow"] is True),
        reason_code=str(value["reason_code"]),
        reasons=tuple(str(x) for x in value.get("reasons", [])),
        policy_version=str(value["policy_version"]),
        latency_ms=latency_ms,
        raw_output=value,
        action=expected_action,
        target=expected_target,
        tier=expected_tier,
        bound_request_id=str(value["bound_request_id"]),
        bound_request_digest=str(value["bound_request_digest"]),
    )


def eval_opa_cli_strict(opa_bin: str, policy_file: str, policy_input: dict[str, Any], timeout_s: float = 5.0, expected_policy_version: str = "2.1.1") -> OpaDecision:
    req_id = str(policy_input.get("request_id", ""))
    expected_dg = str(policy_input.get("request_digest", ""))
    prop = policy_input.get("proposal", {}) if isinstance(policy_input.get("proposal"), dict) else {}
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [opa_bin, "eval", "--format", "json", "--data", policy_file, "--stdin-input", "data.dtsec.authz_v2_1_1.decision"],
            input=json.dumps(policy_input, ensure_ascii=False),
            capture_output=True, text=True, encoding="utf-8", timeout=timeout_s, check=False,
        )
    except subprocess.TimeoutExpired:
        return OpaDecision(req_id, False, "OPA_TIMEOUT_FAIL_CLOSED", ("timeout",), expected_policy_version, (time.perf_counter() - t0) * 1000.0, {})
    lat = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        return OpaDecision(req_id, False, "OPA_EXEC_ERROR_FAIL_CLOSED", (proc.stderr.strip(),), expected_policy_version, lat, {})
    try:
        val = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
    except Exception as exc:  # noqa: BLE001
        return OpaDecision(req_id, False, "OPA_MALFORMED_OUTPUT_FAIL_CLOSED", (str(exc),), expected_policy_version, lat, {})
    return verify_opa_response_binding(
        value=val, expected_req_id=req_id, expected_digest=expected_dg,
        expected_policy_version=expected_policy_version,
        expected_action=str(prop.get("action", "")), expected_target=str(prop.get("target", "")),
        expected_tier=prop.get("tier", -1) if isinstance(prop.get("tier"), int) and not isinstance(prop.get("tier"), bool) else -1,
        latency_ms=lat,
    )


def eval_opa_http_strict(sess: requests.Session, url: str, policy_input: dict[str, Any], timeout_s: float = 2.0, expected_policy_version: str = "2.1.1") -> OpaDecision:
    req_id = str(policy_input.get("request_id", ""))
    expected_dg = str(policy_input.get("request_digest", ""))
    prop = policy_input.get("proposal", {}) if isinstance(policy_input.get("proposal"), dict) else {}
    t0 = time.perf_counter()
    try:
        resp = sess.post(url, json={"input": policy_input}, timeout=timeout_s)
        resp.raise_for_status()
        val = resp.json().get("result")
    except requests.Timeout:
        return OpaDecision(req_id, False, "OPA_TIMEOUT_FAIL_CLOSED", ("timeout",), expected_policy_version, (time.perf_counter() - t0) * 1000.0, {})
    except Exception as exc:  # noqa: BLE001
        return OpaDecision(req_id, False, "OPA_HTTP_ERROR_FAIL_CLOSED", (str(exc),), expected_policy_version, (time.perf_counter() - t0) * 1000.0, {})
    lat = (time.perf_counter() - t0) * 1000.0
    return verify_opa_response_binding(
        value=val, expected_req_id=req_id, expected_digest=expected_dg,
        expected_policy_version=expected_policy_version,
        expected_action=str(prop.get("action", "")), expected_target=str(prop.get("target", "")),
        expected_tier=prop.get("tier", -1) if isinstance(prop.get("tier"), int) and not isinstance(prop.get("tier"), bool) else -1,
        latency_ms=lat,
    )
