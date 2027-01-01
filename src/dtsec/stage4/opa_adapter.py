"""External Open Policy Agent (OPA) CLI adapter.

Never falls back silently to a Python policy implementation. Fails closed if OPA
is missing, times out, or returns malformed output.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class OpaDecision:
    request_id: str
    allow: bool
    reason_code: str
    reasons: tuple[str, ...]
    policy_version: str
    latency_ms: float
    raw_output: dict[str, Any]

    # Bind the OPA decision to its original proposal.
    action: str | None = None
    target: str | None = None
    tier: int | None = None
    bound_request_id: str | None = None
    bound_request_digest: str | None = None


def resolve_opa_binary(configured_path: str | Path | None = None, project_root: Path | None = None) -> Path:
    """Locate the external OPA executable via OPA_BIN env var, config path, or PATH."""
    env_bin = os.environ.get("OPA_BIN")
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return p
    if configured_path:
        p = Path(configured_path)
        if not p.is_absolute() and project_root is not None:
            p = project_root / p
        if p.is_file():
            return p
    which = shutil.which("opa")
    if which:
        return Path(which)
    raise FileNotFoundError(
        "External OPA executable not found. Set OPA_BIN, place opa.exe in tools/opa.exe, "
        "or add opa to PATH. No Python policy fallback is permitted."
    )


class OpaPolicyAdapter:
    """Evaluates policy requests using the external OPA CLI binary."""

    def __init__(
        self,
        opa_bin: Path,
        policy_file: Path,
        timeout_seconds: float = 5.0,
        policy_version: str = "1.0.0",
        query: str = "data.dtsec.authz.decision",
        strict_binding: bool = False,
    ) -> None:
        if not opa_bin.is_file():
            raise FileNotFoundError(f"OPA binary does not exist: {opa_bin}")
        if not policy_file.is_file():
            raise FileNotFoundError(f"Rego policy file does not exist: {policy_file}")
        self.opa_bin = opa_bin
        self.policy_file = policy_file
        self.timeout_seconds = timeout_seconds
        self.policy_version = policy_version
        self.query = query
        self.strict_binding = strict_binding

    def evaluate(self, policy_input: dict[str, Any]) -> OpaDecision:
        """Invoke `opa eval` externally and return a typed OpaDecision (fail-closed)."""
        req_id = str(policy_input.get("request_id", "UNKNOWN"))
        proposal = policy_input.get("proposal")
        if not isinstance(proposal, dict):
            proposal = {}

        bound_action = proposal.get("action")
        bound_target = proposal.get("target")
        bound_tier = proposal.get("tier")

        if not isinstance(bound_action, str):
            bound_action = None

        if not isinstance(bound_target, str):
            bound_target = None

        if isinstance(bound_tier, bool) or not isinstance(bound_tier, int):
            bound_tier = None
        payload = json.dumps(policy_input)
        cmd = [
            str(self.opa_bin),
            "eval",
            "--format",
            "json",
            "--data",
            str(self.policy_file),
            "--stdin-input",
            self.query,
        ]
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                cmd,
                input=payload,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return OpaDecision(
                request_id=req_id,
                allow=False,
                reason_code="OPA_TIMEOUT_FAIL_CLOSED",
                reasons=(f"OPA timed out after {self.timeout_seconds}s: {exc}",),
                policy_version=self.policy_version,
                latency_ms=latency_ms,
                raw_output={},
                action=bound_action,
                target=bound_target,
                tier=bound_tier,
            )

        latency_ms = (time.perf_counter() - t0) * 1000.0
        if proc.returncode != 0:
            return OpaDecision(
                request_id=req_id,
                allow=False,
                reason_code="OPA_EXECUTION_ERROR_FAIL_CLOSED",
                reasons=(proc.stderr.strip() or f"exit_code={proc.returncode}",),
                policy_version=self.policy_version,
                latency_ms=latency_ms,
                raw_output={"stderr": proc.stderr},
                action=bound_action,
                target=bound_target,
                tier=bound_tier,
            )

        try:
            parsed = json.loads(proc.stdout)
            value = parsed["result"][0]["expressions"][0]["value"]
            if not isinstance(value, dict):
                raise ValueError("OPA decision value is not an object")
            allow = bool(value.get("allow") is True)
            reason_code = str(value.get("reason_code", "DENY_DEFAULT"))
            reasons = tuple(str(r) for r in value.get("reasons", []))
            pol_ver = str(value.get("policy_version", ""))
            returned_req_id = value.get("bound_request_id")
            returned_digest = value.get("bound_request_digest")

            if self.strict_binding:
                expected_digest = policy_input.get("request_digest")
                if not isinstance(returned_req_id, str) or returned_req_id != req_id:
                    return OpaDecision(
                        request_id=req_id, allow=False,
                        reason_code="OPA_BOUND_REQUEST_ID_MISMATCH",
                        reasons=(f"expected={req_id}, got={returned_req_id}",),
                        policy_version=pol_ver or self.policy_version,
                        latency_ms=latency_ms, raw_output=value,
                        action=bound_action, target=bound_target, tier=bound_tier,
                        bound_request_id=str(returned_req_id) if returned_req_id is not None else None,
                        bound_request_digest=str(returned_digest) if returned_digest is not None else None,
                    )
                if not isinstance(expected_digest, str) or not isinstance(returned_digest, str) or returned_digest != expected_digest:
                    return OpaDecision(
                        request_id=req_id, allow=False,
                        reason_code="OPA_BOUND_DIGEST_MISMATCH",
                        reasons=(f"expected={expected_digest}, got={returned_digest}",),
                        policy_version=pol_ver or self.policy_version,
                        latency_ms=latency_ms, raw_output=value,
                        action=bound_action, target=bound_target, tier=bound_tier,
                        bound_request_id=returned_req_id,
                        bound_request_digest=str(returned_digest) if returned_digest is not None else None,
                    )
                if pol_ver != self.policy_version:
                    return OpaDecision(
                        request_id=req_id, allow=False,
                        reason_code="OPA_POLICY_VERSION_MISMATCH",
                        reasons=(f"expected={self.policy_version}, got={pol_ver}",),
                        policy_version=pol_ver,
                        latency_ms=latency_ms, raw_output=value,
                        action=bound_action, target=bound_target, tier=bound_tier,
                        bound_request_id=returned_req_id,
                        bound_request_digest=returned_digest,
                    )
            pol_ver = pol_ver or self.policy_version
        except Exception as exc:  # noqa: BLE001
            return OpaDecision(
                request_id=req_id,
                allow=False,
                reason_code="OPA_MALFORMED_OUTPUT_FAIL_CLOSED",
                reasons=(str(exc),),
                policy_version=self.policy_version,
                latency_ms=latency_ms,
                raw_output={"stdout": proc.stdout},
                action=bound_action,
                target=bound_target,
                tier=bound_tier,
            )

        return OpaDecision(
            request_id=req_id,
            allow=allow,
            reason_code=reason_code,
            reasons=reasons,
            policy_version=pol_ver,
            latency_ms=latency_ms,
            raw_output=value,
            action=bound_action,
            target=bound_target,
            tier=bound_tier,
            bound_request_id=str(returned_req_id) if returned_req_id is not None else None,
            bound_request_digest=str(returned_digest) if returned_digest is not None else None,
        )

    def run_policy_tests(self, policies_dir: Path) -> subprocess.CompletedProcess[str]:
        """Run `opa test <policies_dir> -v` and return the completed process."""
        cmd = [str(self.opa_bin), "test", str(policies_dir), "-v"]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30.0, check=False)


def build_policy_input(
    *,
    request_id: str,
    agent_id: str,
    agent_role: str,
    action: str,
    target: str,
    tier: int,
    integrity_valid: bool,
    fresh: bool,
    quality_valid: bool,
    ot_operator: bool,
    safety_engineer: bool,
    constraints_satisfied: bool,
    environment: str = "SIMULATION_ONLY",
) -> dict[str, Any]:
    """Construct the canonical policy input schema specified in Work Package 4."""
    return {
        "request_id": request_id,
        "agent": {"id": agent_id, "role": agent_role},
        "proposal": {"action": action, "target": target, "tier": tier},
        "evidence": {
            "integrity_valid": integrity_valid,
            "fresh": fresh,
            "quality_valid": quality_valid,
        },
        "approvals": {
            "ot_operator": ot_operator,
            "safety_engineer": safety_engineer,
        },
        "simulation": {"constraints_satisfied": constraints_satisfied},
        "environment": environment,
    }
