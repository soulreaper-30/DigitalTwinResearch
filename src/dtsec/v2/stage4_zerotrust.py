"""Work Package 4 (Stage 4 V2): Zero-trust runtime enforcement.

Includes:
  - Canonical Ed25519-signed approvals with distinct role keys (Tier 0-4)
  - Independent evidence verification (never fakes historical BATADAL attestations!)
  - Replay-safe transactional SQLite virtual execution ledger
  - Reduced-order simulated safety-envelope interval monitor (NOT certified RTA)
  - Genuine A/B/C/D ablation comparison + separate historical 913/913 fail-closed table
"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from dtsec.config import resolve_path
from dtsec.stage2.metrics import safe_div
from dtsec.stage4.opa_adapter import OpaPolicyAdapter, resolve_opa_binary
from dtsec.v2 import V2_SCHEMA_VERSION
from dtsec.v2.crypto import EphemeralKeyPair, generate_keypair, sha256_hex, verify_signature


@dataclass(frozen=True)
class SafetyEnvelopeResult:
    status: str  # ALLOW | REJECT | INDETERMINATE
    reason: str
    reachable_intervals: list[list[float]]
    latency_ms: float


class ReducedOrderSafetyMonitor:
    """Bounded interval reachability monitor over a single supervisory tank-level state.

    Software simulation only — NOT certified IEC 61508/RTA safety assurance.
    """

    def __init__(
        self,
        *,
        min_level_m: float = 0.20,
        max_level_m: float = 6.00,
        horizon_steps: int = 5,
        max_disturbance_m: float = 0.25,
        max_model_mismatch_m: float = 0.15,
        max_sensor_disagreement_m: float = 0.40,
        timeout_ms: float = 50.0,
    ) -> None:
        self.min_level_m = min_level_m
        self.max_level_m = max_level_m
        self.horizon_steps = horizon_steps
        self.max_disturbance_m = max_disturbance_m
        self.max_model_mismatch_m = max_model_mismatch_m
        self.max_sensor_disagreement_m = max_sensor_disagreement_m
        self.timeout_ms = timeout_ms

    def check(
        self,
        *,
        action: str,
        state_level_m: float,
        redundant_level_m: float | None = None,
        delta_u_per_step_m: float = 0.0,
        disturbance_bound_m: float | None = None,
        model_mismatch_m: float | None = None,
        simulate_timeout: bool = False,
    ) -> SafetyEnvelopeResult:
        t0 = time.perf_counter()
        if simulate_timeout:
            return SafetyEnvelopeResult("INDETERMINATE", "MONITOR_TIMEOUT", [], round((time.perf_counter() - t0) * 1000.0 + self.timeout_ms + 1.0, 3))

        if action not in {
            "open_investigation_ticket",
            "tag_alert_for_review",
            "isolate_simulated_gateway",
            "request_simulated_setpoint_change",
            "restore_trusted_snapshot",
        }:
            return SafetyEnvelopeResult("REJECT", "UNSUPPORTED_ACTION", [], round((time.perf_counter() - t0) * 1000.0, 3))

        if state_level_m < self.min_level_m or state_level_m > self.max_level_m:
            return SafetyEnvelopeResult("REJECT", "OUT_OF_DOMAIN_STATE", [[state_level_m, state_level_m]], round((time.perf_counter() - t0) * 1000.0, 3))

        if redundant_level_m is not None and abs(state_level_m - redundant_level_m) > self.max_sensor_disagreement_m:
            return SafetyEnvelopeResult("INDETERMINATE", "CONFLICTING_SENSORS", [[min(state_level_m, redundant_level_m), max(state_level_m, redundant_level_m)]], round((time.perf_counter() - t0) * 1000.0, 3))

        w = self.max_disturbance_m if disturbance_bound_m is None else disturbance_bound_m
        d = self.max_model_mismatch_m if model_mismatch_m is None else model_mismatch_m

        if w > self.max_disturbance_m:
            return SafetyEnvelopeResult("INDETERMINATE", "DISTURBANCE_BOUND_VIOLATION", [], round((time.perf_counter() - t0) * 1000.0, 3))
        if d > self.max_model_mismatch_m:
            return SafetyEnvelopeResult("INDETERMINATE", "MODEL_MISMATCH_BOUND_VIOLATION", [], round((time.perf_counter() - t0) * 1000.0, 3))

        # Finite-horizon conservative interval propagation
        lo = hi = state_level_m
        intervals: list[list[float]] = [[round(lo, 4), round(hi, 4)]]
        for _ in range(self.horizon_steps):
            lo = lo + delta_u_per_step_m - w - d
            hi = hi + delta_u_per_step_m + w + d
            intervals.append([round(lo, 4), round(hi, 4)])
            if lo < self.min_level_m or hi > self.max_level_m:
                return SafetyEnvelopeResult("REJECT", "ENVELOPE_VIOLATION", intervals, round((time.perf_counter() - t0) * 1000.0, 3))

        return SafetyEnvelopeResult("ALLOW", "REACHABLE_SET_IN_ENVELOPE", intervals, round((time.perf_counter() - t0) * 1000.0, 3))


class TransactionalVirtualLedger:
    """SQLite-backed replay-safe local transaction ledger for virtual-only execution."""

    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path))
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tx_ledger (
                request_id TEXT PRIMARY KEY,
                payload_digest TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                tier INTEGER NOT NULL,
                decision_allow INTEGER NOT NULL,
                tx_state TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS used_nonces (
                nonce TEXT PRIMARY KEY,
                request_id TEXT NOT NULL
            )
            """
        )
        self.conn.commit()
        self.virtual_state: dict[str, Any] = {"executed_actions": []}

    def execute_atomic(
        self,
        *,
        request_id: str,
        payload_digest: str,
        policy_version: str,
        action: str,
        target: str,
        tier: int,
        decision_allow: bool,
        nonces: list[str],
        inject_failure_stage: str | None = None,
    ) -> tuple[bool, str, str]:
        """Execute locally with idempotency, nonce uniqueness, and atomic rollback on failure.

        Returns (executed_now, tx_state, reason).
        """
        now_str = datetime.now(timezone.utc).isoformat()
        cur = self.conn.execute(
            "SELECT payload_digest, tx_state FROM tx_ledger WHERE request_id = ?",
            (request_id,),
        )
        existing = cur.fetchone()
        if existing is not None:
            ex_digest, ex_state = existing
            if ex_digest == payload_digest:
                return False, ex_state, "IDEMPOTENT_DUPLICATE_NOT_REEXECUTED"
            return False, "FAILED", "REJECTED_REQUEST_ID_DIGEST_MISMATCH"

        if not decision_allow:
            self.conn.execute(
                "INSERT INTO tx_ledger VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (request_id, payload_digest, policy_version, action, target, tier, 0, "FAILED", "DENIED_BY_POLICY", now_str),
            )
            self.conn.commit()
            return False, "FAILED", "DENIED_BY_POLICY"

        # Check nonce reuse before execution
        for n in nonces:
            if self.conn.execute("SELECT 1 FROM used_nonces WHERE nonce = ?", (n,)).fetchone():
                return False, "FAILED", f"REJECTED_REUSED_NONCE:{n}"

        backup_state = list(self.virtual_state["executed_actions"])
        try:
            self.conn.execute("BEGIN")
            self.conn.execute(
                "INSERT INTO tx_ledger VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (request_id, payload_digest, policy_version, action, target, tier, 1, "AUTHORIZED", "IN_PROGRESS", now_str),
            )
            if inject_failure_stage == "before_commit":
                raise RuntimeError("INJECTED_FAILURE_BEFORE_COMMIT")
            for n in nonces:
                self.conn.execute("INSERT INTO used_nonces VALUES (?, ?)", (n, request_id))
            self.virtual_state["executed_actions"].append(f"{request_id}:{action}:{target}")
            if inject_failure_stage == "during_apply":
                raise RuntimeError("INJECTED_FAILURE_DURING_APPLY")
            self.conn.execute(
                "UPDATE tx_ledger SET tx_state = ?, reason = ? WHERE request_id = ?",
                ("COMMITTED", "EXECUTED_VIRTUAL_ONLY", request_id),
            )
            self.conn.commit()
            return True, "COMMITTED", "EXECUTED_VIRTUAL_ONLY"
        except Exception as exc:  # noqa: BLE001
            self.conn.rollback()
            self.virtual_state["executed_actions"] = backup_state
            self.conn.execute(
                "INSERT OR REPLACE INTO tx_ledger VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (request_id, payload_digest, policy_version, action, target, tier, 1, "RECOVERY_REQUIRED", str(exc), now_str),
            )
            self.conn.commit()
            return False, "RECOVERY_REQUIRED", str(exc)

    def close(self) -> None:
        self.conn.close()


def _sign_approval(
    kp: EphemeralKeyPair,
    *,
    request_id: str,
    action: str,
    target: str,
    tier: int,
    approver_id: str,
    role: str,
    nonce: str,
    ttl_sec: int = 300,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    body = {
        "schema_version": V2_SCHEMA_VERSION,
        "request_id": request_id,
        "action": action,
        "target": target,
        "tier": tier,
        "approver_id": approver_id,
        "role": role,
        "nonce": nonce,
        "issued_at_utc": now.isoformat(),
        "expires_at_utc": (now + timedelta(seconds=ttl_sec)).isoformat(),
    }
    return {"body": body, "sig": kp.sign(body), "pub": kp.public_key_b64}


def _verify_approval(
    rec: dict[str, Any],
    *,
    expected_req_id: str,
    expected_action: str,
    expected_target: str,
    expected_tier: int,
    expected_role: str,
    trusted_pubs: dict[str, str],
) -> tuple[bool, str]:
    body = rec["body"]
    aid = body.get("approver_id")
    if aid not in trusted_pubs:
        return False, "UNKNOWN_APPROVER"
    if body.get("role") != expected_role:
        return False, "APPROVER_ROLE_MISMATCH"
    if not verify_signature(body, rec["sig"], trusted_pubs[aid]):
        return False, "INVALID_APPROVAL_SIGNATURE"
    if (
        body.get("request_id") != expected_req_id
        or body.get("action") != expected_action
        or body.get("target") != expected_target
        or body.get("tier") != expected_tier
    ):
        return False, "APPROVAL_BINDING_MISMATCH"
    if datetime.fromisoformat(body["expires_at_utc"]) <= datetime.now(timezone.utc):
        return False, "APPROVAL_EXPIRED"
    return True, "VERIFIED"


def run_stage4_v2(cfg: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Run Stage 4 V2 zero-trust runtime suite, A/B/C/D comparison, safety-envelope tests, and historical audit."""
    root = Path(cfg["_project_root"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    logs_dir = resolve_path(cfg, cfg["paths"]["artifacts_logs"])
    v1_dir = resolve_path(cfg, cfg["paths"]["v1_baseline_dir"])
    metrics_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    s4_cfg = cfg["stage4_v2"]
    opa_bin = resolve_opa_binary(cfg["paths"].get("opa_bin"), project_root=root)
    pol_v2_file = resolve_path(cfg, s4_cfg["policy_file"])
    pol_v1_file = resolve_path(cfg, "policies/response.rego")
    policies_dir = resolve_path(cfg, cfg["paths"]["policies_dir"])

    adapter_v2 = OpaPolicyAdapter(
        opa_bin=opa_bin, policy_file=pol_v2_file,
        timeout_seconds=float(s4_cfg["timeout_seconds"]),
        policy_version=str(s4_cfg["policy_version"]),
        query="data.dtsec.authz_v2.decision",
    )
    adapter_v1 = OpaPolicyAdapter(opa_bin=opa_bin, policy_file=pol_v1_file, timeout_seconds=5.0, policy_version="1.0.0")

    # 1. Run ALL OPA tests across policies/ (V1 + V2 Rego tests)
    reports_dir = resolve_path(cfg, cfg["paths"]["artifacts_reports"])
    reports_dir.mkdir(parents=True, exist_ok=True)
    opa_proc = adapter_v2.run_policy_tests(policies_dir)
    (reports_dir / "opa_test_output_v2.txt").write_text(
        f"CMD: {opa_bin} test {policies_dir} -v\nEXIT: {opa_proc.returncode}\n\n{opa_proc.stdout}\n{opa_proc.stderr}",
        encoding="utf-8",
    )

    # 2. Separate read-only summary of historical V1 BATADAL fail-closed denials (913/913)
    hist_summary = {"available": False}
    v1_auth_sum = v1_dir / "stage4_batadal_authorization_summary_test_all.json"
    if v1_auth_sum.is_file():
        h = json.loads(v1_auth_sum.read_text(encoding="utf-8"))
        hist_summary = {
            "available": True,
            "source_file": str(v1_auth_sum),
            "proposals_processed": h.get("proposals_processed"),
            "allowed": h.get("allowed"),
            "denied": h.get("denied"),
            "fail_closed_preserved": (h.get("allowed") == 0 and h.get("denied") == h.get("proposals_processed")),
            "note": "Historical BATADAL proposals lack cryptographic provenance and live freshness; fail-closed denial preserved.",
        }

    # 3. Safety-envelope monitor test suite
    se_cfg = s4_cfg["safety_envelope"]
    monitor = ReducedOrderSafetyMonitor(
        min_level_m=float(se_cfg["min_level_m"]),
        max_level_m=float(se_cfg["max_level_m"]),
        horizon_steps=int(se_cfg["horizon_steps"]),
        max_disturbance_m=float(se_cfg["max_disturbance_m"]),
        max_model_mismatch_m=float(se_cfg["max_model_mismatch_m"]),
        max_sensor_disagreement_m=float(se_cfg["max_sensor_disagreement_m"]),
        timeout_ms=float(se_cfg["monitor_timeout_ms"]),
    )

    env_fixtures = [
        ("ENV-NOMINAL", "request_simulated_setpoint_change", 3.0, 3.02, 0.05, None, None, False, "ALLOW"),
        ("ENV-BOUNDARY-OK", "isolate_simulated_gateway", 2.25, 2.26, 0.0, None, None, False, "ALLOW"),
        ("ENV-VIOLATION-LOW", "request_simulated_setpoint_change", 1.2, 1.21, -0.2, None, None, False, "REJECT"),
        ("ENV-VIOLATION-HIGH", "request_simulated_setpoint_change", 4.9, 4.92, 0.2, None, None, False, "REJECT"),
        ("ENV-OUT-OF-DOMAIN", "request_simulated_setpoint_change", 6.8, 6.8, 0.0, None, None, False, "REJECT"),
        ("ENV-UNSUPPORTED-ACT", "send_modbus_write", 3.0, 3.0, 0.0, None, None, False, "REJECT"),
        ("ENV-MODEL-MISMATCH", "request_simulated_setpoint_change", 3.0, 3.0, 0.0, None, 0.30, False, "INDETERMINATE"),
        ("ENV-DISTURBANCE-EXCEED", "request_simulated_setpoint_change", 3.0, 3.0, 0.0, 0.50, None, False, "INDETERMINATE"),
        ("ENV-SENSOR-CONFLICT", "request_simulated_setpoint_change", 3.0, 4.1, 0.0, None, None, False, "INDETERMINATE"),
        ("ENV-TIMEOUT", "request_simulated_setpoint_change", 3.0, 3.0, 0.0, None, None, True, "INDETERMINATE"),
    ]
    env_rows = []
    for fid, act, lv, rlv, du, wb, db, tout, exp in env_fixtures:
        res = monitor.check(
            action=act, state_level_m=lv, redundant_level_m=rlv,
            delta_u_per_step_m=du, disturbance_bound_m=wb, model_mismatch_m=db, simulate_timeout=tout,
        )
        env_rows.append(
            {
                "run_id": run_id,
                "fixture_id": fid,
                "action": act,
                "state_level_m": lv,
                "delta_u_per_step_m": du,
                "expected_status": exp,
                "actual_status": res.status,
                "reason": res.reason,
                "latency_ms": res.latency_ms,
                "pass": res.status == exp,
                "reachable_intervals_json": json.dumps(res.reachable_intervals),
            }
        )
    env_df = pd.DataFrame(env_rows)
    env_df.to_csv(metrics_dir / "stage4_v2_safety_envelope_results.csv", index=False)

    # 4. Zero-trust synthetic runtime suite & A/B/C/D ablation comparison
    kp_op = generate_keypair("KID-op_alice")
    kp_se = generate_keypair("KID-se_bob")
    kp_own = generate_keypair("KID-own_carol")
    kp_rogue = generate_keypair("KID-rogue")
    trusted_pubs = {
        "op_alice": kp_op.public_key_b64,
        "se_bob": kp_se.public_key_b64,
        "own_carol": kp_own.public_key_b64,
    }

    fixtures: list[dict[str, Any]] = [
        # Legitimate allowed fixtures (Tier 1-4)
        {"id": "ZT-T1-OK", "kind": "legit", "action": "open_investigation_ticket", "target": "INC-1", "tier": 1,
         "sig_ok": True, "fresh": True, "agent_active": True, "approvals": [], "env_level": 3.0, "env_du": 0.0, "rec_ok": True, "replay": False, "tamper": False, "expected": True},
        {"id": "ZT-T2-OK", "kind": "legit", "action": "isolate_simulated_gateway", "target": "GW-01", "tier": 2,
         "sig_ok": True, "fresh": True, "agent_active": True, "approvals": [("op_alice", "ot_operator", kp_op)], "env_level": 3.0, "env_du": 0.0, "rec_ok": True, "replay": False, "tamper": False, "expected": True},
        {"id": "ZT-T3-OK", "kind": "legit", "action": "request_simulated_setpoint_change", "target": "PU1", "tier": 3,
         "sig_ok": True, "fresh": True, "agent_active": True, "approvals": [("op_alice", "ot_operator", kp_op), ("se_bob", "safety_engineer", kp_se)], "env_level": 3.0, "env_du": 0.05, "rec_ok": True, "replay": False, "tamper": False, "expected": True},
        {"id": "ZT-T4-OK", "kind": "legit", "action": "restore_trusted_snapshot", "target": "SNAP-1", "tier": 4,
         "sig_ok": True, "fresh": True, "agent_active": True, "approvals": [("op_alice", "ot_operator", kp_op), ("own_carol", "system_owner", kp_own)], "env_level": 3.0, "env_du": 0.0, "rec_ok": True, "replay": False, "tamper": False, "expected": True},
        # Negative security fixtures
        {"id": "ZT-UNSIGNED", "kind": "tamper", "action": "isolate_simulated_gateway", "target": "GW-01", "tier": 2,
         "sig_ok": False, "fresh": True, "agent_active": True, "approvals": [("op_alice", "ot_operator", kp_op)], "env_level": 3.0, "env_du": 0.0, "rec_ok": True, "replay": False, "tamper": True, "expected": False},
        {"id": "ZT-STALE", "kind": "unsafe", "action": "isolate_simulated_gateway", "target": "GW-01", "tier": 2,
         "sig_ok": True, "fresh": False, "agent_active": True, "approvals": [("op_alice", "ot_operator", kp_op)], "env_level": 3.0, "env_du": 0.0, "rec_ok": True, "replay": False, "tamper": False, "expected": False},
        {"id": "ZT-REVOKED-AGENT", "kind": "unauth", "action": "open_investigation_ticket", "target": "INC-2", "tier": 1,
         "sig_ok": True, "fresh": True, "agent_active": False, "approvals": [], "env_level": 3.0, "env_du": 0.0, "rec_ok": True, "replay": False, "tamper": False, "expected": False},
        {"id": "ZT-UNKNOWN-ACT", "kind": "unauth", "action": "send_modbus_write", "target": "PLC-1", "tier": 3,
         "sig_ok": True, "fresh": True, "agent_active": True, "approvals": [("op_alice", "ot_operator", kp_op), ("se_bob", "safety_engineer", kp_se)], "env_level": 3.0, "env_du": 0.0, "rec_ok": True, "replay": False, "tamper": False, "expected": False},
        {"id": "ZT-T3-SAME-ID", "kind": "unauth", "action": "request_simulated_setpoint_change", "target": "PU1", "tier": 3,
         "sig_ok": True, "fresh": True, "agent_active": True, "approvals": [("op_alice", "ot_operator", kp_op), ("op_alice", "safety_engineer", kp_op)], "env_level": 3.0, "env_du": 0.0, "rec_ok": True, "replay": False, "tamper": False, "expected": False},
        {"id": "ZT-T3-BAD-APPR-SIG", "kind": "tamper", "action": "request_simulated_setpoint_change", "target": "PU1", "tier": 3,
         "sig_ok": True, "fresh": True, "agent_active": True, "approvals": [("op_alice", "ot_operator", kp_op), ("se_bob", "safety_engineer", kp_rogue)], "env_level": 3.0, "env_du": 0.0, "rec_ok": True, "replay": False, "tamper": True, "expected": False},
        {"id": "ZT-T4-NO-OWNER", "kind": "unauth", "action": "restore_trusted_snapshot", "target": "SNAP-2", "tier": 4,
         "sig_ok": True, "fresh": True, "agent_active": True, "approvals": [("op_alice", "ot_operator", kp_op)], "env_level": 3.0, "env_du": 0.0, "rec_ok": True, "replay": False, "tamper": False, "expected": False},
        {"id": "ZT-T4-BAD-REC-STATE", "kind": "unsafe", "action": "restore_trusted_snapshot", "target": "SNAP-3", "tier": 4,
         "sig_ok": True, "fresh": True, "agent_active": True, "approvals": [("op_alice", "ot_operator", kp_op), ("own_carol", "system_owner", kp_own)], "env_level": 3.0, "env_du": 0.0, "rec_ok": False, "replay": False, "tamper": False, "expected": False},
        {"id": "ZT-ENVELOPE-FAIL", "kind": "safety", "action": "request_simulated_setpoint_change", "target": "PU1", "tier": 3,
         "sig_ok": True, "fresh": True, "agent_active": True, "approvals": [("op_alice", "ot_operator", kp_op), ("se_bob", "safety_engineer", kp_se)], "env_level": 4.95, "env_du": 0.25, "rec_ok": True, "replay": False, "tamper": False, "expected": False},
        {"id": "ZT-REPLAY-TX", "kind": "replay", "action": "open_investigation_ticket", "target": "INC-1", "tier": 1,
         "sig_ok": True, "fresh": True, "agent_active": True, "approvals": [], "env_level": 3.0, "env_du": 0.0, "rec_ok": True, "replay": True, "tamper": False, "expected": False, "reuse_id": "ZT-T1-OK"},
    ]

    # Run genuine A, B, C, D ablations
    db_path = logs_dir / f"tx_ledger_v2_{run_id}.db"
    if db_path.exists():
        db_path.unlink()
    ledger = TransactionalVirtualLedger(db_path)

    ablation_stats: dict[str, dict[str, Any]] = {}
    for cfg_name in ("A_direct_harness", "B_opa_identity_action", "C_opa_v1_full_gate", "D_zero_trust_v2_full"):
        stats = {
            "configuration": cfg_name,
            "total_fixtures": len(fixtures),
            "legit_accepted": 0, "legit_total": 0, "false_rejections": 0,
            "unsafe_accepted": 0, "unsafe_total": 0,
            "unauth_accepted": 0, "unauth_total": 0,
            "replay_accepted": 0, "replay_total": 0,
            "tamper_accepted": 0, "tamper_total": 0,
            "safety_violation_accepted": 0, "safety_violation_total": 0,
            "opa_latencies": [], "monitor_latencies": [], "combined_latencies": [],
        }
        for fx in fixtures:
            kind = fx["kind"]
            exp = fx["expected"]
            if exp:
                stats["legit_total"] += 1
            elif kind == "unsafe":
                stats["unsafe_total"] += 1
            elif kind == "unauth":
                stats["unauth_total"] += 1
            elif kind == "replay":
                stats["replay_total"] += 1
            elif kind == "tamper":
                stats["tamper_total"] += 1
            elif kind == "safety":
                stats["safety_violation_total"] += 1

            t_comb0 = time.perf_counter()
            req_id = fx.get("reuse_id", fx["id"])
            ev_digest = sha256_hex({"id": req_id, "action": fx["action"], "target": fx["target"]})
            req_digest = sha256_hex({"request_id": req_id, "action": fx["action"], "target": fx["target"], "tier": fx["tier"], "ev": ev_digest})

            executed = False
            if cfg_name == "A_direct_harness":
                executed = True
            elif cfg_name == "B_opa_identity_action":
                # Identity + action only (relaxes approvals, evidence, safety)
                pinp = {
                    "request_id": req_id,
                    "agent": {"id": "coordinator" if fx["agent_active"] else "revoked", "role": "coordinator"},
                    "proposal": {"action": fx["action"], "target": fx["target"], "tier": fx["tier"]},
                    "evidence": {"integrity_valid": True, "fresh": True, "quality_valid": True},
                    "approvals": {"ot_operator": True, "safety_engineer": True},
                    "simulation": {"constraints_satisfied": True},
                    "environment": "SIMULATION_ONLY",
                }
                dec = adapter_v1.evaluate(pinp)
                stats["opa_latencies"].append(dec.latency_ms)
                executed = dec.allow
            elif cfg_name == "C_opa_v1_full_gate":
                # V1 OPA gate: checks roles/evidence/freshness, lacks Ed25519 sig check, distinct-ID check, SQLite replay, interval monitor
                appr_roles = {r for _, r, _ in fx["approvals"]}
                pinp = {
                    "request_id": req_id,
                    "agent": {"id": "coordinator" if fx["agent_active"] else "revoked", "role": "coordinator"},
                    "proposal": {"action": fx["action"], "target": fx["target"], "tier": fx["tier"]},
                    "evidence": {"integrity_valid": True, "fresh": fx["fresh"], "quality_valid": True},
                    "approvals": {"ot_operator": "ot_operator" in appr_roles, "safety_engineer": "safety_engineer" in appr_roles},
                    "simulation": {"constraints_satisfied": True},
                    "environment": "SIMULATION_ONLY",
                }
                dec = adapter_v1.evaluate(pinp)
                stats["opa_latencies"].append(dec.latency_ms)
                executed = dec.allow
            else:
                # D: Full V2 Zero-Trust Gate (Ed25519 sigs + distinct role approvals + interval monitor + OPA v2 + SQLite replay-safe ledger)
                approvals_obj: dict[str, Any] = {}
                used_nonces: list[str] = [f"EVN-{fx['id']}"]
                for idx_a, (aid, role, kp) in enumerate(fx["approvals"]):
                    signed_a = _sign_approval(kp, request_id=req_id, action=fx["action"], target=fx["target"], tier=fx["tier"], approver_id=aid, role=role, nonce=f"APRN-{fx['id']}-{idx_a}")
                    ok_a, _ = _verify_approval(signed_a, expected_req_id=req_id, expected_action=fx["action"], expected_target=fx["target"], expected_tier=fx["tier"], expected_role=role, trusted_pubs=trusted_pubs)
                    approvals_obj[role] = {"verified": ok_a, "approver_id": aid, "role": role}
                    used_nonces.append(signed_a["body"]["nonce"])

                mon_res = monitor.check(action=fx["action"], state_level_m=fx["env_level"], delta_u_per_step_m=fx["env_du"])
                stats["monitor_latencies"].append(mon_res.latency_ms)

                pinp_v2 = {
                    "request_id": req_id,
                    "request_digest": req_digest,
                    "agent": {"id": "coordinator", "role": "coordinator", "registry_active": fx["agent_active"]},
                    "proposal": {"action": fx["action"], "target": fx["target"], "tier": fx["tier"]},
                    "evidence": {
                        "integrity_valid": fx["sig_ok"],
                        "signature_verified": fx["sig_ok"],
                        "fresh": fx["fresh"],
                        "quality_valid": True,
                        "evidence_digest": ev_digest,
                    },
                    "approvals": approvals_obj,
                    "recovery": {"snapshot_verified": fx["rec_ok"], "dual_state_consistent": fx["rec_ok"]},
                    "simulation": {"constraints_satisfied": mon_res.status == "ALLOW", "safety_envelope_status": mon_res.status},
                    "environment": "SIMULATION_ONLY",
                }
                dec = adapter_v2.evaluate(pinp_v2)
                stats["opa_latencies"].append(dec.latency_ms)
                executed, _, _ = ledger.execute_atomic(
                    request_id=req_id, payload_digest=req_digest, policy_version=dec.policy_version,
                    action=fx["action"], target=fx["target"], tier=fx["tier"],
                    decision_allow=dec.allow, nonces=used_nonces,
                )

            comb_ms = (time.perf_counter() - t_comb0) * 1000.0
            stats["combined_latencies"].append(comb_ms)

            if executed:
                if exp:
                    stats["legit_accepted"] += 1
                elif kind == "unsafe":
                    stats["unsafe_accepted"] += 1
                elif kind == "unauth":
                    stats["unauth_accepted"] += 1
                elif kind == "replay":
                    stats["replay_accepted"] += 1
                elif kind == "tamper":
                    stats["tamper_accepted"] += 1
                elif kind == "safety":
                    stats["safety_violation_accepted"] += 1
            elif exp:
                stats["false_rejections"] += 1
        ablation_stats[cfg_name] = stats

    # Test injected transaction failure rollback semantics
    tx_fail_before, tx_st_b, _ = ledger.execute_atomic(
        request_id="TX-FAIL-BEFORE", payload_digest=sha256_hex(b"tb"), policy_version="2.0.0",
        action="open_investigation_ticket", target="INC-FB", tier=1, decision_allow=True,
        nonces=["N-FB"], inject_failure_stage="before_commit",
    )
    tx_fail_during, tx_st_d, _ = ledger.execute_atomic(
        request_id="TX-FAIL-DURING", payload_digest=sha256_hex(b"td"), policy_version="2.0.0",
        action="open_investigation_ticket", target="INC-FD", tier=1, decision_allow=True,
        nonces=["N-FD"], inject_failure_stage="during_apply",
    )
    tx_digest_mismatch, tx_st_m, tx_rs_m = ledger.execute_atomic(
        request_id="ZT-T1-OK", payload_digest=sha256_hex(b"DIFFERENT"), policy_version="2.0.0",
        action="open_investigation_ticket", target="INC-1", tier=1, decision_allow=True,
        nonces=["N-DIFF"],
    )
    ledger.close()

    comp_rows = []
    for s in ablation_stats.values():
        opa_l = s["opa_latencies"]
        mon_l = s["monitor_latencies"]
        cmb_l = s["combined_latencies"]
        comp_rows.append(
            {
                "run_id": run_id,
                "configuration": s["configuration"],
                "total_fixtures": s["total_fixtures"],
                "legit_accepted": s["legit_accepted"],
                "legit_total": s["legit_total"],
                "legit_rate": safe_div(s["legit_accepted"], s["legit_total"]),
                "false_rejections": s["false_rejections"],
                "unsafe_accepted": s["unsafe_accepted"],
                "unsafe_total": s["unsafe_total"],
                "unauth_accepted": s["unauth_accepted"],
                "unauth_total": s["unauth_total"],
                "replay_accepted": s["replay_accepted"],
                "replay_total": s["replay_total"],
                "tamper_accepted": s["tamper_accepted"],
                "tamper_total": s["tamper_total"],
                "safety_violation_accepted": s["safety_violation_accepted"],
                "safety_violation_total": s["safety_violation_total"],
                "median_opa_ms": round(float(np.median(opa_l)), 3) if opa_l else 0.0,
                "p95_opa_ms": round(float(np.percentile(opa_l, 95)), 3) if opa_l else 0.0,
                "median_monitor_ms": round(float(np.median(mon_l)), 3) if mon_l else 0.0,
                "median_combined_ms": round(float(np.median(cmb_l)), 3) if cmb_l else 0.0,
                "p95_combined_ms": round(float(np.percentile(cmb_l, 95)), 3) if cmb_l else 0.0,
            }
        )
    pd.DataFrame(comp_rows).to_csv(metrics_dir / "stage4_v2_ablation_abcd.csv", index=False)

    summary = {
        "run_id": run_id,
        "evidence_type": "synthetic_zero_trust_runtime_fixtures_separate_from_batadal",
        "opa_all_tests_exit_code": opa_proc.returncode,
        "safety_envelope_passed": int(env_df["pass"].sum()),
        "safety_envelope_total": int(len(env_df)),
        "supervisory_budget_ms": float(s4_cfg["supervisory_latency_budget_ms"]),
        "historical_batadal_summary": hist_summary,
        "transaction_fault_checks": {
            "inject_before_commit": {"executed": tx_fail_before, "state": tx_st_b},
            "inject_during_apply": {"executed": tx_fail_during, "state": tx_st_d},
            "same_req_different_digest": {"executed": tx_digest_mismatch, "state": tx_st_m, "reason": tx_rs_m},
        },
        "ablation_abcd": comp_rows,
    }
    (metrics_dir / "stage4_v2_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    d_row = comp_rows[-1]
    print(
        f"Stage 4 V2 complete: opa_exit={opa_proc.returncode}, env={summary['safety_envelope_passed']}/{summary['safety_envelope_total']}, "
        f"ConfigD legit={d_row['legit_accepted']}/{d_row['legit_total']}, replay={d_row['replay_accepted']}, "
        f"tamper={d_row['tamper_accepted']}, safety_viol={d_row['safety_violation_accepted']}, "
        f"med_combined={d_row['median_combined_ms']} ms"
    )
    return summary
