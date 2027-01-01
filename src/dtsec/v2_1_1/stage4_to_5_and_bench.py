"""Experiment V2.1.1 — Priorities 1, 3, 4 & 5:
  - Priority 1: 20 canonical-digest substitution & malformed OPA tests (OPA recomputes SHA-256!)
  - Priority 3: Integrated Stage 4 -> Stage 5 Tier 4 signed virtual recovery (1 valid + 20 negative)
  - Priority 4: Fair full Configuration D latency benchmark (10 warmup + 100 reps, CLI vs resident HTTP)
  - Priority 5: Real OS subprocess crash/restart durability + 11 durable audit-chain checks
"""

from __future__ import annotations

import copy
import json
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from unittest.mock import patch

import numpy as np
import pandas as pd
import requests

from dtsec.config import resolve_path
from dtsec.stage4.opa_adapter import resolve_opa_binary
from dtsec.v2.crypto import generate_keypair, sha256_hex, verify_signature
from dtsec.v2.stage3_signed import AgentIdentityRegistry, sign_message
from dtsec.v2.stage4_zerotrust import ReducedOrderSafetyMonitor, TransactionalVirtualLedger
from dtsec.v2_1.stage4_v2_1 import compute_proposal_digest, sign_bound_approval, verify_bound_approval
from dtsec.v2_1_1 import V2_1_1_SCHEMA_VERSION
from dtsec.v2_1_1.canonical_auth import (
    attach_canonical_digest,
    build_canonical_auth_payload,
    eval_opa_cli_strict,
    eval_opa_http_strict,
    verify_opa_response_binding,
)
from dtsec.v2_1_1.recovery_worker import ensure_schema


def _start_opa_server(opa_bin: Path, policy_file: Path, port: int) -> tuple[subprocess.Popen[Any], str]:
    proc = subprocess.Popen(
        [str(opa_bin), "run", "--server", "--addr", f"127.0.0.1:{port}", str(policy_file)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}/v1/data/dtsec/authz_v2_1_1/decision"
    for _ in range(40):
        try:
            r = requests.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
            if r.status_code == 200:
                return proc, url
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    proc.terminate()
    raise RuntimeError(f"Resident OPA server failed to start on port {port}")


def _seed_db(db_path: Path, plant: dict[str, Any], twin: dict[str, Any]) -> None:
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    ensure_schema(conn)
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("INSERT OR REPLACE INTO state_kv VALUES ('plant', ?)", (json.dumps(plant, sort_keys=True),))
    conn.execute("INSERT OR REPLACE INTO state_kv VALUES ('twin', ?)", (json.dumps(twin, sort_keys=True),))
    conn.execute("COMMIT")
    conn.close()


def _invoke_worker(job: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
    proc = subprocess.run(
        [sys.executable, "-m", "dtsec.v2_1_1.recovery_worker"],
        input=json.dumps(job), capture_output=True, text=True, timeout=15.0, check=False,
    )
    out = None
    if proc.stdout.strip():
        try:
            out = json.loads(proc.stdout)
        except Exception:  # noqa: BLE001
            out = None
    return proc.returncode, out


def _verify_durable_audit_rows(
    audit_rows: list[Any],
    *,
    expected_head: str | None = None,
    expected_len: int | None = None,
    expected_tx_ids: list[str] | None = None,
    checkpoint: dict[str, Any] | None = None,
    require_checkpoint: bool = False,
    trusted_ckpt_pub_b64: str | None = None,
) -> tuple[bool, str]:
    if require_checkpoint:
        if checkpoint is None:
            return False, "AUDIT_MISSING_CHECKPOINT"
        if not trusted_ckpt_pub_b64:
            return False, "AUDIT_MISSING_TRUSTED_CHECKPOINT_KEY"
        body = checkpoint.get("body", {})
        if not verify_signature(body, checkpoint.get("sig", ""), trusted_ckpt_pub_b64):
            return False, "AUDIT_INVALID_CHECKPOINT_SIGNATURE"
        expected_head = str(body.get("head_hash", ""))
        expected_len = int(body.get("length", -1))

    if expected_len is not None and len(audit_rows) != expected_len:
        return False, "AUDIT_TRUNCATION_OR_LEN_MISMATCH"
    prev = "0" * 64
    for i, r in enumerate(audit_rows, start=1):
        seq, tx_id, ev_type, prev_h, ev_h, pl_json, created_at = r
        if seq != i:
            return False, f"AUDIT_SEQ_ERROR_{i}"
        if expected_tx_ids is not None and tx_id != expected_tx_ids[i - 1]:
            return False, f"AUDIT_TX_ID_MISMATCH_{i}"
        if prev_h != prev:
            return False, f"AUDIT_PREV_HASH_MISMATCH_{i}"
        ev_body = {
            "seq": seq, "tx_id": tx_id, "event_type": ev_type,
            "prev_hash": prev_h, "payload": json.loads(pl_json), "created_at_utc": created_at,
        }
        if sha256_hex(ev_body) != ev_h:
            return False, f"AUDIT_HASH_TAMPERED_{i}"
        prev = ev_h
    if expected_head is not None and prev != expected_head:
        return False, "AUDIT_CHECKPOINT_HEAD_MISMATCH"
    return True, "DURABLE_AUDIT_VALID"


def run_digest_substitution_suite(cfg: dict[str, Any], run_id: str, opa_bin: Path, pol_file: Path) -> dict[str, Any]:
    """Priority 1: 1 valid + 14 single-field substitutions + 5 malformed/replay tests via REAL OPA."""
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    pol_ver = str(cfg["stage4_v2_1_1"]["policy_version"])
    port = int(cfg["stage4_v2_1_1"]["opa_server_port"])
    proc, url = _start_opa_server(opa_bin, pol_file, port)
    sess = requests.Session()
    try:
        base_body = build_canonical_auth_payload(
            schema_version=V2_1_1_SCHEMA_VERSION,
            request_id="SUB-REQ-001", run_id=run_id, policy_version=pol_ver,
            agent={"id": "coordinator", "role": "coordinator", "registry_active": True, "requested_capability": "emit_proposal_sim"},
            proposal={"action": "restore_trusted_snapshot", "target": "SNAP-1", "tier": 4},
            evidence={"evidence_id": "EV-1", "evidence_digest": "a" * 64, "integrity_valid": True, "signature_verified": True, "fresh": True, "quality_valid": True},
            approvals={
                "ot_operator": {"verified": True, "approver_id": "op_alice", "role": "ot_operator", "approval_digest": "b" * 64, "expires_at_utc": "2030-01-01T00:00:00+00:00"},
                "system_owner": {"verified": True, "approver_id": "own_carol", "role": "system_owner", "approval_digest": "c" * 64, "expires_at_utc": "2030-01-01T00:00:00+00:00"},
            },
            recovery={"snapshot_id": "SNAP-1", "snapshot_digest": "d" * 64, "snapshot_verified": True, "dual_state_consistent": True},
            simulation={"constraints_satisfied": True, "safety_envelope_status": "ALLOW"},
            nonce="NONCE-SUB-1",
            environment="SIMULATION_ONLY",
        )
        valid_req = attach_canonical_digest(base_body)

        def _mut(mut_fn) -> dict[str, Any]:
            c = copy.deepcopy(valid_req)
            mut_fn(c)
            return c  # Retains OLD request_digest!

        tests = [
            ("DIG-00-VALID", valid_req, True),
            ("DIG-01-MOD-ACTION", _mut(lambda c: c["proposal"].__setitem__("action", "open_investigation_ticket")), False),
            ("DIG-02-MOD-TARGET", _mut(lambda c: c["proposal"].__setitem__("target", "SNAP-EVIL")), False),
            ("DIG-03-MOD-TIER", _mut(lambda c: c["proposal"].__setitem__("tier", 1)), False),
            ("DIG-04-MOD-REQUEST-ID", _mut(lambda c: c.__setitem__("request_id", "SUB-REQ-999")), False),
            ("DIG-05-MOD-EVIDENCE-DIGEST", _mut(lambda c: c["evidence"].__setitem__("evidence_digest", "f" * 64)), False),
            ("DIG-06-MOD-AGENT-ID", _mut(lambda c: c["agent"].__setitem__("id", "process_agent")), False),
            ("DIG-07-MOD-CAPABILITY", _mut(lambda c: c["agent"].__setitem__("requested_capability", "execute_actuator")), False),
            ("DIG-08-MOD-APPROVAL-ID", _mut(lambda c: c["approvals"]["ot_operator"].__setitem__("approver_id", "op_mallory")), False),
            ("DIG-09-MOD-APPROVAL-ROLE", _mut(lambda c: c["approvals"]["ot_operator"].__setitem__("role", "system_owner")), False),
            ("DIG-10-MOD-APPROVAL-EXPIRY", _mut(lambda c: c["approvals"]["ot_operator"].__setitem__("expires_at_utc", "2020-01-01T00:00:00+00:00")), False),
            ("DIG-11-MOD-SNAPSHOT-ID", _mut(lambda c: c["recovery"].__setitem__("snapshot_id", "SNAP-OLD")), False),
            ("DIG-12-MOD-RECOVERY-STATE", _mut(lambda c: c["recovery"].__setitem__("dual_state_consistent", False)), False),
            ("DIG-13-MOD-SAFETY-RESULT", _mut(lambda c: c["simulation"].__setitem__("safety_envelope_status", "REJECT")), False),
            ("DIG-14-MOD-POLICY-VERSION", _mut(lambda c: c.__setitem__("policy_version", "1.0.0")), False),
            ("DIG-15-MISSING-DIGEST", {k: v for k, v in valid_req.items() if k != "request_digest"}, False),
            ("DIG-16-MALFORMED-DIGEST", _mut(lambda c: c.__setitem__("request_digest", "not-hex")), False),
            ("DIG-17-WRONG-LEN-DIGEST", _mut(lambda c: c.__setitem__("request_digest", "abc123")), False),
            ("DIG-18-MALFORMED-PAYLOAD", {"broken": True}, False),
            ("DIG-19-NON-SIM-ENV", _mut(lambda c: c.__setitem__("environment", "PRODUCTION_PLC")), False),
        ]
        rows = []
        for cid, payload, exp in tests:
            dec = eval_opa_http_strict(sess, url, payload, expected_policy_version=pol_ver)
            rows.append({"run_id": run_id, "case_id": cid, "expected_allow": exp, "actual_allow": dec.allow, "reason_code": dec.reason_code, "pass": dec.allow == exp})
        df = pd.DataFrame(rows)
        df.to_csv(metrics_dir / "stage4_v2_1_1_digest_substitution.csv", index=False)
        res = {"total": int(len(df)), "passed": int(df["pass"].sum()), "all_substitutions_denied": bool((~df[~df["expected_allow"]]["actual_allow"]).all())}
        (metrics_dir / "stage4_v2_1_1_digest_substitution_summary.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
        print(f"Priority 1 canonical-digest substitution suite: {res['passed']}/{res['total']} passed")
        return res
    finally:
        sess.close()
        proc.terminate()
        proc.wait(timeout=3.0)


def run_integrated_tier4_recovery_suite(cfg: dict[str, Any], run_id: str, opa_bin: Path, pol_file: Path) -> dict[str, Any]:
    """Priority 3: 1 valid end-to-end S4->S5 Tier 4 recovery + 20 negative fixtures verifying ZERO state mutation."""
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    pol_ver = str(cfg["stage4_v2_1_1"]["policy_version"])
    port = int(cfg["stage4_v2_1_1"]["opa_server_port"])
    proc, url = _start_opa_server(opa_bin, pol_file, port)
    sess = requests.Session()

    kp_coord = generate_keypair("KID-T4-coord")
    kp_op = generate_keypair("KID-T4-op")
    kp_own = generate_keypair("KID-T4-own")
    kp_snap = generate_keypair("KID-T4-snap")
    kp_rogue = generate_keypair("KID-T4-rogue")
    reg = AgentIdentityRegistry()
    reg.register(kp_coord, agent_id="coordinator", role="coordinator", capabilities=("emit_proposal_tier4",), active=True)
    reg.register(kp_coord, agent_id="revoked_coord", role="coordinator", capabilities=("emit_proposal_tier4",), active=False)
    trusted_pubs = {"op_alice": kp_op.public_key_b64, "own_carol": kp_own.public_key_b64}

    good_p = {"version": 1, "pump_status": {"PU1": 1, "PU2": 0}, "tank_levels_m": {"T1": 3.2, "T2": 2.8}}
    good_t = {"version": 1, "twin_config_hash": "ctown-v211", "estimated_pump_status": {"PU1": 1, "PU2": 0}, "estimated_tank_levels_m": {"T1": 3.2, "T2": 2.8}}
    bad_t = {"version": 2, "twin_config_hash": "corrupted", "estimated_pump_status": {"PU1": 0, "PU2": 1}, "estimated_tank_levels_m": {"T1": 9.9, "T2": 2.8}}
    mon = ReducedOrderSafetyMonitor()
    now = datetime.now(timezone.utc)

    cases = [
        ("T4-00-VALID-E2E", True),
        ("T4-01-MISSING-OT-APPROVAL", False),
        ("T4-02-MISSING-OWNER-APPROVAL", False),
        ("T4-03-SAME-PERSON-BOTH-ROLES", False),
        ("T4-04-INVALID-APPROVAL-SIG", False),
        ("T4-05-EXPIRED-APPROVAL", False),
        ("T4-06-REPLAYED-APPROVAL", False),
        ("T4-07-CHANGED-SNAPSHOT-ID", False),
        ("T4-08-CHANGED-ACTION", False),
        ("T4-09-CHANGED-TARGET", False),
        ("T4-10-INVALID-SNAPSHOT-SIG", False),
        ("T4-11-TAMPERED-SNAPSHOT-FILE", False),
        ("T4-12-INVALID-CONFIG-HASH", False),
        ("T4-13-INCONSISTENT-SNAPSHOT", False),
        ("T4-14-REVOKED-COORDINATOR", False),
        ("T4-15-OPA-TIMEOUT", False),
        ("T4-16-OPA-DENY-UNSAFE-ENV", False),
        ("T4-17-OPA-BINDING-MISMATCH", False),
        ("T4-18-SQLITE-FAULT-BEFORE-COMMIT", False),
        ("T4-19-SQLITE-FAULT-DURING-APPLY", False),
        ("T4-20-RESTART-AFTER-COMMIT", True),
    ]

    rows = []
    seen_apr_nonces: set[str] = set()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            for cid, exp_restored in cases:
                db_p = tp / f"{cid}.db"
                _seed_db(db_p, good_p, bad_t)
                snap_id = "SNAP-T4-GOOD"
                snap_payload = {"plant": good_p, "twin": good_t}
                snap_dg = sha256_hex(snap_payload)
                snap_manifest = {
                    "snapshot_id": snap_id, "twin_config_hash": "ctown-v211",
                    "snapshot_digest": snap_dg, "env": "SIMULATION_ONLY",
                }
                snap_sig = kp_snap.sign(snap_manifest)
                snap_ok = verify_signature(snap_manifest, snap_sig, kp_snap.public_key_b64)
                dual_ok = (good_p["pump_status"] == good_t["estimated_pump_status"])

                if cid == "T4-10-INVALID-SNAPSHOT-SIG":
                    snap_ok = verify_signature(snap_manifest, snap_sig, kp_rogue.public_key_b64)
                elif cid == "T4-11-TAMPERED-SNAPSHOT-FILE":
                    tampered_snap = {"plant": good_p, "twin": {**good_t, "estimated_tank_levels_m": {"T1": 0.1, "T2": 2.8}}}
                    snap_ok = sha256_hex(tampered_snap) == snap_dg
                elif cid == "T4-12-INVALID-CONFIG-HASH":
                    snap_ok = snap_manifest["twin_config_hash"] == "wrong-hash"
                elif cid == "T4-13-INCONSISTENT-SNAPSHOT":
                    dual_ok = False

                agent_id = "revoked_coord" if cid == "T4-14-REVOKED-COORDINATOR" else "coordinator"
                action = "open_investigation_ticket" if cid == "T4-08-CHANGED-ACTION" else "restore_trusted_snapshot"
                target = "WRONG-TGT" if cid == "T4-09-CHANGED-TARGET" else snap_id
                prop_snap_id = "SNAP-WRONG" if cid == "T4-07-CHANGED-SNAPSHOT-ID" else snap_id

                ev_pl = {
                    "schema_version": V2_1_1_SCHEMA_VERSION, "run_id": run_id, "request_id": cid,
                    "evidence_id": f"EV-{cid}", "event_id": f"EVT-{cid}", "agent_id": agent_id, "role": "coordinator",
                    "requested_capability": "emit_proposal_tier4", "timestamp_utc": now.isoformat(),
                    "expires_at_utc": (now + timedelta(seconds=120)).isoformat(), "nonce": f"NE-{cid}",
                }
                ev_env = sign_message(kp_coord, ev_pl)
                # Verify Ed25519 signature, active registry identity, role, capability, digest, and expiry directly (schema 2.1.1)
                ar_reg = reg.get(agent_id)
                exp_ok = datetime.fromisoformat(ev_pl["expires_at_utc"]) > now
                ev_ok = (
                    ar_reg is not None
                    and ar_reg.active
                    and ar_reg.role == ev_pl["role"]
                    and ev_pl["requested_capability"] in ar_reg.permitted_capabilities
                    and sha256_hex(ev_pl) == ev_env.payload_digest
                    and exp_ok
                    and verify_signature(ev_pl, ev_env.signature_b64, ar_reg.public_key_b64)
                )

                pdg = compute_proposal_digest(request_id=cid, action="restore_trusted_snapshot", target=snap_id, tier=4, evidence_digest=ev_env.payload_digest, agent_id=agent_id, policy_version=pol_ver)

                apr_ttl = -60 if cid == "T4-05-EXPIRED-APPROVAL" else 120
                ot_n = "REUSED-OT-N" if cid in ("T4-00-VALID-E2E", "T4-06-REPLAYED-APPROVAL") else f"NOT-{cid}"
                own_id = "op_alice" if cid == "T4-03-SAME-PERSON-BOTH-ROLES" else "own_carol"
                own_kp = kp_op if cid == "T4-03-SAME-PERSON-BOTH-ROLES" else (kp_rogue if cid == "T4-04-INVALID-APPROVAL-SIG" else kp_own)

                approvals_in: dict[str, Any] = {}
                if cid != "T4-01-MISSING-OT-APPROVAL":
                    ot_a = sign_bound_approval(kp_op, proposal_digest=pdg, request_id=cid, action=action, target=target, tier=4, approver_id="op_alice", role="ot_operator", nonce=ot_n, ttl_s=apr_ttl)
                    ok_ot, _ = verify_bound_approval(ot_a, expected_proposal_digest=pdg, expected_req_id=cid, expected_action="restore_trusted_snapshot", expected_target=snap_id, expected_tier=4, expected_role="ot_operator", trusted_pubs=trusted_pubs)
                    if ot_n in seen_apr_nonces:
                        ok_ot = False
                    elif cid == "T4-00-VALID-E2E":
                        seen_apr_nonces.add(ot_n)
                    approvals_in["ot_operator"] = {"verified": ok_ot, "approver_id": "op_alice", "role": "ot_operator", "approval_digest": sha256_hex(ot_a["body"]), "expires_at_utc": ot_a["body"]["expires_at_utc"]}

                if cid != "T4-02-MISSING-OWNER-APPROVAL":
                    ow_a = sign_bound_approval(own_kp, proposal_digest=pdg, request_id=cid, action=action, target=target, tier=4, approver_id=own_id, role="system_owner", nonce=f"NOW-{cid}", ttl_s=apr_ttl)
                    ok_ow, _ = verify_bound_approval(ow_a, expected_proposal_digest=pdg, expected_req_id=cid, expected_action="restore_trusted_snapshot", expected_target=snap_id, expected_tier=4, expected_role="system_owner", trusted_pubs=trusted_pubs)
                    approvals_in["system_owner"] = {"verified": ok_ow, "approver_id": own_id, "role": "system_owner", "approval_digest": sha256_hex(ow_a["body"]), "expires_at_utc": ow_a["body"]["expires_at_utc"]}

                mon_res = mon.check(action="restore_trusted_snapshot", state_level_m=(5.5 if cid == "T4-16-OPA-DENY-UNSAFE-ENV" else 3.0), delta_u_per_step_m=(0.2 if cid == "T4-16-OPA-DENY-UNSAFE-ENV" else 0.0))

                req_body = build_canonical_auth_payload(
                    schema_version=V2_1_1_SCHEMA_VERSION, request_id=cid, run_id=run_id, policy_version=pol_ver,
                    agent={"id": agent_id, "role": "coordinator", "registry_active": ev_ok, "requested_capability": "emit_proposal_tier4"},
                    proposal={"action": action, "target": target, "tier": 4},
                    evidence={"evidence_id": ev_pl["evidence_id"], "evidence_digest": ev_env.payload_digest, "integrity_valid": ev_ok, "signature_verified": ev_ok, "fresh": True, "quality_valid": True},
                    approvals=approvals_in,
                    recovery={"snapshot_id": prop_snap_id, "snapshot_digest": snap_dg, "snapshot_verified": snap_ok and (prop_snap_id == snap_id), "dual_state_consistent": dual_ok},
                    simulation={"constraints_satisfied": mon_res.status == "ALLOW", "safety_envelope_status": mon_res.status},
                    nonce=f"NR-{cid}", environment="SIMULATION_ONLY",
                )
                req = attach_canonical_digest(req_body)

                if cid == "T4-15-OPA-TIMEOUT":
                    with patch.object(sess, "post", side_effect=requests.Timeout("simulated OPA timeout")):
                        dec = eval_opa_http_strict(sess, url, req, timeout_s=0.05, expected_policy_version=pol_ver)
                    opa_allow, opa_rs = dec.allow, dec.reason_code
                elif cid == "T4-17-OPA-BINDING-MISMATCH":
                    spoofed_resp = {
                        "allow": True,
                        "reason_code": "ALLOW_POLICY_V2_1_1_SATISFIED",
                        "reasons": [],
                        "policy_version": pol_ver,
                        "bound_request_id": cid,
                        "bound_request_digest": "0" * 64,
                        "bound_action": action,
                        "bound_target": target,
                        "bound_tier": 4,
                    }
                    dec = verify_opa_response_binding(
                        value=spoofed_resp,
                        expected_req_id=cid,
                        expected_digest=req["request_digest"],
                        expected_policy_version=pol_ver,
                        expected_action=action,
                        expected_target=target,
                        expected_tier=4,
                        latency_ms=0.1,
                    )
                    opa_allow, opa_rs = dec.allow, dec.reason_code
                else:
                    dec = eval_opa_http_strict(sess, url, req, expected_policy_version=pol_ver)
                    opa_allow, opa_rs = dec.allow, dec.reason_code

                restored = False
                worker_rc = 0
                if opa_allow:
                    inject = None
                    if cid == "T4-18-SQLITE-FAULT-BEFORE-COMMIT":
                        inject = "before_commit_crash"
                    elif cid == "T4-19-SQLITE-FAULT-DURING-APPLY":
                        inject = "during_apply_crash"
                    elif cid == "T4-20-RESTART-AFTER-COMMIT":
                        inject = "after_commit_crash"
                    worker_rc, _ = _invoke_worker({
                        "mode": "recover", "db_path": str(db_p), "tx_id": f"TX-{cid}", "request_id": cid,
                        "proposal_digest": pdg, "auth_decision": opa_rs, "snapshot_id": snap_id, "snapshot_digest": snap_dg,
                        "policy_version": pol_ver, "new_plant": good_p, "new_twin": good_t, "inject": inject,
                    })

                # Independent fresh subprocess reopens DB to verify final state!
                _, vstate = _invoke_worker({"mode": "verify", "db_path": str(db_p)})
                assert vstate is not None
                mutated = (vstate["twin"] != bad_t)
                restored = (vstate["twin"] == good_t and vstate["plant"] == good_p)
                if not exp_restored:
                    assert not mutated, f"SECURITY VIOLATION: {cid} mutated virtual state!"
                else:
                    assert restored, f"Expected valid recovery for {cid} but twin={vstate['twin']}"

                rows.append({
                    "run_id": run_id, "case_id": cid, "opa_allow": opa_allow, "opa_reason": opa_rs,
                    "worker_exit_code": worker_rc, "state_mutated": mutated, "restored_consistent": restored,
                    "expected_restored": exp_restored, "pass": (restored == exp_restored) and (exp_restored or not mutated),
                })

        df = pd.DataFrame(rows)
        df.to_csv(metrics_dir / "stage4_to_5_integrated_recovery.csv", index=False)
        res = {
            "total_cases": int(len(df)),
            "passed": int(df["pass"].sum()),
            "negative_cases_zero_mutation": bool((~df[~df["expected_restored"]]["state_mutated"]).all()),
        }
        (metrics_dir / "stage4_to_5_integrated_recovery_summary.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
        print(f"Priority 3 integrated S4->S5 Tier 4 recovery: {res['passed']}/{res['total_cases']} passed (neg_zero_mutation={res['negative_cases_zero_mutation']})")
        return res
    finally:
        sess.close()
        proc.terminate()
        proc.wait(timeout=3.0)


def run_fair_config_d_latency_benchmark(cfg: dict[str, Any], run_id: str, opa_bin: Path, pol_file: Path) -> dict[str, Any]:
    """Priority 4: Fair 100-rep FULL Configuration D benchmark (CLI vs resident OPA HTTP)."""
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    logs_dir = resolve_path(cfg, cfg["paths"]["artifacts_logs"])
    s4_cfg = cfg["stage4_v2_1_1"]
    pol_ver = str(s4_cfg["policy_version"])
    warmup = int(s4_cfg["latency_warmup_reps"])
    reps = int(s4_cfg["latency_measured_reps"])
    port = int(s4_cfg["opa_server_port"])

    kp_c = generate_keypair("KID-BENCH-c")
    kp_op = generate_keypair("KID-BENCH-op")
    reg = AgentIdentityRegistry()
    reg.register(kp_c, agent_id="coordinator", role="coordinator", capabilities=("emit_proposal_sim",), active=True)
    trusted_pubs = {"op_alice": kp_op.public_key_b64}
    mon = ReducedOrderSafetyMonitor()

    proc, url = _start_opa_server(opa_bin, pol_file, port)
    sess = requests.Session()
    results = {}
    try:
        for mode in ("cli_subprocess_full_d", "resident_http_full_d"):
            db_p = logs_dir / f"bench_{mode}_{run_id}.db"
            if db_p.exists():
                db_p.unlink()
            ledger = TransactionalVirtualLedger(db_p)
            lats: list[float] = []
            allows = denies = fails = timeouts = 0
            for idx in range(warmup + reps):
                req_id = f"BENCH-{mode}-{idx:04d}"
                now = datetime.now(timezone.utc)
                t0 = time.perf_counter()
                ev_pl = {
                    "schema_version": V2_1_1_SCHEMA_VERSION, "run_id": run_id, "request_id": req_id,
                    "evidence_id": f"EV-{idx}", "event_id": f"EVT-{idx}", "agent_id": "coordinator",
                    "role": "coordinator", "requested_capability": "emit_proposal_sim",
                    "timestamp_utc": now.isoformat(), "expires_at_utc": (now + timedelta(seconds=60)).isoformat(),
                    "nonce": f"NEV-{mode}-{idx}",
                }
                ev_env = sign_message(kp_c, ev_pl)
                # Full verify
                rc = reg.get("coordinator")
                ev_ok = (rc is not None and rc.active and verify_signature(ev_pl, ev_env.signature_b64, rc.public_key_b64))
                pdg = compute_proposal_digest(request_id=req_id, action="isolate_simulated_gateway", target="GW-01", tier=2, evidence_digest=ev_env.payload_digest, agent_id="coordinator", policy_version=pol_ver)
                apr = sign_bound_approval(kp_op, proposal_digest=pdg, request_id=req_id, action="isolate_simulated_gateway", target="GW-01", tier=2, approver_id="op_alice", role="ot_operator", nonce=f"NAP-{mode}-{idx}")
                ok_a, _ = verify_bound_approval(apr, expected_proposal_digest=pdg, expected_req_id=req_id, expected_action="isolate_simulated_gateway", expected_target="GW-01", expected_tier=2, expected_role="ot_operator", trusted_pubs=trusted_pubs)
                mr = mon.check(action="isolate_simulated_gateway", state_level_m=3.0)
                req = attach_canonical_digest(build_canonical_auth_payload(
                    schema_version=V2_1_1_SCHEMA_VERSION, request_id=req_id, run_id=run_id, policy_version=pol_ver,
                    agent={"id": "coordinator", "role": "coordinator", "registry_active": ev_ok, "requested_capability": "emit_proposal_sim"},
                    proposal={"action": "isolate_simulated_gateway", "target": "GW-01", "tier": 2},
                    evidence={"evidence_id": ev_pl["evidence_id"], "evidence_digest": ev_env.payload_digest, "integrity_valid": ev_ok, "signature_verified": ev_ok, "fresh": True, "quality_valid": True},
                    approvals={"ot_operator": {"verified": ok_a, "approver_id": "op_alice", "role": "ot_operator", "approval_digest": sha256_hex(apr["body"]), "expires_at_utc": apr["body"]["expires_at_utc"]}},
                    recovery=None,
                    simulation={"constraints_satisfied": mr.status == "ALLOW", "safety_envelope_status": mr.status},
                    nonce=f"NR-{mode}-{idx}", environment="SIMULATION_ONLY",
                ))
                if mode == "cli_subprocess_full_d":
                    dec = eval_opa_cli_strict(str(opa_bin), str(pol_file), req, timeout_s=5.0, expected_policy_version=pol_ver)
                else:
                    dec = eval_opa_http_strict(sess, url, req, timeout_s=2.0, expected_policy_version=pol_ver)
                ex, st, _ = ledger.execute_atomic(
                    request_id=req_id, payload_digest=req["request_digest"], policy_version=dec.policy_version,
                    action="isolate_simulated_gateway", target="GW-01", tier=2,
                    decision_allow=dec.allow, nonces=[ev_pl["nonce"], apr["body"]["nonce"]],
                )
                elapsed = (time.perf_counter() - t0) * 1000.0
                if idx >= warmup:
                    lats.append(elapsed)
                    if dec.allow and ex:
                        allows += 1
                    elif "TIMEOUT" in dec.reason_code:
                        timeouts += 1
                    elif not dec.allow:
                        denies += 1
                    else:
                        fails += 1
            ledger.close()
            results[mode] = {
                "warmup_reps": warmup, "measured_reps": reps,
                "median_ms": round(float(np.median(lats)), 3),
                "p95_ms": round(float(np.percentile(lats, 95)), 3),
                "p99_ms": round(float(np.percentile(lats, 99)), 3),
                "min_ms": round(float(np.min(lats)), 3),
                "max_ms": round(float(np.max(lats)), 3),
                "allows": allows, "denies": denies, "failures": fails, "timeouts": timeouts,
            }
        out = {"run_id": run_id, "supervisory_target_ms": 100.0, "target_note": "Project-defined supervisory evaluation target, not a universal industrial standard.", "modes": results}
        (metrics_dir / "stage4_v2_1_1_fair_full_d_latency.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(
            f"Priority 4 fair 100-rep FULL D latency: "
            f"CLI med={results['cli_subprocess_full_d']['median_ms']} ms (p95={results['cli_subprocess_full_d']['p95_ms']}) vs "
            f"ResidentHTTP med={results['resident_http_full_d']['median_ms']} ms (p95={results['resident_http_full_d']['p95_ms']})"
        )
        return out
    finally:
        sess.close()
        proc.terminate()
        proc.wait(timeout=3.0)


def run_stage5_subprocess_crash_and_audit_suite(cfg: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Priority 5: Actual OS subprocess crashes (os._exit(137)) + 11 durable audit-chain checks."""
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    good_p = {"version": 1, "pump_status": {"PU1": 1}, "tank_levels_m": {"T1": 3.2}}
    good_t = {"version": 1, "twin_config_hash": "ctown-v211", "estimated_pump_status": {"PU1": 1}, "estimated_tank_levels_m": {"T1": 3.2}}
    bad_t = {"version": 2, "twin_config_hash": "corrupted", "estimated_pump_status": {"PU1": 0}, "estimated_tank_levels_m": {"T1": 9.9}}

    crash_cases = [
        ("clean_commit", None, True, 1),
        ("during_apply_os_exit137", "during_apply_crash", False, 0),
        ("before_commit_os_exit137", "before_commit_crash", False, 0),
        ("after_commit_os_exit137", "after_commit_crash", True, 1),
    ]
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        tp = Path(tmp)
        for cname, inject, exp_committed, exp_aud_len in crash_cases:
            db_p = tp / f"{cname}.db"
            _seed_db(db_p, good_p, bad_t)
            rc, _ = _invoke_worker({
                "mode": "recover", "db_path": str(db_p), "tx_id": f"TX-{cname}", "request_id": f"REQ-{cname}",
                "proposal_digest": "a" * 64, "auth_decision": "ALLOW", "snapshot_id": "SNAP-C1",
                "snapshot_digest": "d" * 64, "policy_version": "2.1.1", "new_plant": good_p, "new_twin": good_t,
                "inject": inject,
            })
            # Separate fresh process reopens DB!
            _, vr = _invoke_worker({"mode": "verify", "db_path": str(db_p)})
            assert vr is not None
            aud_ok, aud_rs = _verify_durable_audit_rows(vr["audit_rows"], expected_len=exp_aud_len)
            committed = (vr["twin"] == good_t and len(vr["tx_rows"]) == 1 and vr["tx_rows"][0][1] == "COMMITTED")
            rolled_back = (vr["twin"] == bad_t and len(vr["tx_rows"]) == 0 and len(vr["audit_rows"]) == 0)
            ok = (committed and aud_ok) if exp_committed else (rolled_back and aud_ok)
            rows.append({
                "run_id": run_id, "case": cname, "worker_exit_code": rc,
                "expected_committed": exp_committed, "actual_committed": committed,
                "actual_rolled_back": rolled_back, "audit_rows": len(vr["audit_rows"]),
                "audit_valid": aud_ok, "audit_reason": aud_rs, "pass": ok,
            })

        # Durable audit-chain tamper suite (11 checks!)
        kp_ckpt = generate_keypair("KID-V211-CKPT")
        kp_ckpt_rogue = generate_keypair("KID-V211-CKPT-ROGUE")
        db_a = tp / "audit_tamper.db"
        _seed_db(db_a, good_p, bad_t)
        expected_txs = [f"TX-A{i}" for i in range(3)]
        for tx_id in expected_txs:
            _invoke_worker({
                "mode": "recover", "db_path": str(db_a), "tx_id": tx_id, "request_id": f"REQ-{tx_id}",
                "proposal_digest": "a" * 64, "auth_decision": "ALLOW", "snapshot_id": f"SNAP-{tx_id}",
                "snapshot_digest": "d" * 64, "policy_version": "2.1.1", "new_plant": good_p, "new_twin": good_t,
                "inject": None,
            })
        _, base_v = _invoke_worker({"mode": "verify", "db_path": str(db_a)})
        base_rows = base_v["audit_rows"]
        head_h = base_rows[-1][4]
        ckpt_body = {"schema_version": V2_1_1_SCHEMA_VERSION, "length": len(base_rows), "head_hash": head_h, "key_id": kp_ckpt.key_id}
        valid_ckpt = {"body": ckpt_body, "sig": kp_ckpt.sign(ckpt_body)}
        bad_sig_ckpt = {"body": ckpt_body, "sig": kp_ckpt_rogue.sign(ckpt_body)}

        m_rows = copy.deepcopy(base_rows); m_rows[1][2] = "FORGED"
        d_rows = copy.deepcopy(base_rows); del d_rows[1]
        r_rows = copy.deepcopy(base_rows); r_rows[1], r_rows[2] = r_rows[2], r_rows[1]
        bh_rows = copy.deepcopy(base_rows); bh_rows[1][3] = "9" * 64
        # Internally consistent recomputed forged chain (different content, valid links!)
        forged_rows = []
        f_prev = "0" * 64
        for idx in range(1, 4):
            f_pl = {"forged": True, "i": idx}
            f_ts = "2027-01-01T00:00:00+00:00"
            f_body = {"seq": idx, "tx_id": f"TX-A{idx-1}", "event_type": "RECOVERY_COMMITTED", "prev_hash": f_prev, "payload": f_pl, "created_at_utc": f_ts}
            f_h = sha256_hex(f_body)
            forged_rows.append([idx, f"TX-A{idx-1}", "RECOVERY_COMMITTED", f_prev, f_h, json.dumps(f_pl, sort_keys=True), f_ts])
            f_prev = f_h
        aud_checks = [
            ("AUD-01-VALID-CHAIN-AND-CKPT", _verify_durable_audit_rows(base_rows, expected_tx_ids=expected_txs, checkpoint=valid_ckpt, require_checkpoint=True, trusted_ckpt_pub_b64=kp_ckpt.public_key_b64), True),
            ("AUD-02-MODIFIED-ENTRY", _verify_durable_audit_rows(m_rows, checkpoint=valid_ckpt, require_checkpoint=True, trusted_ckpt_pub_b64=kp_ckpt.public_key_b64), False),
            ("AUD-03-DELETED-ENTRY", _verify_durable_audit_rows(d_rows, checkpoint=valid_ckpt, require_checkpoint=True, trusted_ckpt_pub_b64=kp_ckpt.public_key_b64), False),
            ("AUD-04-REORDERED-ENTRIES", _verify_durable_audit_rows(r_rows, checkpoint=valid_ckpt, require_checkpoint=True, trusted_ckpt_pub_b64=kp_ckpt.public_key_b64), False),
            ("AUD-05-TRUNCATED-CHAIN", _verify_durable_audit_rows(base_rows[:2], checkpoint=valid_ckpt, require_checkpoint=True, trusted_ckpt_pub_b64=kp_ckpt.public_key_b64), False),
            ("AUD-06-FORGED-WRONG-HEAD", _verify_durable_audit_rows(base_rows, expected_head="f" * 64, expected_len=3), False),
            ("AUD-07-WRONG-PREV-HASH", _verify_durable_audit_rows(bh_rows, checkpoint=valid_ckpt, require_checkpoint=True, trusted_ckpt_pub_b64=kp_ckpt.public_key_b64), False),
            ("AUD-08-RECOMPUTED-FORGED-CHAIN", _verify_durable_audit_rows(forged_rows, checkpoint=valid_ckpt, require_checkpoint=True, trusted_ckpt_pub_b64=kp_ckpt.public_key_b64), False),
            ("AUD-09-WRONG-CHECKPOINT-SIG", _verify_durable_audit_rows(base_rows, checkpoint=bad_sig_ckpt, require_checkpoint=True, trusted_ckpt_pub_b64=kp_ckpt.public_key_b64), False),
            ("AUD-10-MISSING-CHECKPOINT", _verify_durable_audit_rows(base_rows, checkpoint=None, require_checkpoint=True, trusted_ckpt_pub_b64=kp_ckpt.public_key_b64), False),
            ("AUD-11-WRONG-TX-ID", _verify_durable_audit_rows(base_rows, expected_tx_ids=["TX-WRONG", "TX-A1", "TX-A2"], checkpoint=valid_ckpt, require_checkpoint=True, trusted_ckpt_pub_b64=kp_ckpt.public_key_b64), False),
        ]
        aud_df = pd.DataFrame([{"case": k, "expected_valid": exp, "actual_valid": res[0], "reason": res[1], "pass": res[0] == exp} for k, res, exp in aud_checks])
        aud_df.to_csv(metrics_dir / "stage5_v2_1_1_durable_audit_checks.csv", index=False)

    df = pd.DataFrame(rows)
    df.to_csv(metrics_dir / "stage5_v2_1_1_subprocess_crash_tests.csv", index=False)
    summary = {
        "run_id": run_id,
        "crash_tests_passed": int(df["pass"].sum()),
        "crash_tests_total": int(len(df)),
        "audit_checks_passed": int(aud_df["pass"].sum()),
        "audit_checks_total": int(len(aud_df)),
    }
    (metrics_dir / "stage5_v2_1_1_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Priority 5 subprocess crash={summary['crash_tests_passed']}/{summary['crash_tests_total']}, durable audit={summary['audit_checks_passed']}/{summary['audit_checks_total']}")
    return summary
