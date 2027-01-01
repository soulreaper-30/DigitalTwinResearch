"""Focused unit & integration tests for Experiment V2.1 hardening."""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np

from dtsec.stage4.opa_adapter import OpaPolicyAdapter, resolve_opa_binary
from dtsec.v2.crypto import generate_keypair
from dtsec.v2.stage3_signed import AgentIdentityRegistry, sign_message
from dtsec.v2.stage5_recovery import HashChainedAuditLog
from dtsec.v2_1 import V2_1_SCHEMA_VERSION
from dtsec.v2_1.stage2_v2_1 import apply_persistence_and_cooldown, benjamini_hochberg, compute_psi_v2
from dtsec.v2_1.stage3_v2_1 import verify_signed_message_v2_1
from dtsec.v2_1.stage4_v2_1 import (
    compute_authorization_digest,
    compute_proposal_digest,
    sign_bound_approval,
    verify_bound_approval,
)
from dtsec.v2_1.stage5_v2_1 import (
    DurableVirtualStateStore,
    _create_signed_snapshot_v2_1,
    atomic_restore_durable,
    create_signed_audit_checkpoint,
    verify_chain_against_checkpoint,
)


def test_compute_psi_v2_discrete_binary_constant_and_edge_cases() -> None:
    assert compute_psi_v2(np.array([]), np.array([1.0])) is None
    assert compute_psi_v2(np.zeros(50), np.zeros(50)) == 0.0
    assert compute_psi_v2(np.zeros(50), np.ones(50)) > 1.0  # Constant changed MUST NOT be 0!
    bin_ref = np.array([0] * 90 + [1] * 10)
    bin_cur = np.array([0] * 50 + [1] * 50)
    assert compute_psi_v2(bin_ref, bin_cur) > 0.25  # Binary flip detected!
    cat_ref = np.array([0] * 40 + [1] * 30 + [2] * 30)
    cat_cur = np.array([0] * 10 + [1] * 80 + [2] * 10)
    assert compute_psi_v2(cat_ref, cat_cur) > 0.25


def test_bh_fdr_and_persistence_filter() -> None:
    q = benjamini_hochberg([0.001, 0.02, 0.5])
    assert q[0] <= q[1] <= q[2] <= 1.0
    al = np.array([0, 1, 0, 1, 1, 1, 0])
    assert list(apply_persistence_and_cooldown(al, min_consecutive=2, cooldown=0)) == [0, 0, 0, 0, 1, 1, 0]
    assert list(apply_persistence_and_cooldown(al, min_consecutive=2, cooldown=2)) == [0, 0, 0, 0, 1, 0, 0]


def test_stage3_v2_1_capability_enforcement() -> None:
    reg = AgentIdentityRegistry()
    kp = generate_keypair("k1")
    reg.register(kp, agent_id="process_agent", role="investigator", capabilities=("read_telemetry",), active=True)
    now = datetime.now(timezone.utc)
    seen: set[str] = set()

    def _pl(cap: str, nonce: str) -> dict:
        return {
            "schema_version": V2_1_SCHEMA_VERSION, "run_id": "R", "request_id": "RQ",
            "evidence_id": "E", "event_id": "EV", "agent_id": "process_agent", "role": "investigator",
            "requested_capability": cap, "timestamp_utc": now.isoformat(),
            "expires_at_utc": (now + timedelta(seconds=60)).isoformat(), "nonce": nonce,
        }

    ok, rs = verify_signed_message_v2_1(sign_message(kp, _pl("read_telemetry", "n1")), reg, seen, required_capability="read_telemetry", now_utc=now)
    assert ok and rs == "VERIFIED_OK"
    ok2, rs2 = verify_signed_message_v2_1(sign_message(kp, _pl("execute_actuator", "n2")), reg, seen, required_capability="execute_actuator", now_utc=now)
    assert (not ok2) and rs2 == "CAPABILITY_DENIED"


def test_stage4_v2_1_strict_opa_binding_mismatch_fails_closed() -> None:
    root = Path(__file__).resolve().parents[2]
    opa_bin = resolve_opa_binary("tools/opa.exe", project_root=root)
    pol = root / "policies" / "response_v2.rego"
    adapter = OpaPolicyAdapter(opa_bin=opa_bin, policy_file=pol, policy_version="2.0.0", query="data.dtsec.authz_v2.decision", strict_binding=True)

    fake_proc = MagicMock()
    fake_proc.returncode = 0
    fake_proc.stdout = json.dumps({
        "result": [{"expressions": [{"value": {
            "allow": True, "reason_code": "ALLOW", "reasons": [], "policy_version": "2.0.0",
            "bound_request_id": "WRONG-REQ", "bound_request_digest": "a" * 64,
        }}]}]
    })
    with patch("subprocess.run", return_value=fake_proc):
        dec = adapter.evaluate({"request_id": "REQ-1", "request_digest": "a" * 64, "proposal": {"action": "open_investigation_ticket", "target": "T", "tier": 1}})
    assert dec.allow is False and dec.reason_code == "OPA_BOUND_REQUEST_ID_MISMATCH"


def test_stage4_v2_1_canonical_proposal_approval_binding() -> None:
    kp_op = generate_keypair("op")
    pdg = compute_proposal_digest(request_id="R1", action="isolate_simulated_gateway", target="GW-01", tier=2, evidence_digest="e" * 64, agent_id="coordinator", policy_version="2.0.0")
    apr = sign_bound_approval(kp_op, proposal_digest=pdg, request_id="R1", action="isolate_simulated_gateway", target="GW-01", tier=2, approver_id="alice", role="ot_operator", nonce="n1")
    ok, _ = verify_bound_approval(apr, expected_proposal_digest=pdg, expected_req_id="R1", expected_action="isolate_simulated_gateway", expected_target="GW-01", expected_tier=2, expected_role="ot_operator", trusted_pubs={"alice": kp_op.public_key_b64})
    assert ok is True
    ok2, rs2 = verify_bound_approval(apr, expected_proposal_digest="f" * 64, expected_req_id="R1", expected_action="isolate_simulated_gateway", expected_target="GW-01", expected_tier=2, expected_role="ot_operator", trusted_pubs={"alice": kp_op.public_key_b64})
    assert (not ok2) and rs2 == "PROPOSAL_DIGEST_BINDING_MISMATCH"
    adg = compute_authorization_digest(proposal_digest=pdg, approval_envelopes=[apr], policy_version="2.0.0")
    assert len(adg) == 64


def test_stage5_v2_1_durable_sqlite_atomic_and_checkpoint(tmp_path) -> None:
    kp_s = generate_keypair("snap")
    kp_c = generate_keypair("ckpt")
    db = tmp_path / "state.db"
    good_p = {"pump_status": {"PU1": 1}, "tank_levels_m": {"T1": 3.0}}
    good_t = {"twin_config_hash": "v21", "estimated_pump_status": {"PU1": 1}, "estimated_tank_levels_m": {"T1": 3.0}}
    bad_t = {"twin_config_hash": "bad", "estimated_pump_status": {"PU1": 0}, "estimated_tank_levels_m": {"T1": 9.0}}
    st = DurableVirtualStateStore(db); st.seed(good_p, bad_t); st.close()

    sdir, mp = _create_signed_snapshot_v2_1(tmp_path / "snaps", tmp_path / "mans", kp_s, snapshot_id="S1", version=1, env_id="SIM", cfg_hash="v21", plant=good_p, twin=good_t)
    aud = HashChainedAuditLog()
    # Fault before_commit MUST leave ZERO mutation in SQLite DB!
    r_bc = atomic_restore_durable(db_path=db, tx_id="TX1", snap_root=tmp_path / "snaps", manifest_path=mp, trusted_pub_b64=kp_s.public_key_b64, expected_snapshot_id="S1", expected_version=1, expected_env="SIM", expected_cfg_hash="v21", audit=aud, inject_fault="before_commit")
    assert r_bc["status"] == "ROLLED_BACK_ATOMIC" and r_bc["state_mutated"] is False
    chk = DurableVirtualStateStore(db); _, cur_t = chk.read(); chk.close()
    assert cur_t["twin_config_hash"] == "bad"

    # Clean durable restore MUST persist across close/reopen!
    r_ok = atomic_restore_durable(db_path=db, tx_id="TX2", snap_root=tmp_path / "snaps", manifest_path=mp, trusted_pub_b64=kp_s.public_key_b64, expected_snapshot_id="S1", expected_version=1, expected_env="SIM", expected_cfg_hash="v21", audit=aud)
    assert r_ok["status"] == "RESTORED_DURABLE" and r_ok["state_mutated"] is True
    chk2 = DurableVirtualStateStore(db); _, cur_t2 = chk2.read(); chk2.close()
    assert cur_t2["twin_config_hash"] == "v21"

    # Checkpoint rejects recomputed chain!
    cp = create_signed_audit_checkpoint(kp_c, aud.records)
    assert verify_chain_against_checkpoint(aud.records, cp, kp_c.public_key_b64)[0] is True
    forged = HashChainedAuditLog()
    for i in range(len(aud.records)):
        forged.append(f"FAKE_{i}", {"i": i})
    ok_f, rs_f = verify_chain_against_checkpoint(forged.records, cp, kp_c.public_key_b64)
    assert (not ok_f) and rs_f == "CHECKPOINT_HEAD_HASH_MISMATCH"
