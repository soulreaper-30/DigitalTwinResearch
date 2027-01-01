"""Focused unit and security tests for Experiment V2 (Stages 1-5)."""

from __future__ import annotations

import ast
import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

from dtsec.stage2.detectors import M2IsolationForestDetector
from dtsec.v2 import V2_SCHEMA_VERSION
from dtsec.v2.crypto import generate_keypair, sha256_hex
from dtsec.v2.stage1_dynamic import _build_base_cyber_overlay, query_attack_paths
from dtsec.v2.stage2_v2 import compute_psi, m2_occlusion_attribution, wilson_ci
from dtsec.v2.stage3_signed import (
    AgentIdentityRegistry,
    SignedEnvelope,
    sign_message,
    verify_signed_message,
)
from dtsec.v2.stage4_zerotrust import ReducedOrderSafetyMonitor, TransactionalVirtualLedger
from dtsec.v2.stage5_recovery import (
    HashChainedAuditLog,
    VirtualStateStore,
    create_signed_snapshot,
    restore_signed_snapshot_atomic,
)


def test_stage1_v2_attack_paths_stay_in_cyber_overlay() -> None:
    ov = _build_base_cyber_overlay()
    assert all(e["domain"] == "synthetic_cyber" for e in ov["edges"])
    paths = query_attack_paths(ov)
    assert len(paths) == 5  # PLC1, PLC2, PLC3, PLC5, PLC6 -> V-ACTUATOR
    assert all("TB4" in p["trust_boundaries_traversed"] for p in paths)


def test_stage2_v2_psi_wilson_and_occlusion() -> None:
    rng = np.random.default_rng(7)
    ref = rng.normal(0, 1, 500)
    assert compute_psi(ref, ref + rng.normal(0, 0.01, 500)) < 0.05
    assert compute_psi(ref, ref + 3.0) > 0.25
    lo, hi = wilson_ci(30, 30)
    assert lo is not None and hi == 1.0 and lo > 0.85

    x_fit = rng.normal(0, 1, (200, 3))
    m2 = M2IsolationForestDetector(seed=42, n_estimators=50).fit(x_fit)
    x_flag = np.array([[10.0, 0.0, 0.0]])
    top, details = m2_occlusion_attribution(m2, x_flag, np.zeros(3), ["f0", "f1", "f2"], top_k=2)
    assert top[0][0] == "f0"
    assert details[0]["delta_score_occlusion"] > 0


def test_stage3_v2_read_only_isolation() -> None:
    p = Path("src/dtsec/v2/stage3_signed.py")
    tree = ast.parse(p.read_text(encoding="utf-8"))
    forbidden = {"subprocess", "socket", "requests", "urllib", "dtsec.stage4", "dtsec.stage5"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert all(bad not in a.name for bad in forbidden)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert all(bad not in mod for bad in forbidden)


def test_stage3_v2_ed25519_verification_rejections() -> None:
    reg = AgentIdentityRegistry()
    kp = generate_keypair("k1")
    rogue = generate_keypair("k2")
    reg.register(kp, agent_id="coordinator", role="coordinator", capabilities=("emit_proposal",), active=True)
    now = datetime.now(timezone.utc)
    seen: set[str] = set()

    def _pl(nonce: str, role: str = "coordinator", ttl: int = 60) -> dict:
        return {
            "schema_version": V2_SCHEMA_VERSION,
            "request_id": "R1", "evidence_id": "E1", "event_id": "EV1",
            "agent_id": "coordinator", "role": role,
            "action": "open_investigation_ticket", "target": "T1", "tier": 1,
            "timestamp_utc": now.isoformat(),
            "expires_at_utc": (now + timedelta(seconds=ttl)).isoformat(),
            "nonce": nonce,
        }

    ok, _ = verify_signed_message(sign_message(kp, _pl("n1")), reg, seen, now_utc=now)
    assert ok is True
    ok, r = verify_signed_message(sign_message(kp, _pl("n1")), reg, seen, now_utc=now)
    assert (not ok) and r == "REPLAYED_NONCE"
    ok, r = verify_signed_message(sign_message(kp, _pl("n2", role="admin")), reg, seen, now_utc=now)
    assert (not ok) and r == "ROLE_MISMATCH"
    ok, r = verify_signed_message(sign_message(kp, _pl("n3", ttl=-5)), reg, seen, now_utc=now)
    assert (not ok) and r == "EXPIRED_MESSAGE"
    bad = sign_message(rogue, _pl("n4"))
    ok, r = verify_signed_message(SignedEnvelope(bad.payload, bad.signature_b64, "k1", bad.payload_digest), reg, seen, now_utc=now)
    assert (not ok) and r == "INVALID_SIGNATURE"


def test_stage4_v2_safety_monitor_and_sqlite_ledger(tmp_path) -> None:
    mon = ReducedOrderSafetyMonitor()
    assert mon.check(action="request_simulated_setpoint_change", state_level_m=3.0).status == "ALLOW"
    assert mon.check(action="request_simulated_setpoint_change", state_level_m=5.5, delta_u_per_step_m=0.2).status == "REJECT"
    assert mon.check(action="request_simulated_setpoint_change", state_level_m=3.0, redundant_level_m=4.5).status == "INDETERMINATE"
    assert mon.check(action="request_simulated_setpoint_change", state_level_m=3.0, simulate_timeout=True).status == "INDETERMINATE"

    ledger = TransactionalVirtualLedger(tmp_path / "tx.db")
    dg = sha256_hex(b"payload-1")
    ex, st, _ = ledger.execute_atomic(
        request_id="REQ-1", payload_digest=dg, policy_version="2.0.0",
        action="open_investigation_ticket", target="INC-1", tier=1, decision_allow=True, nonces=["n1"],
    )
    assert ex and st == "COMMITTED"
    # Idempotent replay
    ex2, st2, rs2 = ledger.execute_atomic(
        request_id="REQ-1", payload_digest=dg, policy_version="2.0.0",
        action="open_investigation_ticket", target="INC-1", tier=1, decision_allow=True, nonces=["n1"],
    )
    assert (not ex2) and st2 == "COMMITTED" and "IDEMPOTENT" in rs2
    # Same request ID, different digest
    ex3, _, rs3 = ledger.execute_atomic(
        request_id="REQ-1", payload_digest=sha256_hex(b"other"), policy_version="2.0.0",
        action="open_investigation_ticket", target="INC-1", tier=1, decision_allow=True, nonces=["n2"],
    )
    assert (not ex3) and "DIGEST_MISMATCH" in rs3
    # Failure rollback
    ex4, st4, _ = ledger.execute_atomic(
        request_id="REQ-FAIL", payload_digest=sha256_hex(b"f"), policy_version="2.0.0",
        action="open_investigation_ticket", target="INC-F", tier=1, decision_allow=True, nonces=["n3"],
        inject_failure_stage="during_apply",
    )
    assert (not ex4) and st4 == "RECOVERY_REQUIRED"
    assert len(ledger.virtual_state["executed_actions"]) == 1
    ledger.close()


def test_stage5_v2_virtual_store_mutation_and_hash_chain(tmp_path) -> None:
    kp = generate_keypair("snap-k1")
    good_p = {"pump_status": {"PU1": 1}, "tank_levels_m": {"T1": 3.0}}
    good_t = {"twin_config_hash": "v1", "estimated_pump_status": {"PU1": 1}, "estimated_tank_levels_m": {"T1": 3.0}}
    bad_t = {"twin_config_hash": "bad", "estimated_pump_status": {"PU1": 0}, "estimated_tank_levels_m": {"T1": 9.0}}
    store = VirtualStateStore(good_p, bad_t)
    audit = HashChainedAuditLog()
    sroot = tmp_path / "snaps"
    mdir = tmp_path / "mans"
    _, man_p = create_signed_snapshot(sroot, mdir, kp, snapshot_id="S1", version=1, env_id="SIM", plant=good_p, twin=good_t)

    # Fault during apply MUST roll back VirtualStateStore!
    r_fail = restore_signed_snapshot_atomic(
        store=store, snap_root=sroot, manifest_path=man_p, trusted_pub_b64=kp.public_key_b64,
        expected_snapshot_id="S1", expected_version=1, audit=audit, inject_fault="during_apply",
    )
    assert r_fail["status"] == "ROLLED_BACK"
    assert store.twin["twin_config_hash"] == "bad"

    # Clean restore MUST actually mutate VirtualStateStore!
    r_ok = restore_signed_snapshot_atomic(
        store=store, snap_root=sroot, manifest_path=man_p, trusted_pub_b64=kp.public_key_b64,
        expected_snapshot_id="S1", expected_version=1, audit=audit,
    )
    assert r_ok["status"] == "RESTORED" and r_ok["state_mutated"] is True
    assert store.twin["twin_config_hash"] == "v1"

    ok, _ = HashChainedAuditLog.verify_chain(audit.records)
    assert ok is True
    tampered = copy.deepcopy(audit.records)
    tampered[0]["event_type"] = "FORGED"
    ok2, _ = HashChainedAuditLog.verify_chain(tampered)
    assert ok2 is False
