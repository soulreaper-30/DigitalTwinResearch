"""Comprehensive unit & integration hardening tests for Experiment V2.1.1."""

from __future__ import annotations

import copy
import json
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np
import requests

from dtsec.stage4.opa_adapter import resolve_opa_binary
from dtsec.v2.crypto import generate_keypair, sha256_hex
from dtsec.v2.stage3_signed import AgentIdentityRegistry, SignedEnvelope, sign_message
from dtsec.v2_1 import V2_1_SCHEMA_VERSION
from dtsec.v2_1.stage3_v2_1 import SignedProposalBundle
from dtsec.v2_1_1 import V2_1_1_SCHEMA_VERSION
from dtsec.v2_1_1.canonical_auth import (
    attach_canonical_digest,
    build_canonical_auth_payload,
    eval_opa_cli_strict,
    eval_opa_http_strict,
    verify_opa_response_binding,
)
from dtsec.v2_1_1.recovery_worker import ensure_schema
from dtsec.v2_1_1.stage3_v2_1_1 import verify_bundle_v2_1_1
from dtsec.v2_1_1.stage4_to_5_and_bench import _verify_durable_audit_rows


def _opa_and_policy() -> tuple[str, str]:
    root = Path(__file__).resolve().parents[2]
    opa_bin = str(resolve_opa_binary("tools/opa.exe", project_root=root))
    pol = str(root / "policies" / "response_v2_1_1.rego")
    return opa_bin, pol


def test_python_and_opa_canonical_sha256_parity_unicode_nested() -> None:
    opa_bin, _ = _opa_and_policy()
    sample = {
        "schema_version": "2.1.1",
        "request_id": "PARITY-αβγ",
        "run_id": "RUN-café",
        "nested": {"b": True, "n": None, "arr": [1, "two", {"z": False, "a": "µm"}]},
    }
    py_digest = sha256_hex(sample)
    proc = subprocess.run(
        [opa_bin, "eval", "--format", "raw", "--stdin-input", "crypto.sha256(json.marshal(input))"],
        input=json.dumps(sample, ensure_ascii=False),
        capture_output=True, text=True, encoding="utf-8", check=True,
    )
    assert proc.stdout.strip() == py_digest


def test_opa_v2_1_1_rejects_field_substitution_retaining_old_digest() -> None:
    opa_bin, pol = _opa_and_policy()
    base = build_canonical_auth_payload(
        schema_version=V2_1_1_SCHEMA_VERSION,
        request_id="SUB-T-1", run_id="RUN-T", policy_version="2.1.1",
        agent={"id": "coordinator", "role": "coordinator", "registry_active": True, "requested_capability": "emit_proposal_sim"},
        proposal={"action": "isolate_simulated_gateway", "target": "GW-01", "tier": 2},
        evidence={"evidence_id": "EV-1", "evidence_digest": "a" * 64, "integrity_valid": True, "signature_verified": True, "fresh": True, "quality_valid": True},
        approvals={"ot_operator": {"verified": True, "approver_id": "op_alice", "role": "ot_operator", "approval_digest": "b" * 64, "expires_at_utc": "2030-01-01T00:00:00+00:00"}},
        recovery=None,
        simulation={"constraints_satisfied": True, "safety_envelope_status": "ALLOW"},
        nonce="N-1", environment="SIMULATION_ONLY",
    )
    valid = attach_canonical_digest(base)
    dec_ok = eval_opa_cli_strict(opa_bin, pol, valid)
    assert dec_ok.allow is True and dec_ok.bound_request_digest == valid["request_digest"]

    # Mutate target while keeping OLD request_digest
    swapped = copy.deepcopy(valid)
    swapped["proposal"]["target"] = "GW-EVIL"
    dec_bad = eval_opa_cli_strict(opa_bin, pol, swapped)
    assert dec_bad.allow is False
    assert dec_bad.reason_code == "OPA_BOUND_DIGEST_MISMATCH"
    assert "CANONICAL_DIGEST_MISMATCH" in dec_bad.raw_output.get("reasons", [])

    # Mutate policy version while keeping OLD request_digest
    ver_swap = copy.deepcopy(valid)
    ver_swap["policy_version"] = "1.0.0"
    dec_ver = eval_opa_cli_strict(opa_bin, pol, ver_swap)
    assert dec_ver.allow is False


def test_strict_opa_response_binding_all_mismatch_modes() -> None:
    good = {
        "allow": True, "reason_code": "ALLOW", "reasons": [], "policy_version": "2.1.1",
        "bound_request_id": "R1", "bound_request_digest": "a" * 64,
        "bound_action": "isolate_simulated_gateway", "bound_target": "GW-01", "bound_tier": 2,
    }
    assert verify_opa_response_binding(value=good, expected_req_id="R1", expected_digest="a" * 64, expected_policy_version="2.1.1", expected_action="isolate_simulated_gateway", expected_target="GW-01", expected_tier=2, latency_ms=1.0).allow is True

    # Missing field fails closed
    miss = {k: v for k, v in good.items() if k != "bound_tier"}
    assert verify_opa_response_binding(value=miss, expected_req_id="R1", expected_digest="a" * 64, expected_policy_version="2.1.1", expected_action="isolate_simulated_gateway", expected_target="GW-01", expected_tier=2, latency_ms=1.0).allow is False

    # Wrong request_id / digest / version / target fail closed
    for k, bad_v, exp_rs in (
        ("bound_request_id", "R-OTHER", "OPA_BOUND_REQUEST_ID_MISMATCH"),
        ("bound_request_digest", "f" * 64, "OPA_BOUND_DIGEST_MISMATCH"),
        ("policy_version", "2.0.0", "OPA_POLICY_VERSION_MISMATCH"),
        ("bound_target", "GW-99", "OPA_BOUND_PROPOSAL_MISMATCH"),
    ):
        mut = {**good, k: bad_v}
        dec = verify_opa_response_binding(value=mut, expected_req_id="R1", expected_digest="a" * 64, expected_policy_version="2.1.1", expected_action="isolate_simulated_gateway", expected_target="GW-01", expected_tier=2, latency_ms=1.0)
        assert dec.allow is False and dec.reason_code == exp_rs

    # HTTP timeout fails closed
    sess = MagicMock()
    sess.post.side_effect = requests.Timeout("boom")
    dec_to = eval_opa_http_strict(sess, "http://127.0.0.1:1/x", {"request_id": "R1", "request_digest": "a" * 64, "proposal": {"action": "a", "target": "t", "tier": 1}})
    assert dec_to.allow is False and dec_to.reason_code == "OPA_TIMEOUT_FAIL_CLOSED"


def test_cross_envelope_bundle_rejects_transferred_finding_and_staged_nonces() -> None:
    now = datetime.now(timezone.utc)
    reg = AgentIdentityRegistry()
    kps = {}
    for aid, role, caps in (
        ("process_agent", "investigator", ("emit_finding",)),
        ("asset_agent", "investigator", ("emit_finding",)),
        ("threat_agent", "investigator", ("emit_finding",)),
        ("coordinator", "coordinator", ("read_findings", "emit_proposal_tier1")),
    ):
        kp = generate_keypair(f"KID-T-{aid}")
        kps[aid] = kp
        reg.register(kp, agent_id=aid, role=role, capabilities=caps, active=True)

    def _mk(req: str, tag: str) -> SignedProposalBundle:
        ev = sign_message(kps["coordinator"], {
            "schema_version": V2_1_SCHEMA_VERSION, "run_id": "RUN-X", "request_id": req,
            "evidence_id": f"EV-{tag}", "event_id": f"EVT-{tag}", "agent_id": "coordinator", "role": "coordinator",
            "requested_capability": "read_findings", "timestamp_utc": now.isoformat(),
            "expires_at_utc": (now + timedelta(seconds=60)).isoformat(), "nonce": f"NEV-{tag}",
        })
        fs = tuple(
            sign_message(kps[aid], {
                "schema_version": V2_1_SCHEMA_VERSION, "run_id": "RUN-X", "request_id": req,
                "evidence_id": f"EV-{tag}", "event_id": f"EVT-{tag}", "agent_id": aid, "role": "investigator",
                "requested_capability": "emit_finding", "evidence_digest": ev.payload_digest,
                "timestamp_utc": now.isoformat(), "expires_at_utc": (now + timedelta(seconds=60)).isoformat(), "nonce": f"NF-{tag}-{aid}",
            })
            for aid in ("process_agent", "asset_agent", "threat_agent")
        )
        pr = sign_message(kps["coordinator"], {
            "schema_version": V2_1_SCHEMA_VERSION, "run_id": "RUN-X", "request_id": req,
            "evidence_id": f"EV-{tag}", "event_id": f"EVT-{tag}", "agent_id": "coordinator", "role": "coordinator",
            "requested_capability": "emit_proposal_tier1", "evidence_digest": ev.payload_digest,
            "timestamp_utc": now.isoformat(), "expires_at_utc": (now + timedelta(seconds=60)).isoformat(), "nonce": f"NP-{tag}",
        })
        return SignedProposalBundle(ev, fs, pr, {}, ev.payload_digest)

    b1 = _mk("REQ-1", "1")
    b2 = _mk("REQ-2", "2")
    mixed = SignedProposalBundle(b1.evidence_envelope, (b2.finding_envelopes[0], b1.finding_envelopes[1], b1.finding_envelopes[2]), b1.proposal_envelope, {}, b1.evidence_digest)
    seen: set[str] = set()
    ok_mix, rs_mix = verify_bundle_v2_1_1(mixed, reg, seen, now_utc=now)
    assert (not ok_mix) and "CROSS_ENVELOPE" in rs_mix
    # Failed bundle must NOT have polluted seen_nonces!
    assert len(seen) == 0
    ok_b1, rs_b1 = verify_bundle_v2_1_1(b1, reg, seen, now_utc=now)
    assert ok_b1 and rs_b1 == "BUNDLE_VERIFIED_OK"


def test_real_subprocess_crash_before_and_after_commit_and_durable_audit(tmp_path: Path) -> None:
    good_p = {"pump_status": {"PU1": 1}, "tank_levels_m": {"T1": 3.0}}
    good_t = {"twin_config_hash": "ok", "estimated_pump_status": {"PU1": 1}, "estimated_tank_levels_m": {"T1": 3.0}}
    bad_t = {"twin_config_hash": "corrupted", "estimated_pump_status": {"PU1": 0}, "estimated_tank_levels_m": {"T1": 9.9}}

    for inject, exp_commit in (("before_commit_crash", False), ("after_commit_crash", True)):
        db = tmp_path / f"{inject}.db"
        conn = sqlite3.connect(str(db), isolation_level=None)
        ensure_schema(conn)
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT OR REPLACE INTO state_kv VALUES ('plant', ?)", (json.dumps(good_p, sort_keys=True),))
        conn.execute("INSERT OR REPLACE INTO state_kv VALUES ('twin', ?)", (json.dumps(bad_t, sort_keys=True),))
        conn.execute("COMMIT")
        conn.close()

        job = {
            "mode": "recover", "db_path": str(db), "tx_id": f"TX-{inject}", "request_id": f"REQ-{inject}",
            "proposal_digest": "a" * 64, "auth_decision": "ALLOW", "snapshot_id": "SNAP-T",
            "snapshot_digest": "d" * 64, "policy_version": "2.1.1", "new_plant": good_p, "new_twin": good_t, "inject": inject,
        }
        p = subprocess.run([sys.executable, "-m", "dtsec.v2_1_1.recovery_worker"], input=json.dumps(job), capture_output=True, text=True, check=False)
        assert p.returncode == 137  # Actually terminated mid-flight via os._exit(137)!

        v = subprocess.run([sys.executable, "-m", "dtsec.v2_1_1.recovery_worker"], input=json.dumps({"mode": "verify", "db_path": str(db)}), capture_output=True, text=True, check=True)
        out = json.loads(v.stdout)
        if exp_commit:
            assert out["twin"] == good_t and len(out["audit_rows"]) == 1
            aud_ok, _ = _verify_durable_audit_rows(out["audit_rows"], expected_len=1, expected_tx_ids=[f"TX-{inject}"])
            assert aud_ok is True
        else:
            assert out["twin"] == bad_t and len(out["audit_rows"]) == 0 and len(out["tx_rows"]) == 0
