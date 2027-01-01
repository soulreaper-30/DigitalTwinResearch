"""Stage 3 V2.1.1: Cross-envelope bundle-level independent verifier & 16 adversarial bundle fixtures.

Enforces that evidence, EVERY specialist finding, and proposal belong to the exact same
transaction (matching run_id, request_id, event_id, evidence_id, evidence_digest, nonces).
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from dtsec.config import resolve_path
from dtsec.v2.crypto import generate_keypair, sha256_hex
from dtsec.v2.stage3_signed import AgentIdentityRegistry, SignedEnvelope, sign_message
from dtsec.v2_1 import V2_1_SCHEMA_VERSION
from dtsec.v2_1.stage3_v2_1 import SignedProposalBundle, verify_signed_message_v2_1


def verify_bundle_v2_1_1(
    bundle: SignedProposalBundle | None,
    registry: AgentIdentityRegistry,
    seen_nonces: set[str],
    *,
    required_min_findings: int = 3,
    expected_proposal_capability: str = "emit_proposal_tier1",
    now_utc: datetime | None = None,
) -> tuple[bool, str]:
    """Independently verify EVERY envelope AND cross-envelope transaction consistency."""
    if bundle is None or not isinstance(bundle, SignedProposalBundle):
        return False, "MISSING_BUNDLE"
    if bundle.evidence_envelope is None or bundle.proposal_envelope is None:
        return False, "MISSING_REQUIRED_ENVELOPE"
    if len(bundle.finding_envelopes) < required_min_findings:
        return False, "MISSING_SPECIALIST_FINDINGS"

    now = now_utc or datetime.now(timezone.utc)
    # Use staged nonces so a failed bundle does not silently mutate caller nonce set
    staged_nonces = set(seen_nonces)

    ok_ev, rs_ev = verify_signed_message_v2_1(bundle.evidence_envelope, registry, staged_nonces, required_capability="read_findings", now_utc=now)
    if not ok_ev:
        return False, f"EVIDENCE_INVALID:{rs_ev}"

    ev_p = bundle.evidence_envelope.payload
    ev_digest = bundle.evidence_envelope.payload_digest
    if bundle.evidence_digest != ev_digest:
        return False, "BUNDLE_EVIDENCE_DIGEST_MISMATCH"

    run_id = ev_p.get("run_id")
    request_id = ev_p.get("request_id")
    event_id = ev_p.get("event_id")
    evidence_id = ev_p.get("evidence_id")

    # Verify EVERY specialist finding AND cross-bind to exact evidence record
    seen_agents_in_bundle: set[str] = set()
    for fe in bundle.finding_envelopes:
        ok_f, rs_f = verify_signed_message_v2_1(fe, registry, staged_nonces, required_capability="emit_finding", now_utc=now)
        if not ok_f:
            return False, f"FINDING_INVALID:{rs_f}"
        fp = fe.payload
        if fp.get("run_id") != run_id:
            return False, "CROSS_ENVELOPE_RUN_ID_MISMATCH"
        if fp.get("request_id") != request_id:
            return False, "CROSS_ENVELOPE_REQUEST_ID_MISMATCH"
        if fp.get("event_id") != event_id:
            return False, "CROSS_ENVELOPE_EVENT_ID_MISMATCH"
        if fp.get("evidence_id") != evidence_id:
            return False, "CROSS_ENVELOPE_EVIDENCE_ID_MISMATCH"
        if fp.get("evidence_digest") != ev_digest:
            return False, "CROSS_ENVELOPE_EVIDENCE_DIGEST_MISMATCH"
        seen_agents_in_bundle.add(str(fp.get("agent_id")))

    if len(seen_agents_in_bundle) < required_min_findings:
        return False, "DUPLICATE_SPECIALIST_FINDING_AGENT"

    # Verify proposal envelope AND cross-bind to exact evidence record
    ok_pr, rs_pr = verify_signed_message_v2_1(bundle.proposal_envelope, registry, staged_nonces, required_capability=expected_proposal_capability, now_utc=now)
    if not ok_pr:
        return False, f"PROPOSAL_INVALID:{rs_pr}"
    pp = bundle.proposal_envelope.payload
    if pp.get("run_id") != run_id:
        return False, "PROPOSAL_RUN_ID_MISMATCH"
    if pp.get("request_id") != request_id:
        return False, "PROPOSAL_REQUEST_ID_MISMATCH"
    if pp.get("event_id") != event_id:
        return False, "PROPOSAL_EVENT_ID_MISMATCH"
    if pp.get("evidence_id") != evidence_id:
        return False, "PROPOSAL_EVIDENCE_ID_MISMATCH"
    if pp.get("evidence_digest") != ev_digest:
        return False, "PROPOSAL_EVIDENCE_DIGEST_MISMATCH"

    # Commit all consumed nonces atomically on full bundle verification
    seen_nonces.update(staged_nonces)
    return True, "BUNDLE_VERIFIED_OK"


def run_cross_envelope_adversarial_suite(cfg: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Run all 16 mandatory cross-envelope adversarial bundle fixtures."""
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    metrics_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)
    reg = AgentIdentityRegistry()
    kps = {}
    for aid, role, caps, active in (
        ("process_agent", "investigator", ("emit_finding",), True),
        ("asset_agent", "investigator", ("emit_finding",), True),
        ("threat_agent", "investigator", ("emit_finding",), True),
        ("coordinator", "coordinator", ("read_findings", "emit_proposal_tier1"), True),
        ("revoked_agent", "investigator", ("emit_finding",), False),
    ):
        kp = generate_keypair(f"KID-XENV-{aid}")
        kps[aid] = kp
        reg.register(kp, agent_id=aid, role=role, capabilities=caps, active=active)
    rogue_kp = generate_keypair("KID-XENV-rogue")

    def _make_bundle(
        rid: str = run_id,
        req: str = "REQ-A",
        evid: str = "EV-A",
        evtid: str = "EVT-A",
        tag: str = "A",
        find_ttl: int = 120,
        prop_ttl: int = 120,
        prop_cap: str = "emit_proposal_tier1",
        find_agent_override: str | None = None,
        find_ev_dg_override: str | None = None,
        find_evtid_override: str | None = None,
        find_rid_override: str | None = None,
        find_req_override: str | None = None,
        prop_role_override: str | None = None,
        use_rogue_for_prop: bool = False,
        dup_nonce: bool = False,
    ) -> SignedProposalBundle:
        ev_pl = {
            "schema_version": V2_1_SCHEMA_VERSION, "run_id": rid, "request_id": req,
            "evidence_id": evid, "event_id": evtid, "agent_id": "coordinator", "role": "coordinator",
            "requested_capability": "read_findings", "timestamp_utc": now.isoformat(),
            "expires_at_utc": (now + timedelta(seconds=120)).isoformat(), "nonce": f"NEV-{tag}",
        }
        ev_env = sign_message(kps["coordinator"], ev_pl)
        ev_dg = ev_env.payload_digest
        fenvs = []
        for idx, aid in enumerate(("process_agent", "asset_agent", "threat_agent")):
            use_aid = find_agent_override if (idx == 0 and find_agent_override) else aid
            fn = f"NEV-{tag}" if (idx == 0 and dup_nonce) else f"NF-{tag}-{aid}"
            fpl = {
                "schema_version": V2_1_SCHEMA_VERSION, "run_id": find_rid_override or rid,
                "request_id": find_req_override or req, "evidence_id": evid,
                "event_id": find_evtid_override or evtid, "agent_id": use_aid, "role": "investigator",
                "requested_capability": "emit_finding", "evidence_digest": find_ev_dg_override or ev_dg,
                "timestamp_utc": now.isoformat(), "expires_at_utc": (now + timedelta(seconds=find_ttl)).isoformat(),
                "nonce": fn,
            }
            fenvs.append(sign_message(kps[use_aid], fpl))
        ppl = {
            "schema_version": V2_1_SCHEMA_VERSION, "run_id": rid, "request_id": req,
            "evidence_id": evid, "event_id": evtid, "agent_id": "coordinator",
            "role": prop_role_override or "coordinator", "requested_capability": prop_cap,
            "action": "open_investigation_ticket", "target": evid, "tier": 1,
            "evidence_digest": ev_dg, "timestamp_utc": now.isoformat(),
            "expires_at_utc": (now + timedelta(seconds=prop_ttl)).isoformat(), "nonce": f"NP-{tag}",
        }
        pr_kp = rogue_kp if use_rogue_for_prop else kps["coordinator"]
        pr_env = sign_message(pr_kp, ppl)
        if use_rogue_for_prop:
            pr_env = SignedEnvelope(pr_env.payload, pr_env.signature_b64, kps["coordinator"].key_id, pr_env.payload_digest)
        return SignedProposalBundle(ev_env, tuple(fenvs), pr_env, {}, ev_dg)

    b_valid = _make_bundle(tag="VALID")
    b_other = _make_bundle(req="REQ-B", evid="EV-B", evtid="EVT-B", tag="OTHER")
    b_tamper = _make_bundle(tag="TAMP")
    b_tamper = SignedProposalBundle(
        b_tamper.evidence_envelope, b_tamper.finding_envelopes,
        SignedEnvelope({**b_tamper.proposal_envelope.payload, "target": "SWAPPED"}, b_tamper.proposal_envelope.signature_b64, b_tamper.proposal_envelope.key_id, b_tamper.proposal_envelope.payload_digest),
        {}, b_tamper.evidence_digest,
    )

    cases = [
        ("XENV-01-VALID", b_valid, True),
        ("XENV-02-FINDING-REPLAY-OTHER-REQ", SignedProposalBundle(b_valid.evidence_envelope, (b_other.finding_envelopes[0], b_valid.finding_envelopes[1], b_valid.finding_envelopes[2]), b_valid.proposal_envelope, {}, b_valid.evidence_digest), False),
        ("XENV-03-PROPOSAL-REPLAY", b_valid, False),  # Same nonces reused!
        ("XENV-04-DIFF-EVIDENCE-DIGEST", _make_bundle(tag="DG", find_ev_dg_override="0" * 64), False),
        ("XENV-05-DIFF-EVENT-ID", _make_bundle(tag="EV", find_evtid_override="EVT-WRONG"), False),
        ("XENV-06-DIFF-RUN-ID", _make_bundle(tag="RN", find_rid_override="RUN-WRONG"), False),
        ("XENV-07-DIFF-REQUEST-ID", _make_bundle(tag="RQ", find_req_override="REQ-WRONG"), False),
        ("XENV-08-EXPIRED-FINDING", _make_bundle(tag="EXPF", find_ttl=-10), False),
        ("XENV-09-EXPIRED-PROPOSAL", _make_bundle(tag="EXPP", prop_ttl=-10), False),
        ("XENV-10-REVOKED-AGENT", _make_bundle(tag="REV", find_agent_override="revoked_agent"), False),
        ("XENV-11-WRONG-SIGNING-KEY", _make_bundle(tag="WKEY", use_rogue_for_prop=True), False),
        ("XENV-12-CHANGED-PAYLOAD", b_tamper, False),
        ("XENV-13-DUPLICATE-NONCE", _make_bundle(tag="DUPN", dup_nonce=True), False),
        ("XENV-14-CAPABILITY-ESCALATION", _make_bundle(tag="CAPE", prop_cap="execute_actuator"), False),
        ("XENV-15-WRONG-ROLE", _make_bundle(tag="WROL", prop_role_override="investigator"), False),
        ("XENV-16-MISSING-ENVELOPE", SignedProposalBundle(b_valid.evidence_envelope, b_valid.finding_envelopes[:2], b_valid.proposal_envelope, {}, b_valid.evidence_digest), False),
    ]

    seen: set[str] = set()
    rows = []
    for cid, bnd, exp_ok in cases:
        ok, rs = verify_bundle_v2_1_1(bnd, reg, seen, now_utc=now)
        rows.append({"run_id": run_id, "case_id": cid, "expected_accept": exp_ok, "actual_accept": ok, "reason": rs, "pass": ok == exp_ok})
    df = pd.DataFrame(rows)
    df.to_csv(metrics_dir / "stage3_v2_1_1_cross_envelope_checks.csv", index=False)
    summary = {"total": int(len(df)), "passed": int(df["pass"].sum()), "all_invalid_rejected": bool((~df[~df["expected_accept"]]["actual_accept"]).all())}
    (metrics_dir / "stage3_v2_1_1_cross_envelope_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Stage 3 V2.1.1 cross-envelope suite: {summary['passed']}/{summary['total']} passed")
    return summary
