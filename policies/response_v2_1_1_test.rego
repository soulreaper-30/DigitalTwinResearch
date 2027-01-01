package dtsec.authz_v2_1_1_test

import rego.v1

import data.dtsec.authz_v2_1_1

base_body := {
    "schema_version": "2.1.1",
    "request_id": "V211-REQ-001",
    "run_id": "RUN-TEST",
    "policy_version": "2.1.1",
    "agent": {"id": "coordinator", "role": "coordinator", "registry_active": true, "requested_capability": "emit_proposal_sim"},
    "proposal": {"action": "isolate_simulated_gateway", "target": "GW-01", "tier": 2},
    "evidence": {"evidence_id": "EV-1", "evidence_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "integrity_valid": true, "signature_verified": true, "fresh": true, "quality_valid": true},
    "approvals": {"ot_operator": {"verified": true, "approver_id": "op_alice", "role": "ot_operator", "approval_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "expires_at_utc": "2030-01-01T00:00:00+00:00"}},
    "recovery": null,
    "simulation": {"constraints_satisfied": true, "safety_envelope_status": "ALLOW"},
    "nonce": "NONCE-001",
    "environment": "SIMULATION_ONLY",
}

with_valid_digest(obj) := object.union(obj, {"request_digest": crypto.sha256(json.marshal(obj))})

test_v211_allow_when_digest_matches_independently if {
    req := with_valid_digest(base_body)
    authz_v2_1_1.allow with input as req
    dec := authz_v2_1_1.decision with input as req
    dec.bound_request_digest == req.request_digest
    dec.bound_action == "isolate_simulated_gateway"
    dec.bound_target == "GW-01"
    dec.bound_tier == 2
}

test_v211_deny_target_swap_retaining_old_digest if {
    orig := with_valid_digest(base_body)
    swapped := json.patch(orig, [{"op": "replace", "path": "/proposal/target", "value": "GW-99"}])
    not authz_v2_1_1.allow with input as swapped
    rs := authz_v2_1_1.reasons with input as swapped
    "CANONICAL_DIGEST_MISMATCH" in rs
}

test_v211_deny_action_swap_retaining_old_digest if {
    orig := with_valid_digest(base_body)
    swapped := json.patch(orig, [{"op": "replace", "path": "/proposal/action", "value": "open_investigation_ticket"}])
    not authz_v2_1_1.allow with input as swapped
    rs := authz_v2_1_1.reasons with input as swapped
    "CANONICAL_DIGEST_MISMATCH" in rs
}

test_v211_deny_missing_digest if {
    not authz_v2_1_1.allow with input as base_body
    rs := authz_v2_1_1.reasons with input as base_body
    "CANONICAL_DIGEST_MISMATCH" in rs
}

test_v211_allow_valid_tier4_recovery if {
    b4 := json.patch(base_body, [
        {"op": "replace", "path": "/proposal", "value": {"action": "restore_trusted_snapshot", "target": "SNAP-1", "tier": 4}},
        {"op": "replace", "path": "/approvals", "value": {
            "ot_operator": {"verified": true, "approver_id": "op_alice", "role": "ot_operator", "approval_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "expires_at_utc": "2030-01-01T00:00:00+00:00"},
            "system_owner": {"verified": true, "approver_id": "own_carol", "role": "system_owner", "approval_digest": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "expires_at_utc": "2030-01-01T00:00:00+00:00"},
        }},
        {"op": "replace", "path": "/recovery", "value": {"snapshot_id": "SNAP-1", "snapshot_digest": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "snapshot_verified": true, "dual_state_consistent": true}},
    ])
    req := with_valid_digest(b4)
    authz_v2_1_1.allow with input as req
}

test_v211_deny_tier4_same_approver_both_roles if {
    b4 := json.patch(base_body, [
        {"op": "replace", "path": "/proposal", "value": {"action": "restore_trusted_snapshot", "target": "SNAP-1", "tier": 4}},
        {"op": "replace", "path": "/approvals", "value": {
            "ot_operator": {"verified": true, "approver_id": "op_alice", "role": "ot_operator", "approval_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "expires_at_utc": "2030-01-01T00:00:00+00:00"},
            "system_owner": {"verified": true, "approver_id": "op_alice", "role": "system_owner", "approval_digest": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "expires_at_utc": "2030-01-01T00:00:00+00:00"},
        }},
        {"op": "replace", "path": "/recovery", "value": {"snapshot_id": "SNAP-1", "snapshot_digest": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "snapshot_verified": true, "dual_state_consistent": true}},
    ])
    req := with_valid_digest(b4)
    not authz_v2_1_1.allow with input as req
}
