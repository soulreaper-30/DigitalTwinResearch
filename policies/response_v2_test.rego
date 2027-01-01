package dtsec.authz_v2_test

import rego.v1

import data.dtsec.authz_v2

valid_digest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

base_tier2 := {
    "request_id": "V2-REQ-001",
    "request_digest": valid_digest,
    "agent": {"id": "coordinator", "role": "coordinator", "registry_active": true},
    "proposal": {"action": "isolate_simulated_gateway", "target": "GW-01", "tier": 2},
    "evidence": {
        "integrity_valid": true,
        "signature_verified": true,
        "fresh": true,
        "quality_valid": true,
        "evidence_digest": valid_digest,
    },
    "approvals": {
        "ot_operator": {"verified": true, "approver_id": "op_alice", "role": "ot_operator"},
    },
    "simulation": {"constraints_satisfied": true, "safety_envelope_status": "ALLOW"},
    "environment": "SIMULATION_ONLY",
}

test_v2_default_deny_empty if {
    not authz_v2.allow with input as {}
}

test_v2_allow_tier1_signed_no_human_approval if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal", "value": {"action": "open_investigation_ticket", "target": "INC-1", "tier": 1}},
        {"op": "replace", "path": "/approvals", "value": {}},
    ])
    authz_v2.allow with input as req
}

test_v2_deny_tier1_unsigned_evidence if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal", "value": {"action": "open_investigation_ticket", "target": "INC-1", "tier": 1}},
        {"op": "replace", "path": "/evidence/signature_verified", "value": false},
    ])
    not authz_v2.allow with input as req
}

test_v2_allow_tier2_ot_operator if {
    authz_v2.allow with input as base_tier2
}

test_v2_deny_tier3_same_approver_id_both_roles if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal", "value": {"action": "request_simulated_setpoint_change", "target": "PU1", "tier": 3}},
        {"op": "replace", "path": "/approvals", "value": {
            "ot_operator": {"verified": true, "approver_id": "op_alice", "role": "ot_operator"},
            "safety_engineer": {"verified": true, "approver_id": "op_alice", "role": "safety_engineer"},
        }},
    ])
    not authz_v2.allow with input as req
}

test_v2_allow_tier3_two_distinct_approvers if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal", "value": {"action": "request_simulated_setpoint_change", "target": "PU1", "tier": 3}},
        {"op": "replace", "path": "/approvals", "value": {
            "ot_operator": {"verified": true, "approver_id": "op_alice", "role": "ot_operator"},
            "safety_engineer": {"verified": true, "approver_id": "se_bob", "role": "safety_engineer"},
        }},
    ])
    authz_v2.allow with input as req
}

test_v2_deny_tier4_missing_system_owner if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal", "value": {"action": "restore_trusted_snapshot", "target": "SNAP-1", "tier": 4}},
        {"op": "add", "path": "/recovery", "value": {"snapshot_verified": true, "dual_state_consistent": true}},
    ])
    not authz_v2.allow with input as req
}

test_v2_allow_tier4_ot_and_system_owner_with_recovery_evidence if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal", "value": {"action": "restore_trusted_snapshot", "target": "SNAP-1", "tier": 4}},
        {"op": "replace", "path": "/approvals", "value": {
            "ot_operator": {"verified": true, "approver_id": "op_alice", "role": "ot_operator"},
            "system_owner": {"verified": true, "approver_id": "own_carol", "role": "system_owner"},
        }},
        {"op": "add", "path": "/recovery", "value": {"snapshot_verified": true, "dual_state_consistent": true}},
    ])
    authz_v2.allow with input as req
}

test_v2_deny_tier4_without_dual_state_check if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal", "value": {"action": "restore_trusted_snapshot", "target": "SNAP-1", "tier": 4}},
        {"op": "replace", "path": "/approvals", "value": {
            "ot_operator": {"verified": true, "approver_id": "op_alice", "role": "ot_operator"},
            "system_owner": {"verified": true, "approver_id": "own_carol", "role": "system_owner"},
        }},
        {"op": "add", "path": "/recovery", "value": {"snapshot_verified": true, "dual_state_consistent": false}},
    ])
    not authz_v2.allow with input as req
}

test_v2_deny_indeterminate_safety_envelope if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/simulation/safety_envelope_status", "value": "INDETERMINATE"},
    ])
    not authz_v2.allow with input as req
}

test_v2_deny_revoked_agent if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/agent/registry_active", "value": false},
    ])
    not authz_v2.allow with input as req
}

test_v2_deny_missing_request_digest if {
    req := object.remove(base_tier2, ["request_digest"])
    not authz_v2.allow with input as req
}
