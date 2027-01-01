package dtsec.authz_test

import rego.v1

import data.dtsec.authz

base_tier2 := {
    "request_id": "REQ-TEST-001",
    "agent": {"id": "process_agent", "role": "investigator"},
    "proposal": {"action": "isolate_simulated_gateway", "target": "GW-01", "tier": 2},
    "evidence": {"integrity_valid": true, "fresh": true, "quality_valid": true},
    "approvals": {"ot_operator": true, "safety_engineer": false},
    "simulation": {"constraints_satisfied": true},
    "environment": "SIMULATION_ONLY",
}

test_default_deny_empty_input if {
    not authz.allow with input as {}
    res := authz.decision with input as {}
    res.allow == false
}

test_allow_valid_tier2_gateway_isolation if {
    authz.allow with input as base_tier2
    res := authz.decision with input as base_tier2
    res.reason_code == "ALLOW_POLICY_SATISFIED"
    res.policy_version == "1.0.0"
}

test_allow_tier1_without_human_approval if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal", "value": {"action": "open_investigation_ticket", "target": "INC-01", "tier": 1}},
        {"op": "replace", "path": "/approvals", "value": {"ot_operator": false, "safety_engineer": false}},
    ])
    authz.allow with input as req
}

test_deny_tier2_missing_ot_operator_approval if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/approvals/ot_operator", "value": false},
    ])
    not authz.allow with input as req
    rs := authz.reasons with input as req
    "MISSING_REQUIRED_APPROVAL" in rs
}

test_deny_tier3_missing_safety_engineer_approval if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal", "value": {"action": "request_simulated_setpoint_change", "target": "PU1", "tier": 3}},
        {"op": "replace", "path": "/approvals", "value": {"ot_operator": true, "safety_engineer": false}},
    ])
    not authz.allow with input as req
    rs := authz.reasons with input as req
    "MISSING_REQUIRED_APPROVAL" in rs
}

test_allow_tier3_with_two_person_approval_simulation_only if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal", "value": {"action": "request_simulated_setpoint_change", "target": "PU1", "tier": 3}},
        {"op": "replace", "path": "/approvals", "value": {"ot_operator": true, "safety_engineer": true}},
    ])
    authz.allow with input as req
}

test_deny_stale_evidence if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/evidence/fresh", "value": false},
    ])
    not authz.allow with input as req
    rs := authz.reasons with input as req
    "INVALID_OR_STALE_EVIDENCE" in rs
}

test_deny_invalid_integrity_evidence if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/evidence/integrity_valid", "value": false},
    ])
    not authz.allow with input as req
}

test_deny_unknown_action if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal", "value": {"action": "send_modbus_write", "target": "PLC-1", "tier": 3}},
    ])
    not authz.allow with input as req
    rs := authz.reasons with input as req
    "DISALLOWED_ACTION_OR_TIER_MISMATCH" in rs
}

test_deny_tier_mismatch if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/proposal/tier", "value": 1},
    ])
    not authz.allow with input as req
}

test_deny_unpermitted_agent if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/agent", "value": {"id": "rogue_agent", "role": "admin"}},
    ])
    not authz.allow with input as req
    rs := authz.reasons with input as req
    "INVALID_OR_UNPERMITTED_AGENT" in rs
}

test_deny_role_mismatch if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/agent/role", "value": "coordinator"},
    ])
    not authz.allow with input as req
}

test_deny_safety_constraint_violated if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/simulation/constraints_satisfied", "value": false},
    ])
    not authz.allow with input as req
    rs := authz.reasons with input as req
    "SIMULATION_SAFETY_CONSTRAINT_VIOLATED" in rs
}

test_deny_non_simulation_environment if {
    req := json.patch(base_tier2, [
        {"op": "replace", "path": "/environment", "value": "PRODUCTION_PLC"},
    ])
    not authz.allow with input as req
    rs := authz.reasons with input as req
    "NON_SIMULATION_ENVIRONMENT" in rs
}

test_deny_missing_fields if {
    req := object.remove(base_tier2, ["evidence"])
    not authz.allow with input as req
}
