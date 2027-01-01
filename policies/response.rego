package dtsec.authz

import rego.v1

policy_version := "1.0.0"

default allow := false

# Permitted deterministic agent identities and roles (offline simulation only)
permitted_agents := {
    "process_agent": "investigator",
    "asset_agent": "investigator",
    "threat_agent": "investigator",
    "coordinator": "coordinator",
}

# Allowlisted simulated actions mapped to required tier and approval requirements
allowed_actions := {
    "open_investigation_ticket": {"tier": 1, "ot_operator": false, "safety_engineer": false},
    "tag_alert_for_review": {"tier": 1, "ot_operator": false, "safety_engineer": false},
    "isolate_simulated_gateway": {"tier": 2, "ot_operator": true, "safety_engineer": false},
    "request_simulated_setpoint_change": {"tier": 3, "ot_operator": true, "safety_engineer": true},
    "restore_trusted_snapshot": {"tier": 4, "ot_operator": true, "safety_engineer": false},
}

valid_environment if {
    input.environment == "SIMULATION_ONLY"
}

valid_request_id if {
    is_string(input.request_id)
    count(trim_space(input.request_id)) > 0
}

valid_agent if {
    is_object(input.agent)
    is_string(input.agent.id)
    is_string(input.agent.role)
    permitted_agents[input.agent.id] == input.agent.role
}

valid_target if {
    is_string(input.proposal.target)
    count(trim_space(input.proposal.target)) > 0
}

valid_action if {
    is_object(input.proposal)
    is_string(input.proposal.action)
    spec := allowed_actions[input.proposal.action]
    is_number(input.proposal.tier)
    input.proposal.tier == spec.tier
    valid_target
}

valid_evidence if {
    is_object(input.evidence)
    input.evidence.integrity_valid == true
    input.evidence.fresh == true
    input.evidence.quality_valid == true
}

valid_approvals if {
    valid_action
    is_object(input.approvals)
    spec := allowed_actions[input.proposal.action]
    ot_ok(spec)
    se_ok(spec)
}

ot_ok(spec) if {
    spec.ot_operator == false
}

ot_ok(spec) if {
    spec.ot_operator == true
    input.approvals.ot_operator == true
}

se_ok(spec) if {
    spec.safety_engineer == false
}

se_ok(spec) if {
    spec.safety_engineer == true
    input.approvals.safety_engineer == true
}

valid_simulation_constraints if {
    is_object(input.simulation)
    input.simulation.constraints_satisfied == true
}

allow if {
    valid_request_id
    valid_environment
    valid_agent
    valid_action
    valid_evidence
    valid_approvals
    valid_simulation_constraints
}

# Explicit denial reasons for audit logs
reasons contains "INVALID_OR_MISSING_REQUEST_ID" if {
    not valid_request_id
}

reasons contains "NON_SIMULATION_ENVIRONMENT" if {
    not valid_environment
}

reasons contains "INVALID_OR_UNPERMITTED_AGENT" if {
    not valid_agent
}

reasons contains "DISALLOWED_ACTION_OR_TIER_MISMATCH" if {
    not valid_action
}

reasons contains "INVALID_OR_STALE_EVIDENCE" if {
    not valid_evidence
}

reasons contains "MISSING_REQUIRED_APPROVAL" if {
    valid_action
    not valid_approvals
}

reasons contains "SIMULATION_SAFETY_CONSTRAINT_VIOLATED" if {
    not valid_simulation_constraints
}

reason_code := "ALLOW_POLICY_SATISFIED" if {
    allow
} else := sort(reasons)[0] if {
    count(reasons) > 0
} else := "DENY_DEFAULT"

decision := {
    "allow": allow,
    "reason_code": reason_code,
    "reasons": sort(reasons),
    "policy_version": policy_version,
}
