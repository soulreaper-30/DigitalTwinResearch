package dtsec.authz_v2_1_1

import rego.v1

policy_version := "2.1.1"

default allow := false

permitted_agents := {
    "process_agent": "investigator",
    "asset_agent": "investigator",
    "threat_agent": "investigator",
    "coordinator": "coordinator",
}

allowed_actions := {
    "open_investigation_ticket": {"tier": 1, "roles_required": []},
    "tag_alert_for_review": {"tier": 1, "roles_required": []},
    "isolate_simulated_gateway": {"tier": 2, "roles_required": ["ot_operator"]},
    "request_simulated_setpoint_change": {"tier": 3, "roles_required": ["ot_operator", "safety_engineer"]},
    "restore_trusted_snapshot": {"tier": 4, "roles_required": ["ot_operator", "system_owner"]},
}

# Independently recompute canonical SHA-256 authorization digest inside OPA!
# Matches Python dtsec.v2_1_1.canonical_auth.build_canonical_auth_payload byte-for-byte
# via json.marshal (verified on nested objects, arrays, booleans, null, non-ASCII).
canonical_auth_payload := {
    "schema_version": object.get(input, "schema_version", null),
    "request_id": object.get(input, "request_id", null),
    "run_id": object.get(input, "run_id", null),
    "policy_version": object.get(input, "policy_version", null),
    "agent": object.get(input, "agent", null),
    "proposal": object.get(input, "proposal", null),
    "evidence": object.get(input, "evidence", null),
    "approvals": object.get(input, "approvals", null),
    "recovery": object.get(input, "recovery", null),
    "simulation": object.get(input, "simulation", null),
    "nonce": object.get(input, "nonce", null),
    "environment": object.get(input, "environment", null),
}

computed_request_digest := crypto.sha256(json.marshal(canonical_auth_payload))

valid_digest if {
    is_string(input.request_digest)
    count(input.request_digest) == 64
    input.request_digest == computed_request_digest
}

valid_policy_version if {
    input.policy_version == policy_version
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
    input.agent.registry_active == true
    is_string(input.agent.requested_capability)
    count(trim_space(input.agent.requested_capability)) > 0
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
    is_string(input.evidence.evidence_id)
    count(trim_space(input.evidence.evidence_id)) > 0
    is_string(input.evidence.evidence_digest)
    count(input.evidence.evidence_digest) == 64
    input.evidence.integrity_valid == true
    input.evidence.signature_verified == true
    input.evidence.fresh == true
    input.evidence.quality_valid == true
}

valid_recovery if {
    not input.proposal.tier == 4
}

valid_recovery if {
    input.proposal.tier == 4
    is_object(input.recovery)
    is_string(input.recovery.snapshot_id)
    count(trim_space(input.recovery.snapshot_id)) > 0
    is_string(input.recovery.snapshot_digest)
    count(input.recovery.snapshot_digest) == 64
    input.recovery.snapshot_verified == true
    input.recovery.dual_state_consistent == true
}

valid_approvals if {
    valid_action
    spec := allowed_actions[input.proposal.action]
    count(spec.roles_required) == 0
}

valid_approvals if {
    valid_action
    spec := allowed_actions[input.proposal.action]
    count(spec.roles_required) > 0
    is_object(input.approvals)
    all_roles_approved(spec.roles_required)
    distinct_approvers(spec.roles_required)
}

all_roles_approved(roles) if {
    every r in roles {
        input.approvals[r].verified == true
        input.approvals[r].role == r
        is_string(input.approvals[r].approver_id)
        count(trim_space(input.approvals[r].approver_id)) > 0
        is_string(input.approvals[r].approval_digest)
        count(input.approvals[r].approval_digest) == 64
        is_string(input.approvals[r].expires_at_utc)
    }
}

distinct_approvers(roles) if {
    ids := {input.approvals[r].approver_id | some r in roles}
    count(ids) == count(roles)
}

valid_safety if {
    is_object(input.simulation)
    input.simulation.constraints_satisfied == true
    input.simulation.safety_envelope_status == "ALLOW"
}

allow if {
    valid_request_id
    valid_policy_version
    valid_digest
    valid_environment
    valid_agent
    valid_action
    valid_evidence
    valid_recovery
    valid_approvals
    valid_safety
}

reasons contains "INVALID_OR_MISSING_REQUEST_ID" if { not valid_request_id }
reasons contains "POLICY_VERSION_MISMATCH" if { not valid_policy_version }
reasons contains "CANONICAL_DIGEST_MISMATCH" if { not valid_digest }
reasons contains "NON_SIMULATION_ENVIRONMENT" if { not valid_environment }
reasons contains "INVALID_OR_INACTIVE_AGENT" if { not valid_agent }
reasons contains "DISALLOWED_ACTION_OR_TIER_MISMATCH" if { not valid_action }
reasons contains "INVALID_UNSIGNED_OR_STALE_EVIDENCE" if { not valid_evidence }
reasons contains "MISSING_OR_INVALID_RECOVERY_EVIDENCE" if { not valid_recovery }
reasons contains "MISSING_OR_NON_DISTINCT_APPROVAL" if {
    valid_action
    not valid_approvals
}
reasons contains "SAFETY_ENVELOPE_OR_CONSTRAINT_VIOLATION" if { not valid_safety }

reason_code := "ALLOW_POLICY_V2_1_1_SATISFIED" if {
    allow
} else := sort(reasons)[0] if {
    count(reasons) > 0
} else := "DENY_DEFAULT"

decision := {
    "allow": allow,
    "reason_code": reason_code,
    "reasons": sort(reasons),
    "policy_version": policy_version,
    "bound_request_id": object.get(input, "request_id", ""),
    "bound_request_digest": computed_request_digest,
    "bound_action": object.get(object.get(input, "proposal", {}), "action", ""),
    "bound_target": object.get(object.get(input, "proposal", {}), "target", ""),
    "bound_tier": object.get(object.get(input, "proposal", {}), "tier", -1),
}
