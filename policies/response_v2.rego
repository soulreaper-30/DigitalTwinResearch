package dtsec.authz_v2

import rego.v1

policy_version := "2.0.0"

default allow := false

# Permitted deterministic agent identities and roles (offline simulation only)
permitted_agents := {
    "process_agent": "investigator",
    "asset_agent": "investigator",
    "threat_agent": "investigator",
    "coordinator": "coordinator",
}

# Canonical V2 tier allocation (reconciled with Chapter Section 6.4):
#   Tier 0: Read-only investigation (no execution)
#   Tier 1: Reversible administrative actions (signed provenance required, no human approval)
#   Tier 2: Simulated gateway isolation (OT Operator)
#   Tier 3: Simulated setpoint/physical intervention proposal (OT Operator + Functional Safety Engineer, distinct IDs)
#   Tier 4: Recovery/restoration (OT Operator + System Owner, distinct IDs, + valid recovery evidence & dual-state check)
allowed_actions := {
    "open_investigation_ticket": {"tier": 1, "roles_required": []},
    "tag_alert_for_review": {"tier": 1, "roles_required": []},
    "isolate_simulated_gateway": {"tier": 2, "roles_required": ["ot_operator"]},
    "request_simulated_setpoint_change": {"tier": 3, "roles_required": ["ot_operator", "safety_engineer"]},
    "restore_trusted_snapshot": {"tier": 4, "roles_required": ["ot_operator", "system_owner"]},
}

valid_environment if {
    input.environment == "SIMULATION_ONLY"
}

valid_request_id if {
    is_string(input.request_id)
    count(trim_space(input.request_id)) > 0
}

valid_request_digest if {
    is_string(input.request_digest)
    count(input.request_digest) == 64
}

valid_agent if {
    is_object(input.agent)
    is_string(input.agent.id)
    is_string(input.agent.role)
    permitted_agents[input.agent.id] == input.agent.role
    input.agent.registry_active == true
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
    input.evidence.signature_verified == true
    input.evidence.fresh == true
    input.evidence.quality_valid == true
    is_string(input.evidence.evidence_digest)
    count(input.evidence.evidence_digest) == 64
}

valid_recovery_evidence if {
    not input.proposal.tier == 4
}

valid_recovery_evidence if {
    input.proposal.tier == 4
    is_object(input.recovery)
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
        is_string(input.approvals[r].approver_id)
        count(trim_space(input.approvals[r].approver_id)) > 0
        input.approvals[r].role == r
    }
}

distinct_approvers(roles) if {
    ids := {input.approvals[r].approver_id | some r in roles}
    count(ids) == count(roles)
}

valid_safety_envelope if {
    is_object(input.simulation)
    input.simulation.constraints_satisfied == true
    input.simulation.safety_envelope_status == "ALLOW"
}

allow if {
    valid_request_id
    valid_request_digest
    valid_environment
    valid_agent
    valid_action
    valid_evidence
    valid_recovery_evidence
    valid_approvals
    valid_safety_envelope
}

reasons contains "INVALID_OR_MISSING_REQUEST_ID" if { not valid_request_id }
reasons contains "MISSING_OR_INVALID_REQUEST_DIGEST" if { not valid_request_digest }
reasons contains "NON_SIMULATION_ENVIRONMENT" if { not valid_environment }
reasons contains "INVALID_OR_INACTIVE_AGENT" if { not valid_agent }
reasons contains "DISALLOWED_ACTION_OR_TIER_MISMATCH" if { not valid_action }
reasons contains "INVALID_UNSIGNED_OR_STALE_EVIDENCE" if { not valid_evidence }
reasons contains "MISSING_OR_INVALID_RECOVERY_EVIDENCE" if { not valid_recovery_evidence }
reasons contains "MISSING_OR_NON_DISTINCT_APPROVAL" if {
    valid_action
    not valid_approvals
}
reasons contains "SAFETY_ENVELOPE_OR_CONSTRAINT_VIOLATION" if { not valid_safety_envelope }

reason_code := "ALLOW_POLICY_V2_SATISFIED" if {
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
    "bound_request_digest": object.get(input, "request_digest", ""),
}
