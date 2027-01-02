"""V2.1.2 integration helpers for signed synthetic Tier-4 evidence."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from dtsec.v2.crypto import EphemeralKeyPair, generate_keypair
from dtsec.v2.stage3_signed import (
    AgentIdentityRegistry,
    SignedEnvelope,
    sign_message,
)
from dtsec.v2_1 import V2_1_SCHEMA_VERSION
from dtsec.v2_1.stage3_v2_1 import SignedProposalBundle
from dtsec.v2_1_1.stage3_v2_1_1 import verify_bundle_v2_1_1


@dataclass(frozen=True)
class SyntheticTier4Fixture:
    bundle: SignedProposalBundle
    registry: AgentIdentityRegistry
    agent_keys: dict[str, EphemeralKeyPair]
    approver_keys: dict[str, EphemeralKeyPair]


def build_synthetic_tier4_fixture(
    run_id: str,
    request_id: str,
    snapshot_id: str,
    ttl_seconds: int = 300,
) -> SyntheticTier4Fixture:
    """Create a fresh, independently verifiable synthetic Tier-4 bundle."""

    for name, value in (
        ("run_id", run_id),
        ("request_id", request_id),
        ("snapshot_id", snapshot_id),
    ):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string.")

    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise ValueError("ttl_seconds must be an integer.")

    if not 0 < ttl_seconds <= 600:
        raise ValueError("ttl_seconds must be between 1 and 600.")

    now = datetime.now(timezone.utc)
    expires = (now + timedelta(seconds=ttl_seconds)).isoformat()

    suffix = uuid.uuid4().hex[:12]
    event_id = f"EVENT-V212-{suffix}"
    evidence_id = f"EVIDENCE-V212-{suffix}"

    registry = AgentIdentityRegistry()
    agent_keys: dict[str, EphemeralKeyPair] = {}

    agent_specs = {
        "coordinator": (
            "coordinator",
            ("read_findings", "emit_proposal_sim"),
        ),
        "process_agent": (
            "investigator",
            ("emit_finding",),
        ),
        "asset_agent": (
            "investigator",
            ("emit_finding",),
        ),
        "threat_agent": (
            "investigator",
            ("emit_finding",),
        ),
    }

    for agent_id, (role, capabilities) in agent_specs.items():
        kp = generate_keypair(
            f"KID-V212-{agent_id}-{suffix}"
        )
        agent_keys[agent_id] = kp

        registry.register(
            kp,
            agent_id=agent_id,
            role=role,
            capabilities=capabilities,
            active=True,
        )

    coordinator = agent_keys["coordinator"]

    # 1. Signed evidence envelope.

    evidence_payload = {
        "schema_version": V2_1_SCHEMA_VERSION,
        "run_id": run_id,
        "request_id": request_id,
        "event_id": event_id,
        "evidence_id": evidence_id,
        "agent_id": "coordinator",
        "role": "coordinator",
        "requested_capability": "read_findings",
        "timestamp_utc": now.isoformat(),
        "expires_at_utc": expires,
        "nonce": f"EV-{uuid.uuid4().hex}",
        "source": "SYNTHETIC_SOFTWARE_FIXTURE",
        "ground_truth_labels_exposed": False,
    }

    evidence_envelope = sign_message(
        coordinator,
        evidence_payload,
    )

    evidence_digest = evidence_envelope.payload_digest

    # 2. Three independently signed specialist findings.

    finding_envelopes: list[SignedEnvelope] = []

    hypotheses = {
        "process_agent": "Synthetic process anomaly requires investigation.",
        "asset_agent": "Synthetic affected asset requires verification.",
        "threat_agent": "Synthetic threat context requires validation.",
    }

    for agent_id, hypothesis in hypotheses.items():
        payload = {
            "schema_version": V2_1_SCHEMA_VERSION,
            "run_id": run_id,
            "request_id": request_id,
            "event_id": event_id,
            "evidence_id": evidence_id,
            "agent_id": agent_id,
            "role": "investigator",
            "requested_capability": "emit_finding",
            "hypothesis": hypothesis,
            "confidence": "medium",
            "evidence_digest": evidence_digest,
            "timestamp_utc": now.isoformat(),
            "expires_at_utc": expires,
            "nonce": f"FND-{agent_id}-{uuid.uuid4().hex}",
        }

        finding_envelopes.append(
            sign_message(agent_keys[agent_id], payload)
        )

    # 3. Signed coordinator proposal.

    proposal_payload = {
        "schema_version": V2_1_SCHEMA_VERSION,
        "run_id": run_id,
        "request_id": request_id,
        "event_id": event_id,
        "evidence_id": evidence_id,
        "agent_id": "coordinator",
        "role": "coordinator",
        "requested_capability": "emit_proposal_sim",
        "action": "restore_trusted_snapshot",
        "target": snapshot_id,
        "tier": 4,
        "evidence_digest": evidence_digest,
        "timestamp_utc": now.isoformat(),
        "expires_at_utc": expires,
        "nonce": f"PRP-{uuid.uuid4().hex}",
    }

    proposal_envelope = sign_message(
        coordinator,
        proposal_payload,
    )

    bundle = SignedProposalBundle(
        evidence_envelope=evidence_envelope,
        finding_envelopes=tuple(finding_envelopes),
        proposal_envelope=proposal_envelope,
        event_record={
            "run_id": run_id,
            "request_id": request_id,
            "event_id": event_id,
            "evidence_id": evidence_id,
            "source": "SYNTHETIC_SOFTWARE_FIXTURE",
        },
        evidence_digest=evidence_digest,
    )

    # 4. Generate separate OT Operator and System Owner keys.

    approver_keys = {
        "ot_operator": generate_keypair(
            f"KID-V212-OT-{suffix}"
        ),
        "system_owner": generate_keypair(
            f"KID-V212-OWNER-{suffix}"
        ),
    }

    return SyntheticTier4Fixture(
        bundle=bundle,
        registry=registry,
        agent_keys=agent_keys,
        approver_keys=approver_keys,
    )


def verify_synthetic_tier4_fixture(
    fixture: SyntheticTier4Fixture,
    seen_nonces: set[str] | None = None,
) -> tuple[bool, str, set[str]]:
    """Independently verify signed envelopes using a persistent nonce ledger."""

    if seen_nonces is None:
        seen_nonces = set()

    valid, reason = verify_bundle_v2_1_1(
        fixture.bundle,
        fixture.registry,
        seen_nonces,
        required_min_findings=3,
        expected_proposal_capability="emit_proposal_sim",
    )

    return valid, reason, seen_nonces