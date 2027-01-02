from dataclasses import replace

from dtsec.v2.stage3_signed import sign_message
from dtsec.v2_1_2.integration import (
    build_synthetic_tier4_fixture,
    verify_synthetic_tier4_fixture,
)


def make_fixture():
    return build_synthetic_tier4_fixture(
        run_id="RUN-V212-TEST",
        request_id="REQ-V212-TEST-001",
        snapshot_id="SNAP-V212-TEST",
    )


def test_valid_tier4_fixture_is_accepted():
    fixture = make_fixture()

    valid, reason, nonces = verify_synthetic_tier4_fixture(fixture)

    assert valid is True
    assert reason == "BUNDLE_VERIFIED_OK"
    assert len(nonces) == 5


def test_replayed_fixture_is_rejected():
    fixture = make_fixture()

    # One nonce ledger shared across both verification attempts.
    seen_nonces = set()

    valid, reason, _ = verify_synthetic_tier4_fixture(
        fixture,
        seen_nonces,
    )

    assert valid is True
    assert reason == "BUNDLE_VERIFIED_OK"
    assert len(seen_nonces) == 5

    # Reusing the same signed bundle must now be rejected.
    valid, reason, _ = verify_synthetic_tier4_fixture(
        fixture,
        seen_nonces,
    )

    assert valid is False
    assert "REPLAYED_NONCE" in reason


def test_cross_envelope_request_mismatch_is_rejected():
    fixture = make_fixture()

    original = fixture.bundle.proposal_envelope
    modified_payload = dict(original.payload)
    modified_payload["request_id"] = "REQ-V212-ALTERED"

    modified_envelope = sign_message(
        fixture.agent_keys["coordinator"],
        modified_payload,
    )

    modified_bundle = replace(
        fixture.bundle,
        proposal_envelope=modified_envelope,
    )

    from dtsec.v2_1_1.stage3_v2_1_1 import verify_bundle_v2_1_1

    valid, reason = verify_bundle_v2_1_1(
        modified_bundle,
        fixture.registry,
        set(),
        required_min_findings=3,
        expected_proposal_capability="emit_proposal_sim",
    )

    assert valid is False
    assert "PROPOSAL_REQUEST_ID_MISMATCH" in reason