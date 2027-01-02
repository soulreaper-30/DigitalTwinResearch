
from pathlib import Path

import pytest

from dtsec.v2.crypto import generate_keypair, sha256_hex
from dtsec.v2_1_2.integration import build_synthetic_tier4_fixture
from dtsec.v2_1_2.authorization import (
    create_and_verify_signed_snapshot,
    verify_signed_snapshot,
    authorize_tier4_with_opa,
)
from dtsec.v2_1_2.authorization import (
    issue_receipt_after_authorization,
)

from dtsec.v2_1_2.execution_receipt import (
    ExecutionReceiptError,
    verify_execution_receipt,
)

def test_valid_opa_authorization_issues_verified_receipt(tmp_path):
    fixture, snapshot, _ = prepare_fixture(tmp_path)

    result = authorize_tier4_with_opa(
        fixture=fixture,
        snapshot=snapshot,
        opa_binary=Path("tools/opa.exe").resolve(),
        policy_file=Path("policies/response_v2_1_2.rego").resolve(),
    )

    assert result.decision.allow is True

    issuer = generate_keypair("KID-V212-RECEIPT-ISSUER")

    handoff = issue_receipt_after_authorization(
        authorization=result,
        snapshot=snapshot,
        issuer_keypair=issuer,
        ttl_seconds=90,
    )

    assert handoff.verified_body["action"] == "restore_trusted_snapshot"
    assert handoff.verified_body["tier"] == 4
    assert handoff.verified_body["snapshot_id"] == snapshot.snapshot_id
    assert handoff.verified_body["request_digest"] == result.policy_input["request_digest"]

    assert handoff.issuer_key_id == issuer.key_id


def test_denied_authorization_cannot_issue_receipt(tmp_path):
    fixture, snapshot, _ = prepare_fixture(tmp_path, level=7.0)

    result = authorize_tier4_with_opa(
        fixture=fixture,
        snapshot=snapshot,
        opa_binary=Path("tools/opa.exe").resolve(),
        policy_file=Path("policies/response_v2_1_2.rego").resolve(),
    )

    assert result.decision.allow is False

    issuer = generate_keypair("KID-V212-DENIED-ISSUER")

    with pytest.raises(
        ExecutionReceiptError,
        match="denied OPA decision cannot issue an execution receipt",
    ):
        issue_receipt_after_authorization(
            authorization=result,
            snapshot=snapshot,
            issuer_keypair=issuer,
        )

def prepare_fixture(tmp_path, level=2.5):
    snapshot_id = "SNAP-V212-OPA-001"

    fixture = build_synthetic_tier4_fixture(
        run_id="RUN-V212-OPA",
        request_id="REQ-V212-OPA-001",
        snapshot_id=snapshot_id,
    )

    plant = {
        "pump_status": {"PUMP1": "ON"},
        "tank_levels_m": {"TANK1": level},
    }

    twin = {
        "estimated_pump_status": {"PUMP1": "ON"},
        "estimated_tank_levels_m": {"TANK1": level},
        "twin_config_hash": sha256_hex({
            "model": "C-Town-synthetic-test",
            "version": 1,
        }),
    }

    snapshot_signer = generate_keypair("KID-V212-SNAPSHOT")

    snapshot = create_and_verify_signed_snapshot(
        snapshot_root=tmp_path / "snapshots",
        manifest_root=tmp_path / "manifests",
        signer=snapshot_signer,
        snapshot_id=snapshot_id,
        plant=plant,
        twin=twin,
    )

    return fixture, snapshot, snapshot_signer


def test_valid_tier4_request_is_allowed_by_external_opa(tmp_path):
    fixture, snapshot, _ = prepare_fixture(tmp_path)

    result = authorize_tier4_with_opa(
        fixture=fixture,
        snapshot=snapshot,
        opa_binary=Path("tools/opa.exe").resolve(),
        policy_file=Path("policies/response_v2_1_2.rego").resolve(),
    )

    assert result.decision.allow is True
    assert result.decision.reason_code.startswith("ALLOW_")

    assert (
        result.decision.bound_request_digest
        == result.policy_input["request_digest"]
    )

    assert result.decision.target == snapshot.snapshot_id
    assert result.decision.tier == 4

    operator_id = result.approval_envelopes[0]["body"]["approver_id"]
    owner_id = result.approval_envelopes[1]["body"]["approver_id"]

    assert operator_id != owner_id


def test_unsafe_snapshot_is_denied_by_external_opa(tmp_path):
    fixture, snapshot, _ = prepare_fixture(tmp_path, level=7.0)

    assert snapshot.snapshot_verified is True
    assert snapshot.dual_state_consistent is True
    assert snapshot.constraints_satisfied is False

    result = authorize_tier4_with_opa(
        fixture=fixture,
        snapshot=snapshot,
        opa_binary=Path("tools/opa.exe").resolve(),
        policy_file=Path("policies/response_v2_1_2.rego").resolve(),
    )

    assert result.decision.allow is False


def test_modified_snapshot_file_is_rejected(tmp_path):
    _, snapshot, signer = prepare_fixture(tmp_path)

    plant_file = snapshot.manifest_path.parent.parent / "snapshots" / snapshot.snapshot_id / "plant_state.json"

    # The signed snapshot directory is located beside the manifest root
    # under tmp_path/snapshots, not under the manifest directory.
    plant_file = tmp_path / "snapshots" / snapshot.snapshot_id / "plant_state.json"

    plant_file.write_text(
        '{"pump_status":{"PUMP1":"OFF"},"tank_levels_m":{"TANK1":2.5}}',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="hash mismatch"):
        verify_signed_snapshot(
            snapshot_dir=tmp_path / "snapshots" / snapshot.snapshot_id,
            manifest_path=snapshot.manifest_path,
            signer_public_key=signer.public_key_b64,
            expected_snapshot_id=snapshot.snapshot_id,
        )
