
from pathlib import Path

import pytest
import copy
import json

from datetime import datetime, timedelta, timezone

from dtsec.v2_1_2.execution_receipt import (
    issue_execution_receipt,
)
from dtsec.v2.crypto import generate_keypair, sha256_hex

from dtsec.v2_1_2.integration import (
    build_synthetic_tier4_fixture,
)

from dtsec.v2_1_2.authorization import (
    create_and_verify_signed_snapshot,
    authorize_tier4_with_opa,
    issue_receipt_after_authorization,
)

from dtsec.v2_1_2.worker_handoff import (
    seed_worker_database,
    create_worker_config,
    build_recovery_job,
    invoke_worker,
)


def prepare_crash_case(tmp_path):

    snapshot_id = "SNAP-V212-CRASH-001"

    fixture = build_synthetic_tier4_fixture(
        run_id="RUN-V212-CRASH",
        request_id="REQ-V212-CRASH-001",
        snapshot_id=snapshot_id,
    )

    config_hash = sha256_hex({
        "model": "C-Town-crash-test",
        "version": 1,
    })

    snapshot_plant = {
        "pump_status": {"PUMP1": "ON"},
        "tank_levels_m": {"TANK1": 2.5},
    }

    snapshot_twin = {
        "estimated_pump_status": {"PUMP1": "ON"},
        "estimated_tank_levels_m": {"TANK1": 2.5},
        "twin_config_hash": config_hash,
    }

    snapshot_signer = generate_keypair(
        "KID-V212-CRASH-SNAPSHOT"
    )

    snapshot_root = tmp_path / "snapshots"
    manifest_root = tmp_path / "manifests"

    snapshot = create_and_verify_signed_snapshot(
        snapshot_root=snapshot_root,
        manifest_root=manifest_root,
        signer=snapshot_signer,
        snapshot_id=snapshot_id,
        plant=snapshot_plant,
        twin=snapshot_twin,
    )

    authorization = authorize_tier4_with_opa(
        fixture=fixture,
        snapshot=snapshot,
        opa_binary=Path("tools/opa.exe").resolve(),
        policy_file=Path(
            "policies/response_v2_1_2.rego"
        ).resolve(),
    )

    assert authorization.decision.allow is True

    issuer = generate_keypair(
        "KID-V212-CRASH-RECEIPT"
    )

    handoff = issue_receipt_after_authorization(
        authorization=authorization,
        snapshot=snapshot,
        issuer_keypair=issuer,
        ttl_seconds=90,
    )

    initial_plant = {
        "pump_status": {"PUMP1": "OFF"},
        "tank_levels_m": {"TANK1": 1.5},
    }

    initial_twin = {
        "estimated_pump_status": {"PUMP1": "OFF"},
        "estimated_tank_levels_m": {"TANK1": 1.5},
        "twin_config_hash": config_hash,
    }

    database_root = tmp_path / "database"
    database_root.mkdir()

    database_path = database_root / "worker.sqlite"

    seed_worker_database(
        database_path,
        initial_plant,
        initial_twin,
    )

    worker_config = create_worker_config(
        config_path=tmp_path / "worker_config.json",
        database_path=database_path,
        snapshot_root=snapshot_root,
        manifest_root=manifest_root,
        receipt_handoff=handoff,
        snapshot_signer_id=snapshot_signer.key_id,
        snapshot_signer_public_key=snapshot_signer.public_key_b64,
        twin_config_hash=config_hash,
        tolerance=0.05,
        allow_fault_injection=True,
    )

    job = build_recovery_job(
        authorization=authorization,
        snapshot=snapshot,
        receipt_handoff=handoff,
    )

    return {
        "config": worker_config,
        "job": job,
        "initial_plant": initial_plant,
        "initial_twin": initial_twin,
        "snapshot_plant": snapshot_plant,
        "snapshot_twin": snapshot_twin,
        "authorization": authorization,
        "snapshot": snapshot,
        "issuer": issuer,
        "snapshot_root": snapshot_root,
    }

@pytest.mark.parametrize(
    ("fault", "should_commit"),
    [
        ("during_apply_crash", False),
        ("before_commit_crash", False),
        ("after_commit_crash", True),
    ],
)
def test_worker_crash_recovery_is_atomic(
    tmp_path,
    fault,
    should_commit,
):
    case = prepare_crash_case(tmp_path)

    # 1. Deliberately terminate the worker.
    crashed = invoke_worker(
        config_path=case["config"],
        job=case["job"],
        fault=fault,
    )

    assert crashed.returncode == 137
    assert crashed.payload == {}

    # 2. Open the same database from a fresh process.
    verification = invoke_worker(
        config_path=case["config"],
        job={"mode": "verify"},
    )

    assert verification.returncode == 0
    assert verification.payload["ok"] is True

    state = verification.payload

    if should_commit:
        # COMMIT happened before the deliberate process termination.
        assert state["plant"] == case["snapshot_plant"]
        assert state["twin"] == case["snapshot_twin"]

        assert len(state["tx_rows"]) == 1
        assert len(state["receipt_rows"]) == 1
        assert len(state["audit_rows"]) == 1

        assert state["tx_rows"][0][2] == "COMMITTED"
        assert state["audit_rows"][0][2] == "RECOVERY_COMMITTED"

    else:
        # Uncommitted transaction must roll back completely.
        assert state["plant"] == case["initial_plant"]
        assert state["twin"] == case["initial_twin"]

        assert len(state["tx_rows"]) == 0
        assert len(state["receipt_rows"]) == 0
        assert len(state["audit_rows"]) == 0

def test_invalid_authorization_artifacts_cause_zero_mutation(tmp_path):
    case = prepare_crash_case(tmp_path)

    config_path = case["config"]
    original_job = case["job"]

    def verify_unchanged():
        result = invoke_worker(
            config_path=config_path,
            job={"mode": "verify"},
        )

        assert result.returncode == 0
        assert result.payload["ok"] is True

        assert result.payload["plant"] == case["initial_plant"]
        assert result.payload["twin"] == case["initial_twin"]

        assert result.payload["tx_rows"] == []
        assert result.payload["receipt_rows"] == []
        assert result.payload["audit_rows"] == []

    def assert_denied(result, expected_code):
        assert result.returncode == 2
        assert result.payload["ok"] is False
        assert result.payload["code"] == expected_code
        assert result.payload["state_mutated"] is False

        verify_unchanged()

    # ------------------------------------------------
    # 1. Untrusted receipt issuer
    # ------------------------------------------------

    config = json.loads(config_path.read_text(encoding="utf-8"))

    decoy = generate_keypair("KID-V212-DECOY")

    config["receipt_issuers"] = {
        decoy.key_id: decoy.public_key_b64,
    }

    config_path.write_text(
        json.dumps(config, indent=2),
        encoding="utf-8",
    )

    wrong_issuer = invoke_worker(
        config_path=config_path,
        job=original_job,
    )

    assert_denied(wrong_issuer, "UNTRUSTED_ISSUER")

    # Restore the original trusted issuer.
    config["receipt_issuers"] = {
        case["issuer"].key_id:
            case["issuer"].public_key_b64,
    }

    config_path.write_text(
        json.dumps(config, indent=2),
        encoding="utf-8",
    )

    # ------------------------------------------------
    # 2. Modified receipt signature
    # ------------------------------------------------

    modified_job = copy.deepcopy(original_job)

    signature = modified_job["receipt"]["signature_b64"]

    modified_job["receipt"]["signature_b64"] = (
        ("A" if signature[0] != "A" else "B")
        + signature[1:]
    )

    bad_signature = invoke_worker(
        config_path=config_path,
        job=modified_job,
    )

    assert_denied(bad_signature, "INVALID_SIGNATURE")

    # ------------------------------------------------
    # 3. Expired but correctly signed receipt
    # ------------------------------------------------

    authorization = case["authorization"]
    snapshot = case["snapshot"]
    issuer = case["issuer"]

    expired_receipt = issue_execution_receipt(
        decision=authorization.decision,
        request_digest=authorization.policy_input["request_digest"],
        proposal_digest=authorization.proposal_digest,
        snapshot_id=snapshot.snapshot_id,
        snapshot_digest=snapshot.snapshot_digest,
        issuer_keypair=issuer,
        ttl_seconds=90,
        now=datetime.now(timezone.utc) - timedelta(minutes=5),
    )

    expired_job = copy.deepcopy(original_job)
    expired_job["receipt"] = expired_receipt

    expired_result = invoke_worker(
        config_path=config_path,
        job=expired_job,
    )

    assert_denied(expired_result, "RECEIPT_EXPIRED")

    # ------------------------------------------------
    # 4. Modified snapshot file
    # ------------------------------------------------

    plant_file = (
        case["snapshot_root"]
        / snapshot.snapshot_id
        / "plant_state.json"
    )

    plant_file.write_text(
        json.dumps({
            "pump_status": {"PUMP1": "OFF"},
            "tank_levels_m": {"TANK1": 2.5},
        }),
        encoding="utf-8",
    )

    tampered_snapshot = invoke_worker(
        config_path=config_path,
        job=original_job,
    )

    assert_denied(
        tampered_snapshot,
        "SNAPSHOT_FILE_HASH_MISMATCH",
    )
