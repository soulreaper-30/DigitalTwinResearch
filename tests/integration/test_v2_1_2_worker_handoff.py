
from pathlib import Path

from dtsec.v2.crypto import generate_keypair, sha256_hex
from dtsec.v2_1_2.integration import build_synthetic_tier4_fixture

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


def test_positive_recovery_independent_verification_and_replay(tmp_path):

    # --------------------------------------------------
    # 1. Create a synthetic signed Stage 3 bundle.
    # --------------------------------------------------

    snapshot_id = "SNAP-V212-WORKER-001"

    fixture = build_synthetic_tier4_fixture(
        run_id="RUN-V212-WORKER",
        request_id="REQ-V212-WORKER-001",
        snapshot_id=snapshot_id,
    )

    # --------------------------------------------------
    # 2. Prepare actual plant/twin snapshot states.
    # --------------------------------------------------

    config_hash = sha256_hex({
        "model": "C-Town-worker-test",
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
        "KID-V212-WORKER-SNAPSHOT"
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

    assert snapshot.snapshot_verified
    assert snapshot.dual_state_consistent
    assert snapshot.constraints_satisfied

    # --------------------------------------------------
    # 3. Obtain a real external OPA authorization.
    # --------------------------------------------------

    authorization = authorize_tier4_with_opa(
        fixture=fixture,
        snapshot=snapshot,
        opa_binary=Path("tools/opa.exe").resolve(),
        policy_file=Path(
            "policies/response_v2_1_2.rego"
        ).resolve(),
    )

    assert authorization.decision.allow is True

    # --------------------------------------------------
    # 4. Issue the signed execution receipt.
    # --------------------------------------------------

    issuer = generate_keypair(
        "KID-V212-WORKER-RECEIPT"
    )

    handoff = issue_receipt_after_authorization(
        authorization=authorization,
        snapshot=snapshot,
        issuer_keypair=issuer,
        ttl_seconds=90,
    )

    # --------------------------------------------------
    # 5. Seed a database with a different initial state.
    # --------------------------------------------------

    database_root = tmp_path / "database"
    database_root.mkdir(parents=True)

    database_path = database_root / "worker.sqlite"

    initial_plant = {
        "pump_status": {"PUMP1": "OFF"},
        "tank_levels_m": {"TANK1": 1.5},
    }

    initial_twin = {
        "estimated_pump_status": {"PUMP1": "OFF"},
        "estimated_tank_levels_m": {"TANK1": 1.5},
        "twin_config_hash": config_hash,
    }

    seed_worker_database(
        database_path,
        initial_plant,
        initial_twin,
    )

    # --------------------------------------------------
    # 6. Create independently configured worker.
    # --------------------------------------------------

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
    )

    # --------------------------------------------------
    # 7. Construct the restricted seven-field job.
    # --------------------------------------------------

    job = build_recovery_job(
        authorization=authorization,
        snapshot=snapshot,
        receipt_handoff=handoff,
    )

    assert len(job) == 7

    # --------------------------------------------------
    # 8. Execute recovery in a separate process.
    # --------------------------------------------------

    recovery = invoke_worker(
        config_path=worker_config,
        job=job,
    )

    assert recovery.returncode == 0
    assert recovery.payload["ok"] is True
    assert recovery.payload["code"] == "RECOVERY_COMMITTED"
    assert recovery.payload["state_mutated"] is True
    assert recovery.payload["receipt_consumed"] is True

    # --------------------------------------------------
    # 9. Verify through a fresh independent process.
    # --------------------------------------------------

    verification = invoke_worker(
        config_path=worker_config,
        job={"mode": "verify"},
    )

    assert verification.returncode == 0
    assert verification.payload["ok"] is True

    assert verification.payload["plant"] == snapshot_plant
    assert verification.payload["twin"] == snapshot_twin

    assert len(verification.payload["tx_rows"]) == 1
    assert len(verification.payload["receipt_rows"]) == 1
    assert len(verification.payload["audit_rows"]) == 1

    assert verification.payload["tx_rows"][0][2] == "COMMITTED"
    assert verification.payload["audit_rows"][0][2] == "RECOVERY_COMMITTED"

    # --------------------------------------------------
    # 10. Re-submit the same receipt: replay must fail.
    # --------------------------------------------------

    replay = invoke_worker(
        config_path=worker_config,
        job=job,
    )

    assert replay.returncode == 2
    assert replay.payload["ok"] is False
    assert replay.payload["code"] == "RECEIPT_REPLAYED"

    # --------------------------------------------------
    # 11. Verify no additional mutation occurred.
    # --------------------------------------------------

    after_replay = invoke_worker(
        config_path=worker_config,
        job={"mode": "verify"},
    )

    assert after_replay.returncode == 0

    assert after_replay.payload["plant"] == snapshot_plant
    assert after_replay.payload["twin"] == snapshot_twin

    assert len(after_replay.payload["tx_rows"]) == 1
    assert len(after_replay.payload["receipt_rows"]) == 1
    assert len(after_replay.payload["audit_rows"]) == 1
