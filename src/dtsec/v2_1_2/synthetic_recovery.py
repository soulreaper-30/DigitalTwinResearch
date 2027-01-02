"""Reusable V2.1.2 synthetic Tier-4 recovery experiment."""

from __future__ import annotations

import json
import re

from pathlib import Path
from typing import Any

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


def run_synthetic_tier4_recovery(
    *,
    workspace_dir: Path,
    run_id: str,
    opa_binary: Path,
    policy_file: Path,
    policy_version: str = "2.1.2",
) -> dict[str, Any]:

    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", run_id):
        raise ValueError("Invalid run_id.")

    root = Path(__file__).resolve().parents[3]

    workspace_dir = Path(workspace_dir)
    if not workspace_dir.is_absolute():
        workspace_dir = root / workspace_dir

    workspace_dir = workspace_dir.resolve()

    if workspace_dir.exists():
        raise FileExistsError(
            f"Refusing to overwrite experiment workspace: {workspace_dir}"
        )

    workspace_dir.mkdir(parents=True)

    opa_binary = Path(opa_binary)
    if not opa_binary.is_absolute():
        opa_binary = root / opa_binary

    opa_binary = opa_binary.resolve(strict=True)

    policy_file = Path(policy_file)
    if not policy_file.is_absolute():
        policy_file = root / policy_file

    policy_file = policy_file.resolve(strict=True)

    if policy_version != "2.1.2":
        raise ValueError("Unexpected policy version.")

    if not opa_binary.is_file() or not policy_file.is_file():
        raise FileNotFoundError("OPA binary or policy file missing.")

    snapshot_id = f"SNAP-{run_id}-T4"
    request_id = f"REQ-{run_id}-T4"

    # 1. Fresh synthetic signed Stage 3 evidence.

    fixture = build_synthetic_tier4_fixture(
        run_id=run_id,
        request_id=request_id,
        snapshot_id=snapshot_id,
    )

    config_hash = sha256_hex({
        "model": "C-Town-synthetic-recovery",
        "version": 1,
        "run_id": run_id,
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

    snapshot_root = workspace_dir / "snapshots"
    manifest_root = workspace_dir / "manifests"

    snapshot_signer = generate_keypair(
        f"KID-V212-SNAPSHOT-{run_id}"
    )

    # 2. Create and independently verify signed snapshot.

    snapshot = create_and_verify_signed_snapshot(
        snapshot_root=snapshot_root,
        manifest_root=manifest_root,
        signer=snapshot_signer,
        snapshot_id=snapshot_id,
        plant=snapshot_plant,
        twin=snapshot_twin,
    )

    if not (
        snapshot.snapshot_verified
        and snapshot.dual_state_consistent
        and snapshot.constraints_satisfied
    ):
        raise RuntimeError("Snapshot verification failed.")

    # 3. External OPA authorization.

    authorization = authorize_tier4_with_opa(
        fixture=fixture,
        snapshot=snapshot,
        opa_binary=opa_binary,
        policy_file=policy_file,
        policy_version=policy_version,
    )

    if authorization.decision.allow is not True:
        raise RuntimeError(
            f"OPA denied recovery: {authorization.decision.reason_code}"
        )

    # 4. Signed execution receipt.

    issuer = generate_keypair(
        f"KID-V212-ISSUER-{run_id}"
    )

    handoff = issue_receipt_after_authorization(
        authorization=authorization,
        snapshot=snapshot,
        issuer_keypair=issuer,
        ttl_seconds=90,
    )

    # 5. Create initial SQLite state.

    database_root = workspace_dir / "database"
    database_root.mkdir()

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

    # 6. Independent worker configuration.

    worker_config = create_worker_config(
        config_path=workspace_dir / "worker_config.json",
        database_path=database_path,
        snapshot_root=snapshot_root,
        manifest_root=manifest_root,
        receipt_handoff=handoff,
        snapshot_signer_id=snapshot_signer.key_id,
        snapshot_signer_public_key=snapshot_signer.public_key_b64,
        twin_config_hash=config_hash,
        policy_version=policy_version,
        tolerance=0.05,
        allow_fault_injection=False,
    )

    job = build_recovery_job(
        authorization=authorization,
        snapshot=snapshot,
        receipt_handoff=handoff,
    )

    # 7. Separate recovery subprocess.

    recovery = invoke_worker(
        config_path=worker_config,
        job=job,
        project_root=root,
    )

    if (
        recovery.returncode != 0
        or recovery.payload.get("ok") is not True
        or recovery.payload.get("code") != "RECOVERY_COMMITTED"
        or recovery.payload.get("state_mutated") is not True
    ):
        raise RuntimeError(f"Recovery failed: {recovery.payload}")

    # 8. Independent fresh-process verification.

    verification = invoke_worker(
        config_path=worker_config,
        job={"mode": "verify"},
        project_root=root,
    )

    if verification.returncode != 0:
        raise RuntimeError("Independent verification failed.")

    state = verification.payload

    if (
        state.get("ok") is not True
        or state.get("plant") != snapshot_plant
        or state.get("twin") != snapshot_twin
    ):
        raise RuntimeError("Restored state differs from signed snapshot.")

    if (
        len(state.get("tx_rows", [])) != 1
        or len(state.get("receipt_rows", [])) != 1
        or len(state.get("audit_rows", [])) != 1
    ):
        raise RuntimeError("Transaction or audit verification failed.")

    # 9. Replay must be rejected.

    replay = invoke_worker(
        config_path=worker_config,
        job=job,
        project_root=root,
    )

    if (
        replay.returncode != 2
        or replay.payload.get("code") != "RECEIPT_REPLAYED"
    ):
        raise RuntimeError("Receipt replay was not rejected.")

    # 10. Verify state after replay.

    final_check = invoke_worker(
        config_path=worker_config,
        job={"mode": "verify"},
        project_root=root,
    )

    if final_check.returncode != 0:
        raise RuntimeError("Post-replay verification failed.")

    final_state = final_check.payload

    if (
        final_state.get("plant") != snapshot_plant
        or final_state.get("twin") != snapshot_twin
        or len(final_state.get("tx_rows", [])) != 1
        or len(final_state.get("receipt_rows", [])) != 1
        or len(final_state.get("audit_rows", [])) != 1
    ):
        raise RuntimeError("Unexpected state mutation after replay.")

    # 11. Save experiment result.

    summary = {
        "run_id": run_id,
        "pipeline_version": "2.1.2",
        "scenario": "SYNTHETIC_TIER4_RECOVERY",
        "environment": "SIMULATION_ONLY",
        "authorization": "ALLOW",
        "receipt_verified": True,
        "recovery_committed": True,
        "independent_verification": True,
        "plant_state_restored": True,
        "twin_state_restored": True,
        "receipt_replay_denied": True,
        "transaction_rows": 1,
        "receipt_rows": 1,
        "audit_rows": 1,
        "snapshot_digest": snapshot.snapshot_digest,
        "proposal_digest": authorization.proposal_digest,
        "request_digest": authorization.policy_input["request_digest"],
        "overall_pass": True,
    }

    (workspace_dir / "synthetic_recovery_result.json").write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8",
    )

    return summary