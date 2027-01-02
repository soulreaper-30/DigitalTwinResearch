
from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import uuid

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from dtsec.stage4.opa_adapter import OpaDecision
from dtsec.v2.crypto import generate_keypair, sha256_hex
from dtsec.v2.stage5_recovery import create_signed_snapshot

from dtsec.v2_1_2.execution_receipt import issue_execution_receipt
from dtsec.v2_1_2.recovery_worker import ensure_schema


PROJECT_ROOT = Path(__file__).resolve().parents[2]
WORKER_MODULE = "dtsec.v2_1_2.recovery_worker"

POLICY_VERSION = "2.1.2"
ENVIRONMENT_ID = "CTOWN-SIL-001"
SNAPSHOT_ID = "SNAP-V212-001"


@pytest.fixture
def system(tmp_path: Path) -> dict[str, Any]:
    """Create an isolated worker database, snapshot and trust configuration."""

    database_root = tmp_path / "database"
    snapshot_root = tmp_path / "snapshots"
    manifest_root = tmp_path / "manifests"

    database_root.mkdir()
    snapshot_root.mkdir()
    manifest_root.mkdir()

    database_path = database_root / "worker.sqlite3"
    database_path.touch()

    config_path = tmp_path / "worker_config.json"

    issuer = generate_keypair("KID-V212-TEST-ISSUER")
    snapshot_signer = generate_keypair("KID-V212-TEST-SNAPSHOT")

    # Deliberately inconsistent initial state.
    old_plant = {
        "version": 0,
        "pump_status": {"PU1": 0},
        "tank_levels_m": {"T1": 9.9},
    }

    old_twin = {
        "version": 0,
        "twin_config_hash": "ctown-v212-test",
        "estimated_pump_status": {"PU1": 1},
        "estimated_tank_levels_m": {"T1": 2.8},
    }

    # Valid, mutually consistent recovery snapshot.
    good_plant = {
        "version": 1,
        "pump_status": {"PU1": 1},
        "tank_levels_m": {"T1": 3.2},
    }

    good_twin = {
        "version": 1,
        "twin_config_hash": "ctown-v212-test",
        "estimated_pump_status": {"PU1": 1},
        "estimated_tank_levels_m": {"T1": 3.2},
    }

    # Initialize database and original state.
    conn = sqlite3.connect(str(database_path))
    try:
        ensure_schema(conn)

        conn.execute(
            "INSERT INTO state_kv(name, json_val) VALUES (?, ?)",
            ("plant", json.dumps(old_plant, sort_keys=True)),
        )
        conn.execute(
            "INSERT INTO state_kv(name, json_val) VALUES (?, ?)",
            ("twin", json.dumps(old_twin, sort_keys=True)),
        )

        conn.commit()
    finally:
        conn.close()

    # Create an actual Ed25519-signed snapshot using the existing V2 format.
    snapshot_dir, manifest_path = create_signed_snapshot(
        snapshot_root,
        manifest_root,
        snapshot_signer,
        snapshot_id=SNAPSHOT_ID,
        version=1,
        env_id=ENVIRONMENT_ID,
        plant=good_plant,
        twin=good_twin,
    )

    snapshot_digest = sha256_hex({
        "plant": good_plant,
        "twin": good_twin,
    })

    worker_config = {
        "database_root": str(database_root),
        "database_path": str(database_path),
        "snapshot_root": str(snapshot_root),
        "manifest_root": str(manifest_root),

        # Public keys only. Private keys remain in the test process.
        "receipt_issuers": {
            issuer.key_id: issuer.public_key_b64,
        },
        "snapshot_signers": {
            snapshot_signer.key_id: snapshot_signer.public_key_b64,
        },

        "environment_id": ENVIRONMENT_ID,
        "policy_version": POLICY_VERSION,
        "twin_config_hash": "ctown-v212-test",
        "level_tolerance_m": 0.05,

        # Test-only configuration. Never enable this in a normal run.
        "allow_fault_injection": True,
    }

    config_path.write_text(
        json.dumps(worker_config, indent=2),
        encoding="utf-8",
    )

    return {
        "database_path": database_path,
        "database_root": database_root,
        "snapshot_root": snapshot_root,
        "manifest_root": manifest_root,
        "snapshot_dir": snapshot_dir,
        "manifest_path": manifest_path,
        "config_path": config_path,
        "issuer": issuer,
        "snapshot_signer": snapshot_signer,
        "old_plant": old_plant,
        "old_twin": old_twin,
        "good_plant": good_plant,
        "good_twin": good_twin,
        "snapshot_digest": snapshot_digest,
    }


def make_job(
    system: dict[str, Any],
    *,
    issuer=None,
    snapshot_id: str = SNAPSHOT_ID,
    snapshot_digest: str | None = None,
    issued_at: datetime | None = None,
    ttl_seconds: int = 90,
) -> dict[str, Any]:
    """Create a test receipt and corresponding untrusted worker job."""

    issuer = issuer or system["issuer"]

    request_id = f"REQ-{uuid.uuid4().hex}"

    request_digest = sha256_hex({
        "request_id": request_id,
        "test_nonce": uuid.uuid4().hex,
    })

    proposal_digest = sha256_hex({
        "request_id": request_id,
        "action": "restore_trusted_snapshot",
        "target": snapshot_id,
        "tier": 4,
    })

    actual_snapshot_digest = (
        snapshot_digest or system["snapshot_digest"]
    )

    # Simulated, strictly bound OPA decision for receipt unit testing.
    # Full real-OPA integration is a separate test stage.
    decision = OpaDecision(
        request_id=request_id,
        allow=True,
        reason_code="ALLOW_POLICY_SATISFIED",
        reasons=(),
        policy_version=POLICY_VERSION,
        latency_ms=1.0,
        raw_output={},
        action="restore_trusted_snapshot",
        target=snapshot_id,
        tier=4,
        bound_request_id=request_id,
        bound_request_digest=request_digest,
    )

    receipt = issue_execution_receipt(
        decision=decision,
        request_digest=request_digest,
        proposal_digest=proposal_digest,
        snapshot_id=snapshot_id,
        snapshot_digest=actual_snapshot_digest,
        issuer_keypair=issuer,
        ttl_seconds=ttl_seconds,
        now=issued_at,
        nonce=f"V212-TEST-{uuid.uuid4().hex}",
    )

    return {
        "mode": "recover",
        "receipt": receipt,
        "request_id": request_id,
        "request_digest": request_digest,
        "proposal_digest": proposal_digest,
        "snapshot_id": snapshot_id,
        "snapshot_digest": actual_snapshot_digest,
    }


def call_worker(
    system: dict[str, Any],
    job: dict[str, Any],
    *,
    fault: str | None = None,
) -> tuple[subprocess.CompletedProcess, dict[str, Any] | None]:

    command = [
        sys.executable,
        "-m",
        WORKER_MODULE,
        "--config",
        str(system["config_path"]),
    ]

    if fault is not None:
        command.extend(["--test-fault", fault])

    completed = subprocess.run(
        command,
        input=json.dumps(job),
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=PROJECT_ROOT,
        timeout=20,
        check=False,
    )

    payload = None

    if completed.stdout.strip():
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError:
            pass

    return completed, payload


def read_worker_state(
    system: dict[str, Any],
) -> dict[str, Any]:

    completed, payload = call_worker(
        system,
        {"mode": "verify"},
    )

    assert completed.returncode == 0, completed.stderr
    assert payload is not None
    assert payload["ok"] is True

    return payload


def assert_unchanged(system: dict[str, Any]) -> dict[str, Any]:
    state = read_worker_state(system)

    assert state["plant"] == system["old_plant"]
    assert state["twin"] == system["old_twin"]

    assert len(state["tx_rows"]) == 0
    assert len(state["receipt_rows"]) == 0
    assert len(state["audit_rows"]) == 0

    return state


def assert_committed(
    system: dict[str, Any],
    job: dict[str, Any],
) -> dict[str, Any]:

    state = read_worker_state(system)

    assert state["plant"] == system["good_plant"]
    assert state["twin"] == system["good_twin"]

    assert len(state["tx_rows"]) == 1
    assert len(state["receipt_rows"]) == 1
    assert len(state["audit_rows"]) == 1

    assert state["tx_rows"][0][2] == "COMMITTED"

    receipt_body = job["receipt"]["body"]

    receipt_row = state["receipt_rows"][0]

    assert receipt_row[0] == receipt_body["receipt_id"]
    assert receipt_row[1] == receipt_body["nonce"]
    assert receipt_row[2] == job["request_id"]

    # Independently recompute the durable audit hash.
    audit_row = state["audit_rows"][0]

    audit_body = {
        "seq": audit_row[0],
        "tx_id": audit_row[1],
        "event_type": audit_row[2],
        "prev_hash": audit_row[3],
        "payload": json.loads(audit_row[5]),
        "created_at_utc": audit_row[6],
    }

    assert sha256_hex(audit_body) == audit_row[4]

    return state


# ------------------------------------------------------------
# 1. Valid independent recovery
# ------------------------------------------------------------

def test_valid_signed_receipt_restores_snapshot(system):

    job = make_job(system)

    completed, result = call_worker(system, job)

    assert completed.returncode == 0, completed.stderr
    assert result is not None
    assert result["ok"] is True
    assert result["code"] == "RECOVERY_COMMITTED"
    assert result["state_mutated"] is True
    assert result["receipt_consumed"] is True

    assert_committed(system, job)


# ------------------------------------------------------------
# 2. Receipt integrity and trust checks
# ------------------------------------------------------------

def test_forged_receipt_signature_is_rejected(system):

    job = make_job(system)
    job["receipt"]["signature_b64"] = "AA=="

    completed, result = call_worker(system, job)

    assert completed.returncode == 2
    assert result["code"] == "INVALID_SIGNATURE"

    assert_unchanged(system)


def test_untrusted_receipt_issuer_is_rejected(system):

    rogue_issuer = generate_keypair("KID-V212-ROGUE")

    job = make_job(
        system,
        issuer=rogue_issuer,
    )

    completed, result = call_worker(system, job)

    assert completed.returncode == 2
    assert result["code"] == "UNTRUSTED_ISSUER"

    assert_unchanged(system)


def test_expired_execution_receipt_is_rejected(system):

    old_time = datetime.now(timezone.utc) - timedelta(minutes=5)

    job = make_job(
        system,
        issued_at=old_time,
        ttl_seconds=60,
    )

    completed, result = call_worker(system, job)

    assert completed.returncode == 2
    assert result["code"] == "RECEIPT_EXPIRED"

    assert_unchanged(system)


def test_missing_receipt_is_rejected(system):

    job = make_job(system)
    del job["receipt"]

    completed, result = call_worker(system, job)

    assert completed.returncode == 2
    assert result["code"] == "JOB_FIELDS_MISSING"

    assert_unchanged(system)


# ------------------------------------------------------------
# 3. Snapshot integrity and binding
# ------------------------------------------------------------

def test_modified_snapshot_file_is_rejected(system):

    plant_file = system["snapshot_dir"] / "plant_state.json"

    modified = json.loads(
        plant_file.read_text(encoding="utf-8")
    )

    modified["tank_levels_m"]["T1"] = 4.7

    plant_file.write_text(
        json.dumps(modified, sort_keys=True, indent=2),
        encoding="utf-8",
    )

    job = make_job(system)

    completed, result = call_worker(system, job)

    assert completed.returncode == 2
    assert result["code"] == "SNAPSHOT_FILE_HASH_MISMATCH"

    assert_unchanged(system)


def test_receipt_snapshot_digest_mismatch_is_rejected(system):

    wrong_digest = sha256_hex({
        "not": "the actual snapshot",
    })

    # The test issuer signs this incorrect digest. The worker must
    # still compare it against the independently loaded snapshot.
    job = make_job(
        system,
        snapshot_digest=wrong_digest,
    )

    completed, result = call_worker(system, job)

    assert completed.returncode == 2
    assert result["code"] == "SNAPSHOT_DIGEST_MISMATCH"

    assert_unchanged(system)


def test_snapshot_path_traversal_is_rejected(system):

    job = make_job(
        system,
        snapshot_id="../outside-snapshot",
    )

    completed, result = call_worker(system, job)

    assert completed.returncode == 2
    assert result["code"] == "INVALID_SNAPSHOT_ID"

    assert_unchanged(system)


# ------------------------------------------------------------
# 4. Untrusted job cannot control execution or storage
# ------------------------------------------------------------

@pytest.mark.parametrize(
    "extra_field",
    [
        "new_plant",
        "new_twin",
        "database_path",
        "snapshot_root",
        "receipt_issuers",
        "snapshot_signers",
    ],
)
def test_caller_cannot_supply_worker_controlled_fields(
    system,
    extra_field,
):

    job = make_job(system)

    job[extra_field] = {"attacker_controlled": True}

    completed, result = call_worker(system, job)

    assert completed.returncode == 2
    assert result["code"] == "UNEXPECTED_JOB_FIELDS"

    assert_unchanged(system)


# ------------------------------------------------------------
# 5. Transactional receipt replay protection
# ------------------------------------------------------------

def test_consumed_receipt_cannot_be_replayed(system):

    job = make_job(system)

    first_process, first_result = call_worker(system, job)

    assert first_process.returncode == 0
    assert first_result["ok"] is True

    assert_committed(system, job)

    # Exact same receipt, request and nonce.
    second_process, second_result = call_worker(system, job)

    assert second_process.returncode == 2
    assert second_result["code"] == "RECEIPT_REPLAYED"

    # Replay must not alter the original committed state or audit.
    state = read_worker_state(system)

    assert state["plant"] == system["good_plant"]
    assert state["twin"] == system["good_twin"]

    assert len(state["tx_rows"]) == 1
    assert len(state["receipt_rows"]) == 1
    assert len(state["audit_rows"]) == 1


# ------------------------------------------------------------
# 6. Real OS subprocess termination and SQLite recovery
# ------------------------------------------------------------

@pytest.mark.parametrize(
    ("fault", "expected_commit"),
    [
        ("during_apply_crash", False),
        ("before_commit_crash", False),
        ("after_commit_crash", True),
    ],
)
def test_os_crash_preserves_atomic_transaction(
    system,
    fault,
    expected_commit,
):

    job = make_job(system)

    completed, _ = call_worker(
        system,
        job,
        fault=fault,
    )

    # os._exit(137) terminates the actual independent worker process.
    assert completed.returncode == 137

    # A fresh process independently opens the database.
    if expected_commit:
        assert_committed(system, job)
    else:
        assert_unchanged(system)


# ------------------------------------------------------------
# 7. Fault injection must be explicitly enabled
# ------------------------------------------------------------

def test_fault_injection_disabled_by_default(system):

    config = json.loads(
        system["config_path"].read_text(encoding="utf-8")
    )

    config["allow_fault_injection"] = False

    system["config_path"].write_text(
        json.dumps(config, indent=2),
        encoding="utf-8",
    )

    job = make_job(system)

    completed, result = call_worker(
        system,
        job,
        fault="after_commit_crash",
    )

    assert completed.returncode == 2
    assert result["code"] == "FAULT_INJECTION_NOT_CONFIGURED"

    assert_unchanged(system)
