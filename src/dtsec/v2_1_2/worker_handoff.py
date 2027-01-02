
"""V2.1.2 Stage 5 subprocess handoff and independent verification."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys

from dataclasses import dataclass
from pathlib import Path
from typing import Any
from dtsec.v2_1_2.recovery_worker import ensure_schema
from dtsec.v2 import V2_SCHEMA_VERSION
from dtsec.v2_1_2.authorization import (
    Tier4AuthorizationResult,
    VerifiedSnapshot,
    ExecutionReceiptHandoff,
)


RECOVERY_JOB_FIELDS = {
    "mode",
    "receipt",
    "request_id",
    "request_digest",
    "proposal_digest",
    "snapshot_id",
    "snapshot_digest",
}


@dataclass(frozen=True)
class WorkerInvocation:
    returncode: int
    payload: dict[str, Any]
    stdout: str
    stderr: str


def seed_worker_database(
    database_path: Path,
    plant: dict[str, Any],
    twin: dict[str, Any],
) -> None:
    """Create initial virtual state without overwriting an existing DB."""

    database_path = database_path.resolve()
    database_path.parent.mkdir(parents=True, exist_ok=True)

    if database_path.exists():
        raise FileExistsError(
            f"Refusing to overwrite existing database: {database_path}"
        )

    if not isinstance(plant, dict) or not isinstance(twin, dict):
        raise ValueError("Initial plant and twin states must be objects.")

    conn = sqlite3.connect(str(database_path))

    try:
        from dtsec.v2_1_2.recovery_worker import ensure_schema

        ensure_schema(conn)

        conn.executemany(
            """
            INSERT INTO state_kv(name, json_val)
            VALUES (?, ?)
            """,
            [
                (
                    "plant",
                    json.dumps(
                        plant,
                        sort_keys=True,
                        ensure_ascii=False,
                    ),
                ),
                (
                    "twin",
                    json.dumps(
                        twin,
                        sort_keys=True,
                        ensure_ascii=False,
                    ),
                ),
            ],
        )

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()
def create_worker_config(
    *,
    config_path: Path,
    database_path: Path,
    snapshot_root: Path,
    manifest_root: Path,
    receipt_handoff: ExecutionReceiptHandoff,
    snapshot_signer_id: str,
    snapshot_signer_public_key: str,
    twin_config_hash: str,
    policy_version: str = "2.1.2",
    tolerance: float = 0.05,
    allow_fault_injection: bool = False,
) -> Path:
    """Create the worker-controlled trust and storage configuration."""

    database_path = database_path.resolve(strict=True)
    database_root = database_path.parent

    snapshot_root = snapshot_root.resolve(strict=True)
    manifest_root = manifest_root.resolve(strict=True)

    if not database_path.is_file():
        raise ValueError("Configured database is not a file.")

    if not receipt_handoff.issuer_key_id:
        raise ValueError("Receipt issuer ID is missing.")

    if not snapshot_signer_id or not snapshot_signer_public_key:
        raise ValueError("Snapshot signer identity is missing.")

    if not twin_config_hash:
        raise ValueError("Twin configuration hash is missing.")

    if tolerance < 0:
        raise ValueError("Tolerance cannot be negative.")
    if not isinstance(allow_fault_injection, bool):
        raise ValueError("allow_fault_injection must be boolean.")
    config = {
        "database_root": str(database_root),
        "database_path": str(database_path),
        "snapshot_root": str(snapshot_root),
        "manifest_root": str(manifest_root),

        "receipt_issuers": {
            receipt_handoff.issuer_key_id:
                receipt_handoff.issuer_public_key,
        },

        "snapshot_signers": {
            snapshot_signer_id: snapshot_signer_public_key,
        },

        "environment_id": "SIMULATION_ONLY",
        "policy_version": policy_version,
        "level_tolerance_m": tolerance,
        "snapshot_schema_version": V2_SCHEMA_VERSION,
        "twin_config_hash": twin_config_hash,

        # Fault injection is disabled in this normal execution config.
        "allow_fault_injection": allow_fault_injection,
    }

    config_path = config_path.resolve()
    config_path.parent.mkdir(parents=True, exist_ok=True)

    if config_path.exists():
        raise FileExistsError(
            f"Refusing to overwrite worker configuration: {config_path}"
        )

    config_path.write_text(
        json.dumps(config, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    return config_path


def build_recovery_job(
    *,
    authorization: Tier4AuthorizationResult,
    snapshot: VerifiedSnapshot,
    receipt_handoff: ExecutionReceiptHandoff,
) -> dict[str, Any]:
    """Build exactly the worker's accepted seven-field recovery job."""

    if authorization.decision.allow is not True:
        raise ValueError("OPA authorization was not allowed.")

    body = receipt_handoff.verified_body

    request_id = authorization.policy_input["request_id"]
    request_digest = authorization.policy_input["request_digest"]

    expected = {
        "request_id": request_id,
        "request_digest": request_digest,
        "proposal_digest": authorization.proposal_digest,
        "snapshot_id": snapshot.snapshot_id,
        "snapshot_digest": snapshot.snapshot_digest,
        "action": "restore_trusted_snapshot",
        "tier": 4,
        "policy_version": "2.1.2",
    }

    for field, value in expected.items():
        if body.get(field) != value:
            raise ValueError(
                f"Receipt binding mismatch: {field}"
            )

    job = {
        "mode": "recover",
        "receipt": receipt_handoff.receipt,
        "request_id": request_id,
        "request_digest": request_digest,
        "proposal_digest": authorization.proposal_digest,
        "snapshot_id": snapshot.snapshot_id,
        "snapshot_digest": snapshot.snapshot_digest,
    }

    if set(job) != RECOVERY_JOB_FIELDS:
        raise AssertionError("Unexpected recovery job fields.")

    return job


def invoke_worker(
    *,
    config_path: Path,
    job: dict[str, Any],
    project_root: Path | None = None,
    fault: str | None = None,
    timeout_seconds: float = 30.0,
) -> WorkerInvocation:
    """Invoke the independent worker and capture its structured response."""

    config_path = config_path.resolve(strict=True)

    if not config_path.is_absolute():
        raise ValueError("Worker configuration must be absolute.")

    if job.get("mode") == "verify":
        if set(job) != {"mode"}:
            raise ValueError("Verify job must contain only mode.")
    elif job.get("mode") == "recover":
        if set(job) != RECOVERY_JOB_FIELDS:
            raise ValueError("Recovery job has unexpected fields.")
    else:
        raise ValueError("Unsupported worker mode.")

    if fault is not None and job["mode"] != "recover":
        raise ValueError("Fault injection is only valid for recovery jobs.")

    root = (
        project_root.resolve()
        if project_root is not None
        else Path(__file__).resolve().parents[3]
    )

    command = [
        sys.executable,
        "-m",
        "dtsec.v2_1_2.recovery_worker",
        "--config",
        str(config_path),
    ]

    if fault is not None:
        command.extend(["--test-fault", fault])

    completed = subprocess.run(
        command,
        input=json.dumps(job, ensure_ascii=False),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout_seconds,
        cwd=str(root),
        check=False,
    )
    if (
        fault is not None
        and completed.returncode == 137
        and not completed.stdout.strip()
    ):
        # Expected behaviour for deliberate os._exit(137).
        payload = {}
    else:
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                "Recovery worker did not return valid JSON. "
                f"Exit={completed.returncode}; "
                f"stdout={completed.stdout!r}; "
                f"stderr={completed.stderr!r}"
            ) from exc

    if not isinstance(payload, dict):
        raise RuntimeError("Worker response must be a JSON object.")

    return WorkerInvocation(
        returncode=completed.returncode,
        payload=payload,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )