
"""V2.1.2 independently verifying, single-use, transactional recovery worker.

Security boundaries:
- Worker configuration is supplied separately from the untrusted job.
- The job cannot select its database path, trust anchors, snapshot roots,
  or replacement plant/twin state.
- Stage 4 execution receipts and snapshot manifests are independently
  verified using worker-configured public keys.
- Receipt ID, nonce and request ID are consumed transactionally.
- Receipt consumption, recovery state, transaction record and success
  audit entry are committed in one SQLite transaction.

LIMITATION:
This is a Windows-compatible offline SIL research implementation.
The configuration and trust-store file still require trusted provisioning
and OS-level protection. It is not a production process-isolation boundary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sqlite3
import sys

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dtsec.v2.crypto import sha256_hex, verify_signature
from dtsec.v2_1_2.execution_receipt import (
    ExecutionReceiptError,
    RECEIPT_ENVIRONMENT,
    verify_execution_receipt,
)


EXPECTED_SNAPSHOT_FILES = (
    "plant_state.json",
    "twin_state.json",
)

FAULT_INJECTIONS = {
    "during_apply_crash",
    "before_commit_crash",
    "after_commit_crash",
}

JOB_REQUIRED_FIELDS = {
    "mode",
    "receipt",
    "request_id",
    "request_digest",
    "proposal_digest",
    "snapshot_id",
    "snapshot_digest",
}

JOB_ALLOWED_FIELDS = JOB_REQUIRED_FIELDS | {"inject"}

SNAPSHOT_ID_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
)


class WorkerError(RuntimeError):
    """Controlled fail-closed recovery worker error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _require_nonempty(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise WorkerError(
            "INVALID_JOB_FIELD",
            f"{field} must be a non-empty string.",
        )
    return value


def _resolve_existing_directory(value: Any, field: str) -> Path:
    raw = Path(_require_nonempty(value, field))

    if not raw.is_absolute():
        raise WorkerError(
            "INVALID_TRUSTED_PATH",
            f"{field} must be an absolute path.",
        )

    if raw.is_symlink():
        raise WorkerError(
            "SYMLINK_REJECTED",
            f"{field} cannot be a symbolic link.",
        )

    try:
        resolved = raw.resolve(strict=True)
    except OSError as exc:
        raise WorkerError(
            "TRUSTED_DIRECTORY_MISSING",
            f"{field} cannot be resolved: {exc}",
        ) from exc

    if not resolved.is_dir():
        raise WorkerError(
            "INVALID_TRUSTED_DIRECTORY",
            f"{field} is not a directory.",
        )

    return resolved


def _load_worker_config(config_path: str | Path) -> dict[str, Any]:
    """Load worker-controlled paths and trust anchors separately from stdin."""

    raw_path = Path(config_path)

    if not raw_path.is_absolute():
        raise WorkerError(
            "CONFIG_PATH_NOT_ABSOLUTE",
            "Worker configuration path must be absolute.",
        )

    if raw_path.is_symlink():
        raise WorkerError(
            "CONFIG_SYMLINK_REJECTED",
            "Worker configuration cannot be a symbolic link.",
        )

    try:
        resolved_config = raw_path.resolve(strict=True)
        data = json.loads(resolved_config.read_text(encoding="utf-8"))
    except Exception as exc:
        raise WorkerError(
            "CONFIG_LOAD_FAILED",
            str(exc),
        ) from exc

    if not isinstance(data, dict):
        raise WorkerError(
            "INVALID_CONFIG",
            "Worker configuration must be a JSON object.",
        )

    required = {
        "database_root",
        "database_path",
        "snapshot_root",
        "manifest_root",
        "receipt_issuers",
        "snapshot_signers",
        "environment_id",
        "policy_version",
    }

    missing = required - set(data)

    if missing:
        raise WorkerError(
            "CONFIG_FIELDS_MISSING",
            f"Missing configuration fields: {sorted(missing)}",
        )
    policy_version = _require_nonempty(
        data["policy_version"],
        "policy_version",
    )

    db_root = _resolve_existing_directory(
        data["database_root"], "database_root"
    )
    snapshot_root = _resolve_existing_directory(
        data["snapshot_root"], "snapshot_root"
    )
    manifest_root = _resolve_existing_directory(
        data["manifest_root"], "manifest_root"
    )

    db_raw = Path(_require_nonempty(
        data["database_path"], "database_path"
    ))

    if not db_raw.is_absolute():
        db_raw = resolved_config.parent / db_raw

    if db_raw.is_symlink():
        raise WorkerError(
            "DATABASE_SYMLINK_REJECTED",
            "Database file cannot be a symbolic link.",
        )

    try:
        db_path = db_raw.resolve(strict=True)
    except OSError as exc:
        raise WorkerError(
            "DATABASE_MISSING",
            f"Configured database does not exist: {exc}",
        ) from exc

    if not db_path.is_file() or db_path.parent != db_root:
        raise WorkerError(
            "DATABASE_PATH_OUTSIDE_ROOT",
            "Database must be a direct file under the configured database root.",
        )

    receipt_issuers = data["receipt_issuers"]
    snapshot_signers = data["snapshot_signers"]

    for name, registry in (
        ("receipt_issuers", receipt_issuers),
        ("snapshot_signers", snapshot_signers),
    ):
        if not isinstance(registry, dict) or not registry:
            raise WorkerError(
                "INVALID_TRUST_REGISTRY",
                f"{name} must be a non-empty object.",
            )

        for key_id, public_key in registry.items():
            if (
                not isinstance(key_id, str)
                or not key_id.strip()
                or not isinstance(public_key, str)
                or not public_key.strip()
            ):
                raise WorkerError(
                    "INVALID_TRUST_REGISTRY_ENTRY",
                    f"Invalid entry in {name}.",
                )

    environment_id = _require_nonempty(
        data["environment_id"], "environment_id"
    )

    tolerance = data.get("level_tolerance_m", 0.05)

    if (
        isinstance(tolerance, bool)
        or not isinstance(tolerance, (int, float))
        or not math.isfinite(float(tolerance))
        or tolerance < 0
    ):
        raise WorkerError(
            "INVALID_TOLERANCE",
            "level_tolerance_m must be a finite non-negative number.",
        )

    return {
        **data,
        "_config_path": resolved_config,
        "_database_root": db_root,
        "_database_path": db_path,
        "_snapshot_root": snapshot_root,
        "_manifest_root": manifest_root,
        "_receipt_issuers": receipt_issuers,
        "_snapshot_signers": snapshot_signers,
        "_environment_id": environment_id,
        "_level_tolerance_m": float(tolerance),
        "_policy_version": policy_version,
    }


def _validate_snapshot_id(snapshot_id: str) -> None:
    if (
        not SNAPSHOT_ID_PATTERN.fullmatch(snapshot_id)
        or snapshot_id in {".", ".."}
    ):
        raise WorkerError(
            "INVALID_SNAPSHOT_ID",
            "Snapshot identifier contains invalid path characters.",
        )


def _direct_child(
    root: Path,
    child_name: str,
    *,
    expected_directory: bool,
) -> Path:
    """Resolve one direct child while rejecting symlinks and escapes."""

    candidate = root / child_name

    if candidate.is_symlink():
        raise WorkerError(
            "SNAPSHOT_SYMLINK_REJECTED",
            f"Symbolic link rejected: {child_name}",
        )

    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise WorkerError(
            "SNAPSHOT_PATH_MISSING",
            f"Required path is missing: {child_name}",
        ) from exc

    if resolved.parent != root:
        raise WorkerError(
            "SNAPSHOT_PATH_ESCAPE",
            f"Path escaped its configured root: {child_name}",
        )

    valid = resolved.is_dir() if expected_directory else resolved.is_file()

    if not valid:
        raise WorkerError(
            "SNAPSHOT_PATH_TYPE_INVALID",
            f"Unexpected path type: {child_name}",
        )

    return resolved


def _check_dual_state(
    plant: dict[str, Any],
    twin: dict[str, Any],
    tolerance: float,
) -> bool:
    """Check pump-state and tank-level agreement between plant and twin."""

    if not isinstance(plant, dict) or not isinstance(twin, dict):
        return False

    if plant.get("pump_status") != twin.get("estimated_pump_status"):
        return False

    p_levels = plant.get("tank_levels_m")
    t_levels = twin.get("estimated_tank_levels_m")

    if not isinstance(p_levels, dict) or not isinstance(t_levels, dict):
        return False

    if not p_levels or set(p_levels) != set(t_levels):
        return False

    for key in p_levels:
        try:
            p_value = float(p_levels[key])
            t_value = float(t_levels[key])
        except (TypeError, ValueError):
            return False

        if not math.isfinite(p_value) or not math.isfinite(t_value):
            return False

        if abs(p_value - t_value) > tolerance:
            return False

    return True


def _load_and_verify_snapshot(
    *,
    config: dict[str, Any],
    snapshot_id: str,
    expected_snapshot_digest: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load a separately signed manifest and verify both snapshot files."""

    _validate_snapshot_id(snapshot_id)

    snapshot_dir = _direct_child(
        config["_snapshot_root"],
        snapshot_id,
        expected_directory=True,
    )

    manifest_name = f"{snapshot_id}.signed_manifest.json"

    manifest_path = _direct_child(
        config["_manifest_root"],
        manifest_name,
        expected_directory=False,
    )

    try:
        manifest_env = json.loads(
            manifest_path.read_text(encoding="utf-8")
        )
    except Exception as exc:
        raise WorkerError(
            "MANIFEST_READ_FAILED",
            str(exc),
        ) from exc

    if (
        not isinstance(manifest_env, dict)
        or set(manifest_env) != {"body", "signature_b64"}
    ):
        raise WorkerError(
            "INVALID_MANIFEST_ENVELOPE",
            "Signed snapshot manifest has an invalid structure.",
        )

    body = manifest_env["body"]
    signature = manifest_env["signature_b64"]

    expected_body_fields = {
        "schema_version",
        "snapshot_id",
        "version",
        "environment_id",
        "created_at_utc",
        "twin_config_hash",
        "expected_files",
        "file_hashes",
        "key_id",
        "trust_root_note",
    }

    if (
        not isinstance(body, dict)
        or set(body) != expected_body_fields
    ):
        raise WorkerError(
            "INVALID_MANIFEST_BODY",
            "Snapshot manifest fields do not match the expected schema.",
        )

    if body["snapshot_id"] != snapshot_id:
        raise WorkerError(
            "MANIFEST_SNAPSHOT_ID_MISMATCH",
            "Manifest snapshot ID does not match the request.",
        )

    version = body["version"]

    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise WorkerError(
            "INVALID_SNAPSHOT_VERSION",
            "Snapshot version must be a positive integer.",
        )

    if body["environment_id"] != config["_environment_id"]:
        raise WorkerError(
            "SNAPSHOT_ENVIRONMENT_MISMATCH",
            "Snapshot environment does not match the worker configuration.",
        )

    expected_schema = config.get("snapshot_schema_version")

    if expected_schema is not None:
        if body["schema_version"] != expected_schema:
            raise WorkerError(
                "SNAPSHOT_SCHEMA_MISMATCH",
                "Snapshot schema version is not trusted.",
            )

    expected_config_hash = config.get("twin_config_hash")

    if expected_config_hash is not None:
        if body["twin_config_hash"] != expected_config_hash:
            raise WorkerError(
                "TWIN_CONFIG_HASH_MISMATCH",
                "Snapshot twin configuration hash does not match.",
            )

    try:
        created = datetime.fromisoformat(
            body["created_at_utc"].replace("Z", "+00:00")
        )
        if created.tzinfo is None or created.utcoffset() is None:
            raise ValueError("Timezone is missing.")
    except Exception as exc:
        raise WorkerError(
            "INVALID_MANIFEST_TIMESTAMP",
            str(exc),
        ) from exc

    key_id = body["key_id"]
    if not isinstance(key_id, str):
        raise WorkerError(
            "INVALID_SNAPSHOT_SIGNER",
            "Manifest signer identifier must be a string.",
        )

    trusted_snapshot_key = config["_snapshot_signers"].get(key_id)

    if not trusted_snapshot_key:
        raise WorkerError(
            "UNTRUSTED_SNAPSHOT_SIGNER",
            "Snapshot signer is not in the worker trust registry.",
        )

    if not isinstance(signature, str) or not verify_signature(
        body,
        signature,
        trusted_snapshot_key,
    ):
        raise WorkerError(
            "INVALID_SNAPSHOT_SIGNATURE",
            "Snapshot manifest signature verification failed.",
        )

    expected_files = body["expected_files"]

    if (
        not isinstance(expected_files, list)
        or sorted(expected_files) != sorted(EXPECTED_SNAPSHOT_FILES)
    ):
        raise WorkerError(
            "INVALID_SNAPSHOT_FILE_SET",
            "Manifest must specify exactly the plant and twin state files.",
        )

    actual_entries = list(snapshot_dir.iterdir())

    if any(entry.is_symlink() or not entry.is_file() for entry in actual_entries):
        raise WorkerError(
            "SNAPSHOT_DIRECTORY_CONTAINS_UNSAFE_ENTRIES",
            "Snapshot directory contains a symlink or non-file entry.",
        )

    actual_names = sorted(entry.name for entry in actual_entries)

    if actual_names != sorted(EXPECTED_SNAPSHOT_FILES):
        raise WorkerError(
            "SNAPSHOT_FILE_SET_MISMATCH",
            "Actual snapshot files do not match the signed manifest.",
        )

    expected_hashes = body["file_hashes"]

    if (
        not isinstance(expected_hashes, dict)
        or set(expected_hashes) != set(EXPECTED_SNAPSHOT_FILES)
    ):
        raise WorkerError(
            "INVALID_FILE_HASH_MANIFEST",
            "Snapshot file hash mapping is invalid.",
        )

    file_bytes: dict[str, bytes] = {}

    for filename in EXPECTED_SNAPSHOT_FILES:
        file_path = _direct_child(
            snapshot_dir,
            filename,
            expected_directory=False,
        )

        try:
            raw = file_path.read_bytes()
        except OSError as exc:
            raise WorkerError(
                "SNAPSHOT_FILE_READ_FAILED",
                f"{filename}: {exc}",
            ) from exc

        actual_hash = hashlib.sha256(raw).hexdigest()

        if actual_hash != expected_hashes[filename]:
            raise WorkerError(
                "SNAPSHOT_FILE_HASH_MISMATCH",
                filename,
            )

        file_bytes[filename] = raw

    try:
        plant = json.loads(file_bytes["plant_state.json"])
        twin = json.loads(file_bytes["twin_state.json"])
    except Exception as exc:
        raise WorkerError(
            "SNAPSHOT_JSON_INVALID",
            str(exc),
        ) from exc

    if not isinstance(plant, dict) or not isinstance(twin, dict):
        raise WorkerError(
            "SNAPSHOT_STATE_NOT_OBJECT",
            "Plant and twin state must both be JSON objects.",
        )

    if twin.get("twin_config_hash", "") != body["twin_config_hash"]:
        raise WorkerError(
            "SNAPSHOT_TWIN_CONFIG_MISMATCH",
            "Twin payload configuration hash differs from the signed manifest.",
        )

    if not _check_dual_state(
        plant,
        twin,
        config["_level_tolerance_m"],
    ):
        raise WorkerError(
            "INCONSISTENT_SNAPSHOT",
            "Plant and twin snapshot states are inconsistent.",
        )

    computed_snapshot_digest = sha256_hex({
        "plant": plant,
        "twin": twin,
    })

    if computed_snapshot_digest != expected_snapshot_digest:
        raise WorkerError(
            "SNAPSHOT_DIGEST_MISMATCH",
            "Snapshot payload digest does not match the signed receipt binding.",
        )

    return plant, twin


def _open_database(config: dict[str, Any]) -> sqlite3.Connection:
    conn = sqlite3.connect(
        str(config["_database_path"]),
        timeout=15.0,
        isolation_level=None,
    )
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create V2.1.2 receipt-consumption and compatible audit tables."""

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS state_kv (
            name TEXT PRIMARY KEY,
            json_val TEXT NOT NULL
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS recovery_tx (
            tx_id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            proposal_digest TEXT NOT NULL,
            auth_decision TEXT NOT NULL,
            snapshot_id TEXT NOT NULL,
            snapshot_digest TEXT NOT NULL,
            status TEXT NOT NULL,
            before_state_digest TEXT NOT NULL,
            after_state_digest TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS durable_audit (
            seq INTEGER PRIMARY KEY,
            tx_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at_utc TEXT NOT NULL
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS receipt_consumption (
            receipt_id TEXT PRIMARY KEY,
            nonce TEXT NOT NULL UNIQUE,
            request_id TEXT NOT NULL UNIQUE,
            request_digest TEXT NOT NULL,
            snapshot_id TEXT NOT NULL,
            consumed_at_utc TEXT NOT NULL
        )
        """
    )


def _read_state(conn: sqlite3.Connection) -> tuple[dict[str, Any], dict[str, Any]]:
    plant_row = conn.execute(
        "SELECT json_val FROM state_kv WHERE name='plant'"
    ).fetchone()

    twin_row = conn.execute(
        "SELECT json_val FROM state_kv WHERE name='twin'"
    ).fetchone()

    if plant_row is None or twin_row is None:
        raise WorkerError(
            "INITIAL_STATE_MISSING",
            "Database must contain seeded plant and twin states.",
        )

    try:
        plant = json.loads(plant_row[0])
        twin = json.loads(twin_row[0])
    except Exception as exc:
        raise WorkerError(
            "DATABASE_STATE_INVALID",
            str(exc),
        ) from exc

    if not isinstance(plant, dict) or not isinstance(twin, dict):
        raise WorkerError(
            "DATABASE_STATE_INVALID",
            "Persisted plant and twin states must be JSON objects.",
        )

    return plant, twin


def _append_success_audit(
    conn: sqlite3.Connection,
    *,
    tx_id: str,
    payload: dict[str, Any],
    timestamp: str,
) -> str:
    last = conn.execute(
        "SELECT seq, event_hash FROM durable_audit ORDER BY seq DESC LIMIT 1"
    ).fetchone()

    next_seq = (int(last[0]) + 1) if last else 1
    prev_hash = str(last[1]) if last else ("0" * 64)

    audit_body = {
        "seq": next_seq,
        "tx_id": tx_id,
        "event_type": "RECOVERY_COMMITTED",
        "prev_hash": prev_hash,
        "payload": payload,
        "created_at_utc": timestamp,
    }

    event_hash = sha256_hex(audit_body)

    conn.execute(
        """
        INSERT INTO durable_audit
        (seq, tx_id, event_type, prev_hash, event_hash, payload_json, created_at_utc)
        VALUES (?, ?, 'RECOVERY_COMMITTED', ?, ?, ?, ?)
        """,
        (
            next_seq,
            tx_id,
            prev_hash,
            event_hash,
            json.dumps(payload, sort_keys=True, ensure_ascii=False),
            timestamp,
        ),
    )

    return event_hash


def _verify_mode(config: dict[str, Any]) -> dict[str, Any]:
    """Read-only verification interface for independent subprocess checks."""

    conn = _open_database(config)

    try:
        plant, twin = _read_state(conn)

        tx_rows = conn.execute(
            """
            SELECT tx_id, request_id, status, snapshot_id,
                   snapshot_digest, after_state_digest
            FROM recovery_tx ORDER BY rowid
            """
        ).fetchall()

        receipt_rows = conn.execute(
            """
            SELECT receipt_id, nonce, request_id, request_digest,
                   snapshot_id, consumed_at_utc
            FROM receipt_consumption ORDER BY rowid
            """
        ).fetchall()

        audit_rows = conn.execute(
            """
            SELECT seq, tx_id, event_type, prev_hash, event_hash,
                   payload_json, created_at_utc
            FROM durable_audit ORDER BY seq
            """
        ).fetchall()

        return {
            "ok": True,
            "plant": plant,
            "twin": twin,
            "tx_rows": tx_rows,
            "receipt_rows": receipt_rows,
            "audit_rows": audit_rows,
        }
    finally:
        conn.close()


def _validate_job(job: Any) -> dict[str, Any]:
    if not isinstance(job, dict):
        raise WorkerError(
            "INVALID_JOB",
            "Worker input must be a JSON object.",
        )

    if job.get("mode") == "verify":
        if set(job) != {"mode"}:
            raise WorkerError(
                "INVALID_VERIFY_JOB",
                "Read-only verification accepts only the mode field.",
            )
        return job

    if job.get("mode") != "recover":
        raise WorkerError(
            "INVALID_MODE",
            "Supported worker modes are recover and verify.",
        )

    missing = JOB_REQUIRED_FIELDS - set(job)
    unexpected = set(job) - JOB_ALLOWED_FIELDS

    if missing:
        raise WorkerError(
            "JOB_FIELDS_MISSING",
            f"Missing job fields: {sorted(missing)}",
        )

    if unexpected:
        raise WorkerError(
            "UNEXPECTED_JOB_FIELDS",
            f"Caller-supplied fields are not accepted: {sorted(unexpected)}",
        )

    for field in (
        "request_id",
        "request_digest",
        "proposal_digest",
        "snapshot_id",
        "snapshot_digest",
    ):
        _require_nonempty(job[field], field)

    if "inject" in job:
        raise WorkerError(
            "FAULT_INJECTION_DISABLED",
            "Fault injection must be supplied only through the explicit test mode.",
        )

    return job


def run_recovery_job(
    *,
    config: dict[str, Any],
    job: dict[str, Any],
    inject_fault: str | None = None,
) -> dict[str, Any]:
    """Verify the complete authorization and snapshot before database mutation."""

    job = _validate_job(job)

    if job["mode"] == "verify":
        return _verify_mode(config)

    if inject_fault is not None:
        if not config.get("allow_fault_injection", False):
            raise WorkerError(
                "FAULT_INJECTION_NOT_CONFIGURED",
                "This worker configuration does not permit test fault injection.",
            )

        if inject_fault not in FAULT_INJECTIONS:
            raise WorkerError(
                "UNKNOWN_FAULT_INJECTION",
                "Unsupported fault injection point.",
            )

    try:
        verified_receipt = verify_execution_receipt(
            envelope=job["receipt"],
            trusted_issuers=config["_receipt_issuers"],
            expected_request_id=job["request_id"],
            expected_request_digest=job["request_digest"],
            expected_proposal_digest=job["proposal_digest"],
            expected_policy_version=config["_policy_version"],
            expected_snapshot_id=job["snapshot_id"],
            expected_snapshot_digest=job["snapshot_digest"],
        )
    except ExecutionReceiptError as exc:
        raise WorkerError(exc.code, str(exc)) from exc

    if verified_receipt["environment"] != RECEIPT_ENVIRONMENT:
        raise WorkerError(
            "RECEIPT_ENVIRONMENT_MISMATCH",
            "Receipt is not valid for the simulation-only worker.",
        )

    # Load and verify the actual signed files. Never accept caller-provided
    # replacement plant/twin objects.
    new_plant, new_twin = _load_and_verify_snapshot(
        config=config,
        snapshot_id=job["snapshot_id"],
        expected_snapshot_digest=job["snapshot_digest"],
    )

    conn = _open_database(config)
    timestamp = _utc_now_iso()

    try:
        ensure_schema(conn)

        conn.execute("BEGIN IMMEDIATE")

        # Recheck replay state inside the same transaction as the mutation.
        existing = conn.execute(
            """
            SELECT receipt_id FROM receipt_consumption
            WHERE receipt_id = ? OR nonce = ? OR request_id = ?
            """,
            (
                verified_receipt["receipt_id"],
                verified_receipt["nonce"],
                verified_receipt["request_id"],
            ),
        ).fetchone()

        if existing is not None:
            raise WorkerError(
                "RECEIPT_REPLAYED",
                "Receipt ID, nonce or request ID has already been consumed.",
            )

        old_plant, old_twin = _read_state(conn)

        before_digest = sha256_hex({
            "plant": old_plant,
            "twin": old_twin,
        })

        after_digest = sha256_hex({
            "plant": new_plant,
            "twin": new_twin,
        })

        receipt_id = verified_receipt["receipt_id"]
        tx_id = f"TX-{receipt_id}"

        # First consume the receipt. This INSERT is rolled back together
        # with every state change if the transaction fails.
        conn.execute(
            """
            INSERT INTO receipt_consumption
            (receipt_id, nonce, request_id, request_digest,
             snapshot_id, consumed_at_utc)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                receipt_id,
                verified_receipt["nonce"],
                verified_receipt["request_id"],
                verified_receipt["request_digest"],
                verified_receipt["snapshot_id"],
                timestamp,
            ),
        )

        conn.execute(
            """
            INSERT INTO recovery_tx
            (tx_id, request_id, proposal_digest, auth_decision,
             snapshot_id, snapshot_digest, status,
             before_state_digest, after_state_digest,
             policy_version, updated_at_utc)
            VALUES (?, ?, ?, ?, ?, ?, 'COMMITTED', ?, ?, ?, ?)
            """,
            (
                tx_id,
                verified_receipt["request_id"],
                verified_receipt["proposal_digest"],
                verified_receipt["opa_reason_code"],
                verified_receipt["snapshot_id"],
                verified_receipt["snapshot_digest"],
                before_digest,
                after_digest,
                verified_receipt["policy_version"],
                timestamp,
            ),
        )

        conn.execute(
            """
            INSERT INTO state_kv(name, json_val)
            VALUES ('plant', ?)
            ON CONFLICT(name) DO UPDATE SET json_val=excluded.json_val
            """,
            (
                json.dumps(
                    new_plant,
                    sort_keys=True,
                    ensure_ascii=False,
                ),
            ),
        )

        if inject_fault == "during_apply_crash":
            os._exit(137)

        conn.execute(
            """
            INSERT INTO state_kv(name, json_val)
            VALUES ('twin', ?)
            ON CONFLICT(name) DO UPDATE SET json_val=excluded.json_val
            """,
            (
                json.dumps(
                    new_twin,
                    sort_keys=True,
                    ensure_ascii=False,
                ),
            ),
        )

        audit_payload = {
            "receipt_id": receipt_id,
            "request_id": verified_receipt["request_id"],
            "request_digest": verified_receipt["request_digest"],
            "proposal_digest": verified_receipt["proposal_digest"],
            "snapshot_id": verified_receipt["snapshot_id"],
            "snapshot_digest": verified_receipt["snapshot_digest"],
            "policy_version": verified_receipt["policy_version"],
            "before_state_digest": before_digest,
            "after_state_digest": after_digest,
        }

        audit_hash = _append_success_audit(
            conn,
            tx_id=tx_id,
            payload=audit_payload,
            timestamp=timestamp,
        )

        if inject_fault == "before_commit_crash":
            os._exit(137)

        conn.execute("COMMIT")

        if inject_fault == "after_commit_crash":
            os._exit(137)

        return {
            "ok": True,
            "code": "RECOVERY_COMMITTED",
            "tx_id": tx_id,
            "receipt_id": receipt_id,
            "request_id": verified_receipt["request_id"],
            "snapshot_id": verified_receipt["snapshot_id"],
            "before_state_digest": before_digest,
            "after_state_digest": after_digest,
            "audit_head": audit_hash,
            "state_mutated": True,
            "receipt_consumed": True,
        }

    except WorkerError:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise

    except sqlite3.IntegrityError as exc:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise WorkerError(
            "RECEIPT_REPLAYED_OR_DATABASE_CONFLICT",
            str(exc),
        ) from exc

    except Exception as exc:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise WorkerError(
            "RECOVERY_TRANSACTION_FAILED",
            str(exc),
        ) from exc

    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="V2.1.2 independently verifying recovery worker."
    )
    parser.add_argument(
        "--config",
        required=True,
        help="Absolute path to worker-controlled trust and storage configuration.",
    )
    parser.add_argument(
        "--test-fault",
        choices=sorted(FAULT_INJECTIONS),
        default=None,
        help="Test-only process termination injection; requires explicit config permission.",
    )

    args = parser.parse_args()

    try:
        config = _load_worker_config(args.config)

        raw_job = sys.stdin.read()
        job = json.loads(raw_job)

        result = run_recovery_job(
            config=config,
            job=job,
            inject_fault=args.test_fault,
        )

        sys.stdout.write(json.dumps(result, ensure_ascii=False))
        sys.stdout.write("\n")
        return 0

    except WorkerError as exc:
        sys.stdout.write(json.dumps({
            "ok": False,
            "code": exc.code,
            "error": str(exc),
            "state_mutated": False,
        }))
        sys.stdout.write("\n")
        return 2

    except Exception as exc:
        sys.stdout.write(json.dumps({
            "ok": False,
            "code": "WORKER_FAILURE",
            "error": str(exc),
            "state_mutated": False,
        }))
        sys.stdout.write("\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
