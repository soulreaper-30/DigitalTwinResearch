"""Standalone subprocess worker for real Stage 5 V2.1.1 crash/restart durability tests.

Persists plant_state, twin_state, recovery_tx, AND hash-chained audit_log rows inside
ONE single SQLite BEGIN IMMEDIATE transaction. Invoked as a separate OS process and
optionally killed with os._exit(137) before returning to simulate hard process termination.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _sha256_dict(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS state_kv (name TEXT PRIMARY KEY, json_val TEXT NOT NULL)")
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


def execute_worker_job(job: dict[str, Any]) -> dict[str, Any]:
    db_path = Path(job["db_path"])
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    ensure_schema(conn)

    mode = job["mode"]
    if mode == "verify":
        p = json.loads(conn.execute("SELECT json_val FROM state_kv WHERE name='plant'").fetchone()[0])
        t = json.loads(conn.execute("SELECT json_val FROM state_kv WHERE name='twin'").fetchone()[0])
        tx_rows = conn.execute("SELECT tx_id, status, snapshot_id, after_state_digest FROM recovery_tx").fetchall()
        aud_rows = conn.execute("SELECT seq, tx_id, event_type, prev_hash, event_hash, payload_json, created_at_utc FROM durable_audit ORDER BY seq").fetchall()
        conn.close()
        return {"plant": p, "twin": t, "tx_rows": tx_rows, "audit_rows": aud_rows}

    # Mode: recover (single BEGIN IMMEDIATE transaction)
    inject = job.get("inject")
    new_p = job["new_plant"]
    new_t = job["new_twin"]
    now_s = datetime.now(timezone.utc).isoformat()
    try:
        conn.execute("BEGIN IMMEDIATE")
        cur_p = json.loads(conn.execute("SELECT json_val FROM state_kv WHERE name='plant'").fetchone()[0])
        cur_t = json.loads(conn.execute("SELECT json_val FROM state_kv WHERE name='twin'").fetchone()[0])
        before_dg = _sha256_dict({"plant": cur_p, "twin": cur_t})
        after_dg = _sha256_dict({"plant": new_p, "twin": new_t})

        last_aud = conn.execute("SELECT seq, event_hash FROM durable_audit ORDER BY seq DESC LIMIT 1").fetchone()
        next_seq = (last_aud[0] + 1) if last_aud else 1
        prev_hash = last_aud[1] if last_aud else ("0" * 64)

        conn.execute(
            "INSERT INTO recovery_tx VALUES (?, ?, ?, ?, ?, ?, 'IN_PROGRESS', ?, ?, ?, ?)",
            (job["tx_id"], job["request_id"], job["proposal_digest"], job["auth_decision"],
             job["snapshot_id"], job["snapshot_digest"], before_dg, after_dg, job["policy_version"], now_s),
        )
        conn.execute("INSERT OR REPLACE INTO state_kv VALUES ('plant', ?)", (json.dumps(new_p, sort_keys=True),))
        if inject == "during_apply_crash":
            # Simulate hard process crash mid-transaction before COMMIT!
            os._exit(137)
        conn.execute("INSERT OR REPLACE INTO state_kv VALUES ('twin', ?)", (json.dumps(new_t, sort_keys=True),))
        if inject == "before_commit_crash":
            os._exit(137)

        payload_obj = {
            "tx_id": job["tx_id"],
            "request_id": job["request_id"],
            "snapshot_id": job["snapshot_id"],
            "before_state_digest": before_dg,
            "after_state_digest": after_dg,
            "status": "COMMITTED",
        }
        ev_body = {
            "seq": next_seq,
            "tx_id": job["tx_id"],
            "event_type": "RECOVERY_COMMITTED",
            "prev_hash": prev_hash,
            "payload": payload_obj,
            "created_at_utc": now_s,
        }
        ev_hash = _sha256_dict(ev_body)
        conn.execute(
            "INSERT INTO durable_audit VALUES (?, ?, 'RECOVERY_COMMITTED', ?, ?, ?, ?)",
            (next_seq, job["tx_id"], prev_hash, ev_hash, json.dumps(payload_obj, sort_keys=True), now_s),
        )
        conn.execute("UPDATE recovery_tx SET status='COMMITTED' WHERE tx_id=?", (job["tx_id"],))
        conn.execute("COMMIT")
    except Exception as exc:  # noqa: BLE001
        conn.execute("ROLLBACK")
        conn.close()
        return {"ok": False, "error": str(exc)}

    if inject == "after_commit_crash":
        # Committed durably to SQLite, then process dies BEFORE returning success!
        os._exit(137)

    conn.close()
    return {"ok": True, "tx_id": job["tx_id"], "status": "COMMITTED"}


def main() -> None:
    job = json.loads(sys.stdin.read())
    res = execute_worker_job(job)
    sys.stdout.write(json.dumps(res))


if __name__ == "__main__":
    main()
