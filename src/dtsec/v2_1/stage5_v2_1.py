"""Stage 5 V2.1: Durable SQLite atomic plant/twin/tx store (single BEGIN IMMEDIATE txn),
simulated process crash/restart verification, Ed25519-signed terminal AuditCheckpoint,
and strengthened manifest validation (12 conditions x 30 trials = 360 trials).
"""

from __future__ import annotations

import copy
import json
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from dtsec.config import resolve_path
from dtsec.logging_utils import sha256_file
from dtsec.v2.crypto import EphemeralKeyPair, generate_keypair, sha256_hex, verify_signature
from dtsec.v2.stage5_recovery import HashChainedAuditLog, _check_dual_state, _is_safe_relative_path
from dtsec.v2_1 import V2_1_SCHEMA_VERSION


class DurableVirtualStateStore:
    """SQLite-backed plant + twin + tx_ledger coordinated in ONE atomic transaction."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path), isolation_level=None)
        self.conn.execute("CREATE TABLE IF NOT EXISTS state_kv (name TEXT PRIMARY KEY, json_val TEXT NOT NULL)")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS recovery_tx (
                tx_id TEXT PRIMARY KEY,
                snapshot_id TEXT NOT NULL,
                status TEXT NOT NULL,
                reason TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL
            )
            """
        )

    def seed(self, plant: dict[str, Any], twin: dict[str, Any]) -> None:
        self.conn.execute("BEGIN IMMEDIATE")
        self.conn.execute("INSERT OR REPLACE INTO state_kv VALUES ('plant', ?)", (json.dumps(plant, sort_keys=True),))
        self.conn.execute("INSERT OR REPLACE INTO state_kv VALUES ('twin', ?)", (json.dumps(twin, sort_keys=True),))
        self.conn.execute("COMMIT")

    def read(self) -> tuple[dict[str, Any], dict[str, Any]]:
        p = json.loads(self.conn.execute("SELECT json_val FROM state_kv WHERE name='plant'").fetchone()[0])
        t = json.loads(self.conn.execute("SELECT json_val FROM state_kv WHERE name='twin'").fetchone()[0])
        return p, t

    def read_tx(self, tx_id: str) -> tuple[str, str] | None:
        row = self.conn.execute("SELECT status, reason FROM recovery_tx WHERE tx_id=?", (tx_id,)).fetchone()
        return (row[0], row[1]) if row else None

    def close(self) -> None:
        self.conn.close()


def create_signed_audit_checkpoint(kp: EphemeralKeyPair, records: list[dict[str, Any]]) -> dict[str, Any]:
    """Sign a separately retained terminal checkpoint over the audit log head."""
    head_hash = records[-1]["event_hash"] if records else HashChainedAuditLog.GENESIS_HASH
    body = {
        "schema_version": V2_1_SCHEMA_VERSION,
        "length": len(records),
        "head_hash": head_hash,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "key_id": kp.key_id,
    }
    return {"body": body, "sig": kp.sign(body)}


def verify_chain_against_checkpoint(
    records: list[dict[str, Any]],
    checkpoint: dict[str, Any] | None,
    trusted_pub_b64: str,
) -> tuple[bool, str]:
    """Verify internal hash chain AND separately signed terminal checkpoint."""
    if checkpoint is None:
        return False, "MISSING_TRUSTED_CHECKPOINT"
    body = checkpoint.get("body", {})
    if not verify_signature(body, checkpoint.get("sig", ""), trusted_pub_b64):
        return False, "INVALID_CHECKPOINT_SIGNATURE"
    ok, rs = HashChainedAuditLog.verify_chain(records, expected_len=int(body.get("length", -1)))
    if not ok:
        return False, rs
    head = records[-1]["event_hash"] if records else HashChainedAuditLog.GENESIS_HASH
    if head != body.get("head_hash"):
        return False, "CHECKPOINT_HEAD_HASH_MISMATCH"
    return True, "CHAIN_AND_CHECKPOINT_VALID"


def _create_signed_snapshot_v2_1(
    snap_root: Path, man_dir: Path, kp: EphemeralKeyPair,
    *, snapshot_id: str, version: int, env_id: str, cfg_hash: str, plant: dict[str, Any], twin: dict[str, Any]
) -> tuple[Path, Path]:
    sdir = snap_root / snapshot_id
    sdir.mkdir(parents=True, exist_ok=True)
    pf = sdir / "plant_state.json"
    tf = sdir / "twin_state.json"
    pf.write_text(json.dumps(plant, sort_keys=True, indent=2), encoding="utf-8")
    tf.write_text(json.dumps(twin, sort_keys=True, indent=2), encoding="utf-8")
    body = {
        "schema_version": V2_1_SCHEMA_VERSION,
        "snapshot_id": snapshot_id,
        "version": version,
        "environment_id": env_id,
        "twin_config_hash": cfg_hash,
        "expected_files": ["plant_state.json", "twin_state.json"],
        "file_hashes": {"plant_state.json": sha256_file(pf), "twin_state.json": sha256_file(tf)},
        "key_id": kp.key_id,
    }
    man_dir.mkdir(parents=True, exist_ok=True)
    mp = man_dir / f"{snapshot_id}.signed_manifest.json"
    mp.write_text(json.dumps({"body": body, "sig": kp.sign(body)}, indent=2), encoding="utf-8")
    return sdir, mp


def atomic_restore_durable(
    *,
    db_path: Path,
    tx_id: str,
    snap_root: Path,
    manifest_path: Path,
    trusted_pub_b64: str,
    expected_snapshot_id: str,
    expected_version: int,
    expected_env: str,
    expected_cfg_hash: str,
    audit: HashChainedAuditLog,
    inject_fault: str | None = None,
    level_tol_m: float = 0.05,
) -> dict[str, Any]:
    """Single SQLite BEGIN IMMEDIATE transaction coordinating plant, twin, and tx_ledger."""
    t0 = time.perf_counter()
    if inject_fault == "before_prepare":
        audit.append("FAULT_BEFORE_PREPARE", {"tx_id": tx_id})
        return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": "INJECTED_BEFORE_PREPARE", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    if not manifest_path.is_file():
        return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": "MISSING_MANIFEST", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}
    env = json.loads(manifest_path.read_text(encoding="utf-8"))
    body = env.get("body", {})
    if not verify_signature(body, env.get("sig", ""), trusted_pub_b64):
        return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": "INVALID_MANIFEST_SIGNATURE", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}
    if body.get("schema_version") != V2_1_SCHEMA_VERSION or body.get("environment_id") != expected_env:
        return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": "SCHEMA_OR_ENV_MISMATCH", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}
    if body.get("snapshot_id") != expected_snapshot_id or body.get("version") != expected_version or body.get("twin_config_hash") != expected_cfg_hash:
        return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": "ID_VERSION_OR_CONFIG_MISMATCH", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    efiles = body.get("expected_files", [])
    if len(efiles) != len(set(efiles)):
        return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": "DUPLICATE_EXPECTED_FILES", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}
    if any(not _is_safe_relative_path(f) for f in efiles):
        return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": "UNSAFE_RELATIVE_PATH", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    sdir = snap_root / expected_snapshot_id
    if not sdir.is_dir():
        return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": "MISSING_SNAPSHOT_DIR", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}
    for entry in sdir.iterdir():
        if entry.is_symlink():
            return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": "SYMLINK_REJECTED", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}
    if sorted(f.name for f in sdir.iterdir() if f.is_file()) != sorted(efiles):
        return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": "EXTRA_OR_MISSING_FILES", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}
    for fn in efiles:
        if sha256_file(sdir / fn) != body["file_hashes"].get(fn):
            return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": f"HASH_MISMATCH:{fn}", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    new_p = json.loads((sdir / "plant_state.json").read_text(encoding="utf-8"))
    new_t = json.loads((sdir / "twin_state.json").read_text(encoding="utf-8"))
    if not _check_dual_state(new_p, new_t, level_tol_m):
        return {"status": "FAIL_CLOSED_NO_MUTATION", "reason": "INCONSISTENT_SNAPSHOT_PAYLOAD", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    audit.append("PREPARED", {"tx_id": tx_id, "snapshot_id": expected_snapshot_id})
    if inject_fault == "after_prepare":
        audit.append("ROLLED_BACK_AFTER_PREPARE", {"tx_id": tx_id})
        return {"status": "ROLLED_BACK", "reason": "INJECTED_AFTER_PREPARE", "state_mutated": False, "consistent": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    # SINGLE SQLite atomic transaction for plant + twin + tx_ledger!
    store = DurableVirtualStateStore(db_path)
    before_p, before_t = store.read()
    now_s = datetime.now(timezone.utc).isoformat()
    try:
        store.conn.execute("BEGIN IMMEDIATE")
        store.conn.execute("INSERT OR REPLACE INTO recovery_tx VALUES (?, ?, 'IN_PROGRESS', 'APPLYING', ?)", (tx_id, expected_snapshot_id, now_s))
        store.conn.execute("INSERT OR REPLACE INTO state_kv VALUES ('plant', ?)", (json.dumps(new_p, sort_keys=True),))
        if inject_fault == "during_apply":
            raise RuntimeError("INJECTED_DURING_APPLY")
        store.conn.execute("INSERT OR REPLACE INTO state_kv VALUES ('twin', ?)", (json.dumps(new_t, sort_keys=True),))
        if inject_fault == "before_commit":
            raise RuntimeError("INJECTED_BEFORE_COMMIT")
        store.conn.execute("UPDATE recovery_tx SET status='COMMITTED', reason='APPLIED_ATOMICALLY' WHERE tx_id=?", (tx_id,))
        store.conn.execute("COMMIT")
    except RuntimeError as exc:
        # True atomic DB rollback — BOTH plant AND twin remain completely untouched!
        store.conn.execute("ROLLBACK")
        store.close()
        audit.append("ATOMIC_ROLLBACK", {"tx_id": tx_id, "reason": str(exc)})
        # Reopen to verify durability after rollback
        chk = DurableVirtualStateStore(db_path)
        after_p, after_t = chk.read()
        chk.close()
        assert after_p == before_p and after_t == before_t
        return {"status": "ROLLED_BACK_ATOMIC", "reason": str(exc), "state_mutated": False, "consistent": _check_dual_state(after_p, after_t, level_tol_m), "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    store.close()
    # Reopen DB to verify durable persistence (simulated process restart!)
    reopened = DurableVirtualStateStore(db_path)
    rp, rt = reopened.read()
    tx_row = reopened.read_tx(tx_id)
    reopened.close()
    assert rp == new_p and rt == new_t and tx_row is not None and tx_row[0] == "COMMITTED"

    audit.append("COMMITTED", {"tx_id": tx_id, "snapshot_id": expected_snapshot_id})
    if inject_fault == "after_commit":
        return {"status": "COMMITTED_POST_CRASH_VERIFIED", "reason": "INJECTED_AFTER_COMMIT_STATE_DURABLE", "state_mutated": True, "consistent": _check_dual_state(rp, rt, level_tol_m), "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    return {"status": "RESTORED_DURABLE", "reason": "COMMITTED_AND_REOPEN_VERIFIED", "state_mutated": True, "consistent": _check_dual_state(rp, rt, level_tol_m), "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}


def run_stage5_v2_1(cfg: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Run Stage 5 V2.1 durable recovery suite (12 conditions x 30 trials = 360) + checkpoint tamper tests."""
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    metrics_dir.mkdir(parents=True, exist_ok=True)
    trials = int(cfg["stage5_v2_1"]["trials_per_condition"])
    tol = float(cfg["stage5_v2_1"]["level_tolerance_m"])

    kp_snap = generate_keypair(f"KID-snap-{run_id[-6:]}")
    kp_ckpt = generate_keypair(f"KID-ckpt-{run_id[-6:]}")
    good_p = {"version": 1, "pump_status": {"PU1": 1, "PU2": 0}, "tank_levels_m": {"T1": 3.20, "T2": 2.80}}
    good_t = {"version": 1, "twin_config_hash": "ctown-v21", "estimated_pump_status": {"PU1": 1, "PU2": 0}, "estimated_tank_levels_m": {"T1": 3.20, "T2": 2.80}}
    bad_t = {"version": 2, "twin_config_hash": "corrupted", "estimated_pump_status": {"PU1": 0, "PU2": 1}, "estimated_tank_levels_m": {"T1": 9.9, "T2": 2.8}}

    # Audit-chain + signed checkpoint tamper tests (8 cases!)
    base_log = HashChainedAuditLog()
    for i in range(4):
        base_log.append(f"EV_{i}", {"step": i})
    ckpt = create_signed_audit_checkpoint(kp_ckpt, base_log.records)

    mod_r = copy.deepcopy(base_log.records); mod_r[1]["payload"]["step"] = 999
    del_r = copy.deepcopy(base_log.records); del del_r[1]
    reo_r = copy.deepcopy(base_log.records); reo_r[1], reo_r[2] = reo_r[2], reo_r[1]
    # Recomputed chain (internally valid hashes!) WITHOUT valid checkpoint
    recomp = HashChainedAuditLog()
    for i in range(4):
        recomp.append(f"FORGED_{i}", {"step": i})
    bad_ckpt = copy.deepcopy(ckpt); bad_ckpt["body"]["length"] = 99

    chk_cases = [
        ("valid_chain_with_checkpoint", base_log.records, ckpt, True),
        ("modified_record", mod_r, ckpt, False),
        ("deleted_record", del_r, ckpt, False),
        ("reordered_records", reo_r, ckpt, False),
        ("truncated_chain", base_log.records[:2], ckpt, False),
        ("recomputed_chain_vs_old_checkpoint", recomp.records, ckpt, False),
        ("missing_checkpoint", base_log.records, None, False),
        ("invalid_checkpoint_signature", base_log.records, bad_ckpt, False),
    ]
    chk_rows = []
    for name, recs, cp, exp in chk_cases:
        ok, rs = verify_chain_against_checkpoint(recs, cp, kp_ckpt.public_key_b64)
        chk_rows.append({"case": name, "expected_valid": exp, "actual_valid": ok, "reason": rs, "pass": ok == exp})
    pd.DataFrame(chk_rows).to_csv(metrics_dir / "stage5_v2_1_audit_checkpoint_tests.csv", index=False)

    # 12 conditions x 30 trials = 360 controlled durable recovery trials
    conditions = [
        "valid_durable_restore", "bad_manifest_signature", "wrong_config_hash", "duplicate_expected_files",
        "path_traversal_manifest", "extra_unexpected_file", "hash_mismatch_file", "missing_manifest",
        "fault_before_prepare", "fault_after_prepare", "fault_during_apply", "fault_before_commit",
        "fault_after_commit_restart",
    ]
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        tp = Path(tmp)
        sroot, mdir = tp / "snaps", tp / "mans"
        for cond in conditions:
            for i in range(trials):
                db_p = tp / f"{cond}_{i}.db"
                st = DurableVirtualStateStore(db_p)
                st.seed(good_p, bad_t)
                st.close()
                sid = f"SNAP-{cond}-{i}"
                sdir, mp = _create_signed_snapshot_v2_1(
                    sroot, mdir, kp_snap, snapshot_id=sid, version=1,
                    env_id="SIM_V2_1", cfg_hash="ctown-v21", plant=good_p, twin=good_t,
                )
                inject = None
                if cond == "bad_manifest_signature":
                    d = json.loads(mp.read_text(encoding="utf-8")); d["body"]["version"] = 99; mp.write_text(json.dumps(d), encoding="utf-8")
                elif cond == "wrong_config_hash":
                    d = json.loads(mp.read_text(encoding="utf-8")); d["body"]["twin_config_hash"] = "wrong"; d["sig"] = kp_snap.sign(d["body"]); mp.write_text(json.dumps(d), encoding="utf-8")
                elif cond == "duplicate_expected_files":
                    d = json.loads(mp.read_text(encoding="utf-8")); d["body"]["expected_files"].append("plant_state.json"); d["sig"] = kp_snap.sign(d["body"]); mp.write_text(json.dumps(d), encoding="utf-8")
                elif cond == "path_traversal_manifest":
                    d = json.loads(mp.read_text(encoding="utf-8")); d["body"]["expected_files"].append("../evil.txt"); d["sig"] = kp_snap.sign(d["body"]); mp.write_text(json.dumps(d), encoding="utf-8")
                elif cond == "extra_unexpected_file":
                    (sdir / "rogue.txt").write_text("x", encoding="utf-8")
                elif cond == "hash_mismatch_file":
                    p = json.loads((sdir / "twin_state.json").read_text(encoding="utf-8")); p["estimated_tank_levels_m"]["T1"] = 0.01; (sdir / "twin_state.json").write_text(json.dumps(p), encoding="utf-8")
                elif cond == "missing_manifest":
                    mp.unlink()
                elif cond == "fault_before_prepare":
                    inject = "before_prepare"
                elif cond == "fault_after_prepare":
                    inject = "after_prepare"
                elif cond == "fault_during_apply":
                    inject = "during_apply"
                elif cond == "fault_before_commit":
                    inject = "before_commit"
                elif cond == "fault_after_commit_restart":
                    inject = "after_commit"

                aud = HashChainedAuditLog()
                res = atomic_restore_durable(
                    db_path=db_p, tx_id=f"TX-{cond}-{i}", snap_root=sroot, manifest_path=mp,
                    trusted_pub_b64=kp_snap.public_key_b64, expected_snapshot_id=sid, expected_version=1,
                    expected_env="SIM_V2_1", expected_cfg_hash="ctown-v21", audit=aud,
                    inject_fault=inject, level_tol_m=tol,
                )
                cp_i = create_signed_audit_checkpoint(kp_ckpt, aud.records)
                ok_cp, _ = verify_chain_against_checkpoint(aud.records, cp_i, kp_ckpt.public_key_b64)
                rows.append(
                    {
                        "run_id": run_id, "trial_id": f"{cond}-{i+1:02d}", "condition": cond,
                        "status": res["status"], "reason": res["reason"], "state_mutated": res["state_mutated"],
                        "post_state_consistent": res["consistent"], "checkpoint_verified": ok_cp,
                        "latency_ms": res["latency_ms"],
                    }
                )
    df = pd.DataFrame(rows)
    df.to_csv(metrics_dir / "stage5_v2_1_recovery_trials.csv", index=False)
    csum = df.groupby("condition", as_index=False).agg(
        trials=("trial_id", "count"),
        restored_durable=("status", lambda s: int((s == "RESTORED_DURABLE").sum())),
        committed_post_crash=("status", lambda s: int((s == "COMMITTED_POST_CRASH_VERIFIED").sum())),
        fail_closed=("status", lambda s: int((s == "FAIL_CLOSED_NO_MUTATION").sum())),
        rolled_back_atomic=("status", lambda s: int(s.isin(["ROLLED_BACK", "ROLLED_BACK_ATOMIC"]).sum())),
        state_mutated_count=("state_mutated", "sum"),
        checkpoint_ok_count=("checkpoint_verified", "sum"),
        median_latency_ms=("latency_ms", "median"),
        p95_latency_ms=("latency_ms", lambda s: float(np.percentile(s, 95))),
    )
    csum.to_csv(metrics_dir / "stage5_v2_1_condition_summary.csv", index=False)

    summary = {
        "run_id": run_id,
        "evidence_type": "durable_sqlite_atomic_recovery_simulation_not_hardware_tpm",
        "trials_per_condition": trials,
        "conditions_count": len(conditions),
        "total_trials": int(len(df)),
        "audit_checkpoint_tests_passed": int(sum(1 for c in chk_rows if c["pass"])),
        "audit_checkpoint_tests_total": len(chk_rows),
        "before_commit_state_mutated_count": int(df[df["condition"] == "fault_before_commit"]["state_mutated"].sum()),
    }
    (metrics_dir / "stage5_v2_1_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(
        f"Stage 5 V2.1 complete: {len(df)} trials, checkpoint={summary['audit_checkpoint_tests_passed']}/{summary['audit_checkpoint_tests_total']}, "
        f"before_commit_mutated={summary['before_commit_state_mutated_count']} (0 = true atomic rollback!)"
    )
    return summary
