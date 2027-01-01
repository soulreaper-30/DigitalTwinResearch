"""Work Package 5 (Stage 5 V2): Ed25519-signed snapshots, hash-chained audit log,
explicit VirtualStateStore mutation, and atomic fault-injected recovery transactions.

Local SHA-256 + ephemeral Ed25519 keys do NOT provide TPM/HSM hardware root of trust.
"""

from __future__ import annotations

import copy
import json
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from dtsec.config import resolve_path
from dtsec.logging_utils import sha256_file
from dtsec.v2 import V2_SCHEMA_VERSION
from dtsec.v2.crypto import EphemeralKeyPair, generate_keypair, sha256_hex, verify_signature


class VirtualStateStore:
    """Explicit simulated plant/twin state store mutated atomically on verified restore."""

    def __init__(self, plant: dict[str, Any], twin: dict[str, Any]) -> None:
        self.plant: dict[str, Any] = copy.deepcopy(plant)
        self.twin: dict[str, Any] = copy.deepcopy(twin)

    def snapshot(self) -> tuple[dict[str, Any], dict[str, Any]]:
        return copy.deepcopy(self.plant), copy.deepcopy(self.twin)

    def apply_atomic(self, new_plant: dict[str, Any], new_twin: dict[str, Any], *, inject_fail: bool = False) -> None:
        backup_p, backup_t = self.snapshot()
        try:
            self.plant = copy.deepcopy(new_plant)
            if inject_fail:
                raise RuntimeError("INJECTED_FAILURE_DURING_APPLY")
            self.twin = copy.deepcopy(new_twin)
        except Exception:
            self.plant = backup_p
            self.twin = backup_t
            raise


class HashChainedAuditLog:
    """Append-only SHA-256 hash-chained audit log with integrity verifier."""

    GENESIS_HASH = "0" * 64

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        seq = len(self.records) + 1
        prev = self.records[-1]["event_hash"] if self.records else self.GENESIS_HASH
        body = {
            "seq": seq,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "prev_hash": prev,
            "payload": payload,
        }
        ev_hash = sha256_hex(body)
        rec = {**body, "event_hash": ev_hash}
        self.records.append(rec)
        return rec

    @classmethod
    def verify_chain(cls, records: list[dict[str, Any]], expected_len: int | None = None) -> tuple[bool, str]:
        if expected_len is not None and len(records) != expected_len:
            return False, "TRUNCATION_OR_LENGTH_MISMATCH"
        prev = cls.GENESIS_HASH
        for i, rec in enumerate(records, start=1):
            if rec.get("seq") != i:
                return False, f"SEQUENCE_ERROR_AT_{i}"
            if rec.get("prev_hash") != prev:
                return False, f"PREV_HASH_BROKEN_AT_{i}"
            body = {k: v for k, v in rec.items() if k != "event_hash"}
            if sha256_hex(body) != rec.get("event_hash"):
                return False, f"EVENT_HASH_TAMPERED_AT_{i}"
            prev = rec["event_hash"]
        return True, "CHAIN_VALID"


def _is_safe_relative_path(name: str) -> bool:
    p = Path(name)
    return (not p.is_absolute()) and (".." not in p.parts) and (len(p.parts) == 1)


def create_signed_snapshot(
    snap_root: Path,
    manifest_dir: Path,
    kp: EphemeralKeyPair,
    *,
    snapshot_id: str,
    version: int,
    env_id: str,
    plant: dict[str, Any],
    twin: dict[str, Any],
) -> tuple[Path, Path]:
    snap_dir = snap_root / snapshot_id
    snap_dir.mkdir(parents=True, exist_ok=True)
    p_file = snap_dir / "plant_state.json"
    t_file = snap_dir / "twin_state.json"
    p_file.write_text(json.dumps(plant, sort_keys=True, indent=2), encoding="utf-8")
    t_file.write_text(json.dumps(twin, sort_keys=True, indent=2), encoding="utf-8")

    body = {
        "schema_version": V2_SCHEMA_VERSION,
        "snapshot_id": snapshot_id,
        "version": version,
        "environment_id": env_id,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "twin_config_hash": twin.get("twin_config_hash", ""),
        "expected_files": ["plant_state.json", "twin_state.json"],
        "file_hashes": {
            "plant_state.json": sha256_file(p_file),
            "twin_state.json": sha256_file(t_file),
        },
        "key_id": kp.key_id,
        "trust_root_note": "Ephemeral software Ed25519 key; not hardware TPM/HSM attestation.",
    }
    envelope = {"body": body, "signature_b64": kp.sign(body)}
    manifest_dir.mkdir(parents=True, exist_ok=True)
    man_path = manifest_dir / f"{snapshot_id}.signed_manifest.json"
    man_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    return snap_dir, man_path


def _check_dual_state(plant: dict[str, Any], twin: dict[str, Any], tol: float = 0.05) -> bool:
    if plant.get("pump_status") != twin.get("estimated_pump_status"):
        return False
    p_lv = plant.get("tank_levels_m", {})
    t_lv = twin.get("estimated_tank_levels_m", {})
    if set(p_lv) != set(t_lv):
        return False
    return all(abs(float(p_lv[k]) - float(t_lv[k])) <= tol for k in p_lv)


def restore_signed_snapshot_atomic(
    *,
    store: VirtualStateStore,
    snap_root: Path,
    manifest_path: Path,
    trusted_pub_b64: str,
    expected_snapshot_id: str,
    expected_version: int,
    audit: HashChainedAuditLog,
    inject_fault: str | None = None,
    level_tol_m: float = 0.05,
) -> dict[str, Any]:
    """Verify Ed25519 manifest, safe paths, exact file set, hashes, and restore into VirtualStateStore."""
    t0 = time.perf_counter()
    if inject_fault == "before_prepare":
        audit.append("FAULT_BEFORE_PREPARE", {"snapshot_id": expected_snapshot_id})
        return {"status": "FAIL_CLOSED_MANUAL_REQUIRED", "tx_state": "FAILED", "reason": "INJECTED_BEFORE_PREPARE", "state_mutated": False, "consistent": _check_dual_state(store.plant, store.twin, level_tol_m), "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    if not manifest_path.is_file():
        audit.append("MISSING_MANIFEST", {"snapshot_id": expected_snapshot_id})
        return {"status": "FAIL_CLOSED_MANUAL_REQUIRED", "tx_state": "FAILED", "reason": "MISSING_MANIFEST", "state_mutated": False, "consistent": False, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    env = json.loads(manifest_path.read_text(encoding="utf-8"))
    body = env.get("body", {})
    sig = env.get("signature_b64", "")
    if not verify_signature(body, sig, trusted_pub_b64):
        audit.append("BAD_SIGNATURE", {"snapshot_id": expected_snapshot_id})
        return {"status": "FAIL_CLOSED_MANUAL_REQUIRED", "tx_state": "FAILED", "reason": "INVALID_MANIFEST_SIGNATURE", "state_mutated": False, "consistent": False, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    if body.get("snapshot_id") != expected_snapshot_id:
        audit.append("WRONG_SNAPSHOT_ID", {"expected": expected_snapshot_id, "got": body.get("snapshot_id")})
        return {"status": "FAIL_CLOSED_MANUAL_REQUIRED", "tx_state": "FAILED", "reason": "WRONG_SNAPSHOT_ID", "state_mutated": False, "consistent": False, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    if body.get("version") != expected_version:
        audit.append("WRONG_VERSION", {"expected": expected_version, "got": body.get("version")})
        return {"status": "FAIL_CLOSED_MANUAL_REQUIRED", "tx_state": "FAILED", "reason": "WRONG_SNAPSHOT_VERSION", "state_mutated": False, "consistent": False, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    expected_files: list[str] = body.get("expected_files", [])
    if any(not _is_safe_relative_path(f) for f in expected_files):
        audit.append("PATH_TRAVERSAL_REJECTED", {"files": expected_files})
        return {"status": "FAIL_CLOSED_MANUAL_REQUIRED", "tx_state": "FAILED", "reason": "UNSAFE_RELATIVE_PATH", "state_mutated": False, "consistent": False, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    snap_dir = snap_root / expected_snapshot_id
    if not snap_dir.is_dir():
        return {"status": "FAIL_CLOSED_MANUAL_REQUIRED", "tx_state": "FAILED", "reason": "MISSING_SNAPSHOT_DIR", "state_mutated": False, "consistent": False, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    actual_files = sorted(f.name for f in snap_dir.iterdir() if f.is_file())
    if actual_files != sorted(expected_files):
        audit.append("FILE_SET_MISMATCH", {"expected": sorted(expected_files), "actual": actual_files})
        return {"status": "FAIL_CLOSED_MANUAL_REQUIRED", "tx_state": "FAILED", "reason": "EXTRA_OR_MISSING_FILES", "state_mutated": False, "consistent": False, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    for fname in expected_files:
        fhash = sha256_file(snap_dir / fname)
        if fhash != body["file_hashes"].get(fname):
            audit.append("HASH_MISMATCH", {"file": fname})
            return {"status": "FAIL_CLOSED_MANUAL_REQUIRED", "tx_state": "FAILED", "reason": f"HASH_MISMATCH:{fname}", "state_mutated": False, "consistent": False, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    audit.append("PREPARED", {"snapshot_id": expected_snapshot_id})
    if inject_fault == "after_prepare":
        audit.append("FAULT_AFTER_PREPARE", {"snapshot_id": expected_snapshot_id})
        return {"status": "ROLLED_BACK", "tx_state": "ABORTED", "reason": "INJECTED_AFTER_PREPARE", "state_mutated": False, "consistent": _check_dual_state(store.plant, store.twin, level_tol_m), "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    new_plant = json.loads((snap_dir / "plant_state.json").read_text(encoding="utf-8"))
    new_twin = json.loads((snap_dir / "twin_state.json").read_text(encoding="utf-8"))
    if not _check_dual_state(new_plant, new_twin, level_tol_m):
        audit.append("INCONSISTENT_SNAPSHOT", {"snapshot_id": expected_snapshot_id})
        return {"status": "FAIL_CLOSED_MANUAL_REQUIRED", "tx_state": "ABORTED", "reason": "INCONSISTENT_SNAPSHOT_PAYLOAD", "state_mutated": False, "consistent": False, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    try:
        store.apply_atomic(new_plant, new_twin, inject_fail=(inject_fault == "during_apply"))
    except RuntimeError as exc:
        audit.append("ROLLED_BACK_DURING_APPLY", {"error": str(exc)})
        return {"status": "ROLLED_BACK", "tx_state": "ROLLED_BACK", "reason": str(exc), "state_mutated": False, "consistent": _check_dual_state(store.plant, store.twin, level_tol_m), "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    if inject_fault == "before_commit":
        audit.append("FAULT_BEFORE_COMMIT", {"snapshot_id": expected_snapshot_id})
        return {"status": "RECOVERY_REQUIRED", "tx_state": "RECOVERY_REQUIRED", "reason": "INJECTED_BEFORE_COMMIT", "state_mutated": True, "consistent": _check_dual_state(store.plant, store.twin, level_tol_m), "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    audit.append("COMMITTED", {"snapshot_id": expected_snapshot_id})
    if inject_fault == "after_commit":
        return {"status": "RESTORED_POST_COMMIT_FAULT", "tx_state": "COMMITTED", "reason": "INJECTED_AFTER_COMMIT_STATE_APPLIED", "state_mutated": True, "consistent": _check_dual_state(store.plant, store.twin, level_tol_m), "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}

    return {"status": "RESTORED", "tx_state": "COMMITTED", "reason": "VERIFIED_AND_APPLIED_TO_VIRTUAL_STORE", "state_mutated": True, "consistent": _check_dual_state(store.plant, store.twin, level_tol_m), "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3)}


def run_stage5_v2(cfg: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Run Stage 5 V2 signed snapshot, hash-chain tamper, and 30-trial/condition recovery suite."""
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    metrics_dir.mkdir(parents=True, exist_ok=True)
    trials = int(cfg["stage5_v2"]["trials_per_condition"])
    tol = float(cfg["stage5_v2"]["level_tolerance_m"])

    kp = generate_keypair(f"KID-snap-{run_id[-6:]}")
    base_plant = {"version": 1, "pump_status": {"PU1": 1, "PU2": 0}, "tank_levels_m": {"T1": 3.20, "T2": 2.80}}
    base_twin = {"version": 1, "twin_config_hash": "ctown-v2-base", "estimated_pump_status": {"PU1": 1, "PU2": 0}, "estimated_tank_levels_m": {"T1": 3.20, "T2": 2.80}}
    tampered_twin = {"version": 2, "twin_config_hash": "corrupted", "estimated_pump_status": {"PU1": 0, "PU2": 1}, "estimated_tank_levels_m": {"T1": 9.9, "T2": 2.8}}

    # Hash-chain tamper verification tests (modification, deletion, reordering, truncation)
    base_log = HashChainedAuditLog()
    for i in range(4):
        base_log.append(f"EV_{i}", {"step": i})
    chain_ok, _ = HashChainedAuditLog.verify_chain(base_log.records, expected_len=4)

    mod_recs = copy.deepcopy(base_log.records)
    mod_recs[1]["payload"]["step"] = 999
    mod_ok, mod_r = HashChainedAuditLog.verify_chain(mod_recs, expected_len=4)

    del_recs = copy.deepcopy(base_log.records)
    del del_recs[1]
    del_ok, del_r = HashChainedAuditLog.verify_chain(del_recs, expected_len=4)

    reorder_recs = copy.deepcopy(base_log.records)
    reorder_recs[1], reorder_recs[2] = reorder_recs[2], reorder_recs[1]
    reo_ok, reo_r = HashChainedAuditLog.verify_chain(reorder_recs, expected_len=4)

    trunc_ok, trunc_r = HashChainedAuditLog.verify_chain(base_log.records[:2], expected_len=4)

    audit_tests = [
        {"case": "valid_chain", "expected_valid": True, "actual_valid": chain_ok, "reason": "CHAIN_VALID"},
        {"case": "modified_record", "expected_valid": False, "actual_valid": mod_ok, "reason": mod_r},
        {"case": "deleted_record", "expected_valid": False, "actual_valid": del_ok, "reason": del_r},
        {"case": "reordered_records", "expected_valid": False, "actual_valid": reo_ok, "reason": reo_r},
        {"case": "truncated_chain", "expected_valid": False, "actual_valid": trunc_ok, "reason": trunc_r},
    ]
    pd.DataFrame(audit_tests).to_csv(metrics_dir / "stage5_v2_audit_chain_tests.csv", index=False)

    # 10 recovery/fault conditions x 30 trials = 300 controlled trials
    conditions = [
        "valid_signed_restore",
        "bad_manifest_signature",
        "hash_mismatch_file",
        "extra_unexpected_file",
        "path_traversal_manifest",
        "missing_manifest",
        "fault_before_prepare",
        "fault_after_prepare",
        "fault_during_apply",
        "fault_before_commit",
    ]
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        sroot = Path(tmp) / "snaps"
        mdir = Path(tmp) / "manifests"
        for cond in conditions:
            for i in range(trials):
                sid = f"SNAP-{cond}-{i}"
                audit = HashChainedAuditLog()
                store = VirtualStateStore(base_plant, tampered_twin)
                snap_dir, man_path = create_signed_snapshot(
                    sroot, mdir, kp, snapshot_id=sid, version=1, env_id="SIM_V2",
                    plant=base_plant, twin=base_twin,
                )
                inject = None
                if cond == "bad_manifest_signature":
                    env = json.loads(man_path.read_text(encoding="utf-8"))
                    env["body"]["version"] = 99  # invalidate sig
                    man_path.write_text(json.dumps(env), encoding="utf-8")
                elif cond == "hash_mismatch_file":
                    p = json.loads((snap_dir / "twin_state.json").read_text(encoding="utf-8"))
                    p["estimated_tank_levels_m"]["T1"] = 0.05
                    (snap_dir / "twin_state.json").write_text(json.dumps(p), encoding="utf-8")
                elif cond == "extra_unexpected_file":
                    (snap_dir / "rogue.txt").write_text("unexpected", encoding="utf-8")
                elif cond == "path_traversal_manifest":
                    env = json.loads(man_path.read_text(encoding="utf-8"))
                    env["body"]["expected_files"].append("../secret.txt")
                    env["signature_b64"] = kp.sign(env["body"])
                    man_path.write_text(json.dumps(env), encoding="utf-8")
                elif cond == "missing_manifest":
                    man_path.unlink()
                elif cond == "fault_before_prepare":
                    inject = "before_prepare"
                elif cond == "fault_after_prepare":
                    inject = "after_prepare"
                elif cond == "fault_during_apply":
                    inject = "during_apply"
                elif cond == "fault_before_commit":
                    inject = "before_commit"

                res = restore_signed_snapshot_atomic(
                    store=store, snap_root=sroot, manifest_path=man_path,
                    trusted_pub_b64=kp.public_key_b64, expected_snapshot_id=sid,
                    expected_version=1, audit=audit, inject_fault=inject, level_tol_m=tol,
                )
                ok_chain, _ = HashChainedAuditLog.verify_chain(audit.records)
                rows.append(
                    {
                        "run_id": run_id,
                        "trial_id": f"{cond}-{i+1:02d}",
                        "condition": cond,
                        "status": res["status"],
                        "tx_state": res["tx_state"],
                        "reason": res["reason"],
                        "state_mutated": res["state_mutated"],
                        "post_state_consistent": res["consistent"],
                        "audit_chain_valid": ok_chain,
                        "latency_ms": res["latency_ms"],
                    }
                )
    df = pd.DataFrame(rows)
    df.to_csv(metrics_dir / "stage5_v2_recovery_trials.csv", index=False)

    cond_sum = []
    for cond, grp in df.groupby("condition", sort=True):
        n_g = len(grp)
        cond_sum.append(
            {
                "condition": cond,
                "trials": n_g,
                "restored": int((grp["status"] == "RESTORED").sum()),
                "fail_closed": int((grp["status"] == "FAIL_CLOSED_MANUAL_REQUIRED").sum()),
                "rolled_back": int((grp["status"] == "ROLLED_BACK").sum()),
                "recovery_required": int((grp["status"] == "RECOVERY_REQUIRED").sum()),
                "state_mutated_count": int(grp["state_mutated"].sum()),
                "audit_valid_count": int(grp["audit_chain_valid"].sum()),
                "median_latency_ms": round(float(grp["latency_ms"].median()), 3),
                "p95_latency_ms": round(float(np.percentile(grp["latency_ms"], 95)), 3),
            }
        )
    pd.DataFrame(cond_sum).to_csv(metrics_dir / "stage5_v2_condition_summary.csv", index=False)

    summary = {
        "run_id": run_id,
        "evidence_type": "synthetic_local_cryptographic_and_transactional_recovery_simulation",
        "trials_per_condition": trials,
        "total_trials": int(len(df)),
        "audit_chain_tests_passed": int(sum(1 for t in audit_tests if t["expected_valid"] == t["actual_valid"])),
        "audit_chain_tests_total": len(audit_tests),
        "public_key_fingerprint_sha256": kp.fingerprint_sha256,
        "trust_root_limitation": "Ephemeral per-run software Ed25519 key; NOT hardware TPM/HSM attestation.",
        "by_condition": cond_sum,
    }
    (metrics_dir / "stage5_v2_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Stage 5 V2 complete: {len(df)} trials, audit_chain={summary['audit_chain_tests_passed']}/{summary['audit_chain_tests_total']}")
    return summary
