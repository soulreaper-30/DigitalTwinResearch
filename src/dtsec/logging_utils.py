"""Structured JSONL event logging and SHA-256 helpers."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    """Compute hex SHA-256 digest for a file without modifying it."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(payload: bytes) -> str:
    """Compute hex SHA-256 digest for arbitrary bytes."""
    return hashlib.sha256(payload).hexdigest()


class JsonlEventLogger:
    """Append-only structured JSONL logger for reproducible audit trails."""

    def __init__(self, log_path: Path, run_id: str) -> None:
        self.log_path = log_path
        self.run_id = run_id
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._counter = 0

    def log(
        self,
        *,
        stage: str,
        component: str,
        decision: str,
        reason: str,
        component_version: str = "0.1.0",
        event_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._counter += 1
        record: dict[str, Any] = {
            "run_id": self.run_id,
            "event_id": event_id or f"EVT-{self._counter:04d}",
            "timestamp": utc_now_iso(),
            "stage": stage,
            "component": component,
            "component_version": component_version,
            "decision": decision,
            "reason": reason,
            "details": details or {},
        }
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, default=str) + "\n")
        return record
