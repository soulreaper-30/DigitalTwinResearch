"""WP0 Gate G0 smoke tests (runnable offline without BATADAL files)."""

from __future__ import annotations

import importlib
import subprocess
import sys

from dtsec.config import load_experiment_config
from dtsec.logging_utils import JsonlEventLogger, sha256_bytes
from fixtures.synthetic_telemetry import make_synthetic_telemetry


def test_required_imports() -> None:
    for mod in (
        "pandas",
        "numpy",
        "scipy",
        "sklearn",
        "matplotlib",
        "seaborn",
        "networkx",
        "wntr",
        "pydantic",
        "jsonschema",
        "yaml",
        "requests",
    ):
        importlib.import_module(mod)


def test_cli_help() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "dtsec.cli", "--help"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "validate-data" in proc.stdout
    assert "run-all" in proc.stdout


def test_config_and_synthetic_fixture(tmp_path) -> None:
    cfg = load_experiment_config("configs/experiment.yaml")
    assert cfg["project"]["execution_mode"] == "offline_software_in_the_loop"
    df = make_synthetic_telemetry(48, seed=42)
    assert len(df) == 48
    assert not df.isna().any().any()

    logger = JsonlEventLogger(tmp_path / "events.jsonl", run_id="RUN-SMOKE")
    rec = logger.log(stage="WP0", component="smoke", decision="PASS", reason="ok")
    assert rec["event_id"] == "EVT-0001"
    assert len(sha256_bytes(b"dtsec")) == 64
