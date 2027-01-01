"""Configuration loading and path resolution utilities."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def find_project_root(start: Path | None = None) -> Path:
    """Walk upward from start (or cwd) to locate pyproject.toml."""
    current = (start or Path.cwd()).resolve()
    for candidate in (current, *current.parents):
        if (candidate / "pyproject.toml").is_file():
            return candidate
    return Path(__file__).resolve().parents[2]


def load_yaml(path: Path | str) -> dict[str, Any]:
    """Load a YAML configuration file and fail loudly if missing or invalid."""
    cfg_path = Path(path)
    if not cfg_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {cfg_path}")
    with cfg_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected YAML mapping at root of {cfg_path}")
    return data


def load_experiment_config(config_path: Path | str = "configs/experiment.yaml") -> dict[str, Any]:
    """Load experiment configuration resolved relative to the project root."""
    root = find_project_root()
    cfg_file = Path(config_path)
    if not cfg_file.is_absolute():
        cfg_file = root / cfg_file
    cfg = load_yaml(cfg_file)
    cfg["_project_root"] = str(root)
    cfg["_config_path"] = str(cfg_file)
    return cfg


def resolve_path(cfg: dict[str, Any], rel_or_abs: str | Path) -> Path:
    """Resolve a path against the project root stored in cfg."""
    p = Path(rel_or_abs)
    if p.is_absolute():
        return p
    return Path(cfg.get("_project_root", find_project_root())) / p
