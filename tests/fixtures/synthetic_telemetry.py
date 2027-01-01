"""Synthetic smoke-test fixture for WP0 (no BATADAL download required)."""

from __future__ import annotations

import numpy as np
import pandas as pd


def make_synthetic_telemetry(n_rows: int = 120, seed: int = 42) -> pd.DataFrame:
    """Create deterministic synthetic hourly water-network telemetry for smoke testing."""
    rng = np.random.default_rng(seed)
    ts = pd.date_range("2026-01-01", periods=n_rows, freq="h", tz="UTC")
    base = np.sin(np.linspace(0, 6 * np.pi, n_rows))
    df = pd.DataFrame(
        {
            "DATETIME": ts,
            "L_T1": 3.0 + 0.5 * base + rng.normal(0, 0.05, n_rows),
            "F_PU1": 40.0 + 5.0 * base + rng.normal(0, 0.5, n_rows),
            "P_J1": 30.0 - 2.0 * base + rng.normal(0, 0.3, n_rows),
        }
    )
    return df
