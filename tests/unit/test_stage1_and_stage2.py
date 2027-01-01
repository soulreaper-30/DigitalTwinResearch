"""Unit tests for Stage 1 graph-versioning and Stage 2 zero-division-safe metrics."""

from __future__ import annotations

import numpy as np
import pandas as pd

from dtsec.stage1.network import compute_graph_hash, map_scada_columns_to_ctown
from dtsec.stage2.metrics import compute_detection_metrics, merge_alert_intervals


def test_graph_hash_changes_on_config_update() -> None:
    assets_v1 = pd.DataFrame(
        [{"asset_id": "tank:T1", "asset_type": "tank", "criticality": "high"}]
    )
    edges_v1 = pd.DataFrame(
        [{"link_id": "pipe:P1", "source_asset_id": "tank:T1", "target_asset_id": "junction:J1"}]
    )
    h1 = compute_graph_hash(assets_v1, edges_v1)

    assets_v2 = assets_v1.copy()
    assets_v2.loc[0, "criticality"] = "medium"
    h2 = compute_graph_hash(assets_v2, edges_v1)
    assert h1 != h2


def test_scada_mapping_leaves_unknown_as_unknown() -> None:
    asset_index = {"T1": "tank", "PU1": "pump"}
    mapped, unmapped = map_scada_columns_to_ctown(
        ["DATETIME", "L_T1", "F_PU1", "P_UNKNOWN999", "ATT_FLAG"],
        asset_index,
    )
    assert len(mapped) == 3
    assert len(unmapped) == 1
    assert unmapped.iloc[0]["source_column"] == "P_UNKNOWN999"
    assert unmapped.iloc[0]["asset_id"] == "UNKNOWN"


def test_zero_division_safe_metrics_and_alert_merging() -> None:
    y_true = np.array([0, 0, 0, 0, 0, 0])
    y_pred = np.array([0, 1, 0, 1, 0, 0])
    scores = np.array([0.1, 0.9, 0.2, 0.8, 0.1, 0.05])
    # Gap=1 merges index 1 and 3 into 1 episode
    episodes = merge_alert_intervals(y_pred, merge_gap_samples=1)
    assert episodes == [(1, 3)]

    m = compute_detection_metrics(y_true=y_true, y_pred=y_pred, scores=scores, merge_gap_samples=1)
    assert m["recall"] is None  # undefined -> NA, never 0
    assert m["f1"] is None
    assert m["pr_auc"] is None
    assert m["fp_merged_episodes"] == 1
