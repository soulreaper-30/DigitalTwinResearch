"""Zero-division-safe Stage 2 evaluation metrics and alert merging."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import average_precision_score


def safe_div(num: float, den: float) -> float | None:
    """Return None (rendered as NA) rather than 0 when denominator is zero."""
    return float(num / den) if den != 0 else None


def merge_alert_intervals(y_pred: np.ndarray, merge_gap_samples: int = 1) -> list[tuple[int, int]]:
    """Convert binary predictions into merged (start_idx, end_idx) inclusive alert episodes."""
    idx = np.flatnonzero(y_pred == 1)
    if len(idx) == 0:
        return []
    episodes: list[tuple[int, int]] = []
    start = int(idx[0])
    prev = int(idx[0])
    for cur in idx[1:]:
        c = int(cur)
        if c - prev <= merge_gap_samples + 1:
            prev = c
        else:
            episodes.append((start, prev))
            start = c
            prev = c
    episodes.append((start, prev))
    return episodes


def compute_detection_metrics(
    *,
    y_true: np.ndarray,
    y_pred: np.ndarray,
    scores: np.ndarray,
    event_windows: list[dict[str, Any]] | None = None,
    merge_gap_samples: int = 1,
) -> dict[str, Any]:
    """Compute documented point-level proxy metrics and event-level metrics."""
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_pred, dtype=int)
    sc = np.asarray(scores, dtype=float)

    tp = int(np.sum((yt == 1) & (yp == 1)))
    fp = int(np.sum((yt == 0) & (yp == 1)))
    fn = int(np.sum((yt == 1) & (yp == 0)))
    tn = int(np.sum((yt == 0) & (yp == 0)))

    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    f1 = (
        safe_div(2 * precision * recall, precision + recall)
        if (precision is not None and recall is not None)
        else None
    )
    fpr = safe_div(fp, fp + tn)

    # False alarms per 24 operating hours: merged alert episodes wholly inside normal hours
    all_episodes = merge_alert_intervals(yp, merge_gap_samples=merge_gap_samples)
    normal_hours = int(np.sum(yt == 0))
    fp_episodes = sum(1 for s, e in all_episodes if int(np.sum(yt[s : e + 1])) == 0)
    fa_per_24h = safe_div(fp_episodes * 24.0, normal_hours)

    pr_auc: float | None = None
    if len(np.unique(yt)) == 2:
        pr_auc = float(average_precision_score(yt, sc))

    # Event-level metrics using official attack-window indices (start_idx, end_idx inclusive)
    events_detected = 0
    events_total = 0
    delays: list[int] = []
    if event_windows:
        events_total = len(event_windows)
        for ev in event_windows:
            s_idx = int(ev["start_idx"])
            e_idx = int(ev["end_idx"])
            hits = np.flatnonzero(yp[s_idx : e_idx + 1] == 1)
            if len(hits) > 0:
                events_detected += 1
                delays.append(int(hits[0]))

    event_detection_rate = safe_div(events_detected, events_total)
    mean_delay_h = float(np.mean(delays)) if delays else None
    median_delay_h = float(np.median(delays)) if delays else None

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "normal_hours": normal_hours,
        "fp_merged_episodes": fp_episodes,
        "total_merged_episodes": len(all_episodes),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "false_alarms_per_24h": fa_per_24h,
        "pr_auc": pr_auc,
        "events_detected": events_detected,
        "events_total": events_total,
        "event_detection_rate": event_detection_rate,
        "mean_detection_delay_hours": mean_delay_h,
        "median_detection_delay_hours": median_delay_h,
        "detected_event_delays_hours": delays,
    }
