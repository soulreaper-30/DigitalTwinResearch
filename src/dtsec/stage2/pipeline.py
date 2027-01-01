"""Stage 2 training, freezing, evaluation, and plotting pipeline."""

from __future__ import annotations

import json
import pickle
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import ConfusionMatrixDisplay, precision_recall_curve

from dtsec.config import load_experiment_config, resolve_path
from dtsec.data.audit import load_batadal_csv, resolve_test_csv_path
from dtsec.logging_utils import sha256_file, utc_now_iso
from dtsec.stage2.detectors import (
    M1RobustStatDetector,
    M2IsolationForestDetector,
    M3TemporalResidualDetector,
    top_k_feature_names,
)
from dtsec.stage2.metrics import compute_detection_metrics


def _feature_columns(df: pd.DataFrame) -> list[str]:
    excluded = {"DATETIME", "DATETIME_PARSED", "ATT_FLAG"}
    return [c for c in df.columns if c not in excluded and pd.api.types.is_numeric_dtype(df[c])]


def _build_labels_from_schedule(
    timestamps: pd.Series,
    schedule_path: Path,
) -> tuple[np.ndarray, list[dict[str, Any]], dict[str, Any]]:
    """Construct schedule-derived evaluation labels (inclusive start/end convention)."""
    data = json.loads(schedule_path.read_text(encoding="utf-8"))
    ts = pd.to_datetime(timestamps)
    y = np.zeros(len(ts), dtype=int)
    event_windows: list[dict[str, Any]] = []

    for ev in data.get("events", []):
        start_dt = pd.to_datetime(ev["start"], format=data.get("datetime_format", None))
        end_dt = pd.to_datetime(ev["end"], format=data.get("datetime_format", None))
        mask = (ts >= start_dt) & (ts <= end_dt)
        idx = np.flatnonzero(mask.to_numpy())
        if len(idx) == 0:
            raise ValueError(
                f"Attack event {ev.get('attack_id')} ({start_dt}..{end_dt}) matched 0 rows in test set."
            )
        y[idx] = 1
        event_windows.append(
            {
                "attack_id": ev["attack_id"],
                "start": str(start_dt),
                "end": str(end_dt),
                "start_idx": int(idx[0]),
                "end_idx": int(idx[-1]),
                "duration_samples": int(len(idx)),
                "uncertainty": ev.get("uncertainty", "schedule_image_transcription"),
            }
        )
    return y, event_windows, data


def train_and_freeze_detectors(config_path: str | Path = "configs/experiment.yaml") -> dict[str, Any]:
    """Fit M1, M2 (>=5 seeds), and M3 temporal fallback strictly on normal Training 1 data."""
    cfg = load_experiment_config(config_path)
    raw_dir = resolve_path(cfg, cfg["paths"]["data_raw"])
    proc_dir = resolve_path(cfg, cfg["paths"]["data_processed"])
    models_dir = proc_dir / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    train1_path = raw_dir / cfg["dataset"]["files"]["train1"]
    if not train1_path.is_file():
        raise FileNotFoundError(f"Missing {train1_path}")

    df1 = load_batadal_csv(train1_path)
    feat_cols = _feature_columns(df1)
    n_total = len(df1)
    fit_frac = float(cfg["detection"]["train_fit_fraction"])
    n_fit = int(n_total * fit_frac)

    df_fit = df1.iloc[:n_fit].reset_index(drop=True)
    df_cal = df1.iloc[n_fit:].reset_index(drop=True)
    x_fit = df_fit[feat_cols].to_numpy(dtype=float)
    x_cal = df_cal[feat_cols].to_numpy(dtype=float)

    det_cfg = cfg["detection"]

    # M1 robust median/MAD
    m1_cfg = det_cfg["m1"]
    m1 = M1RobustStatDetector(
        mad_eps=float(m1_cfg["mad_eps"]),
        scale_factor=float(m1_cfg["scale_factor"]),
        quantile_calibration=float(m1_cfg["quantile_calibration"]),
    ).fit(x_fit)
    m1_thr = m1.calibrate_threshold(x_cal)

    # M2 Isolation Forest across >= 5 fixed seeds
    m2_cfg = det_cfg["m2"]
    m2_models = []
    m2_thresholds = {}
    for seed in m2_cfg["seeds"]:
        m2 = M2IsolationForestDetector(
            seed=int(seed),
            n_estimators=int(m2_cfg["n_estimators"]),
            max_samples=m2_cfg["max_samples"],
            contamination=m2_cfg["contamination"],
            quantile_calibration=float(m2_cfg["quantile_calibration"]),
        ).fit(x_fit)
        thr = m2.calibrate_threshold(x_cal)
        m2_models.append(m2)
        m2_thresholds[str(seed)] = thr

    # M3 temporal statistical fallback (NOT physics-informed!)
    m3_cfg = det_cfg["m3_temporal_fallback"]
    m3 = None
    m3_thr = None
    if m3_cfg.get("enabled", True):
        m3 = M3TemporalResidualDetector(
            lags=tuple(int(v) for v in m3_cfg["lags"]),
            alpha=float(m3_cfg["alpha"]),
            quantile_calibration=float(m3_cfg["quantile_calibration"]),
        ).fit(x_fit)
        m3_thr = m3.calibrate_threshold(x_cal)

    bundle = {
        "feature_cols": feat_cols,
        "m1": m1,
        "m2_models": m2_models,
        "m3_temporal_fallback": m3,
        "frozen_at_utc": utc_now_iso(),
        "physics_residual_enabled": False,
        "physics_residual_reason": (
            "Hydraulic twin residual M3 disabled because full C-Town/BATADAL demand/control/"
            "initial-condition calibration has not been validated; M3_temporal_ridge_residual_FALLBACK "
            "is a statistical temporal baseline only, NOT physics-informed."
        ),
    }
    bundle_path = models_dir / "frozen_detectors.pkl"
    with bundle_path.open("wb") as handle:
        pickle.dump(bundle, handle)

    manifest = {
        "frozen_at_utc": bundle["frozen_at_utc"],
        "train1_path": str(train1_path),
        "train1_sha256": sha256_file(train1_path),
        "n_total_rows": n_total,
        "n_fit_rows": n_fit,
        "n_cal_rows": len(df_cal),
        "fit_start": str(df_fit["DATETIME_PARSED"].iloc[0]),
        "fit_end": str(df_fit["DATETIME_PARSED"].iloc[-1]),
        "cal_start": str(df_cal["DATETIME_PARSED"].iloc[0]),
        "cal_end": str(df_cal["DATETIME_PARSED"].iloc[-1]),
        "feature_count": len(feat_cols),
        "feature_cols": feat_cols,
        "m1_threshold": m1_thr,
        "m2_seeds": [int(s) for s in m2_cfg["seeds"]],
        "m2_thresholds": m2_thresholds,
        "m3_temporal_fallback_enabled": bool(m3 is not None),
        "m3_temporal_fallback_threshold": m3_thr,
        "m3_physics_residual_enabled": False,
        "threshold_source": f"normal_calibration_quantile_{m1_cfg['quantile_calibration']}",
        "bundle_sha256": sha256_file(bundle_path),
    }
    (models_dir / "frozen_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(
        f"Stage 2 models frozen: fit={n_fit}, cal={len(df_cal)}, features={len(feat_cols)}, "
        f"M1_thr={m1_thr:.4f}, M2_seeds={manifest['m2_seeds']}, M3_fallback_thr={m3_thr:.4f}"
    )
    return manifest


def _save_detection_plots(
    *,
    timestamps: pd.Series,
    y_true: np.ndarray | None,
    predictions: dict[str, dict[str, Any]],
    event_windows: list[dict[str, Any]],
    fig_dir: Path,
    split_name: str,
) -> None:
    fig_dir.mkdir(parents=True, exist_ok=True)

    # 1. Score timeline
    fig, axes = plt.subplots(len(predictions), 1, figsize=(12, 3.0 * len(predictions)), sharex=True)
    if len(predictions) == 1:
        axes = [axes]
    ts = pd.to_datetime(timestamps)
    for ax, (name, pdata) in zip(axes, predictions.items()):
        ax.plot(ts, pdata["scores"], linewidth=0.7, color="#2b6cb0", label=f"{name} score")
        ax.axhline(pdata["threshold"], color="#c53030", linestyle="--", linewidth=1.0, label=f"Threshold ({pdata['threshold']:.3f})")
        for ev in event_windows:
            ax.axvspan(ts.iloc[ev["start_idx"]], ts.iloc[ev["end_idx"]], color="#fed7d7", alpha=0.6)
        ax.set_ylabel("Anomaly Score")
        ax.set_title(f"{name} — {split_name} split")
        ax.legend(loc="upper right", fontsize=8)
        ax.grid(True, linestyle="--", alpha=0.3)
    axes[-1].set_xlabel("Timestamp")
    fig.tight_layout()
    fig.savefig(fig_dir / "score_timeline.png", dpi=180)
    plt.close(fig)

    if y_true is not None and len(np.unique(y_true)) == 2:
        # 2. PR curve
        fig, ax = plt.subplots(figsize=(7, 5.5))
        for name, pdata in predictions.items():
            prec, rec, _ = precision_recall_curve(y_true, pdata["scores"])
            ap = pdata["metrics"]["pr_auc"]
            lbl = f"{name} (PR-AUC={ap:.3f})" if ap is not None else name
            ax.plot(rec, prec, linewidth=1.6, label=lbl)
        ax.set_xlabel("Recall")
        ax.set_ylabel("Precision")
        ax.set_title(f"Precision-Recall Curve ({split_name} split; schedule-derived labels)")
        ax.legend(loc="best", fontsize=8)
        ax.grid(True, linestyle="--", alpha=0.3)
        fig.tight_layout()
        fig.savefig(fig_dir / "pr_curve.png", dpi=180)
        plt.close(fig)

        # 3. Confusion matrices
        fig, axes = plt.subplots(1, len(predictions), figsize=(4.3 * len(predictions), 4.0))
        if len(predictions) == 1:
            axes = [axes]
        for ax, (name, pdata) in zip(axes, predictions.items()):
            m = pdata["metrics"]
            cm = np.array([[m["tn"], m["fp"]], [m["fn"], m["tp"]]])
            disp = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=["Normal", "Attack"])
            disp.plot(ax=ax, colorbar=False, cmap="Blues")
            ax.set_title(name, fontsize=9)
        fig.suptitle(f"Confusion Matrices ({split_name} split — point-level proxy)", y=1.02)
        fig.tight_layout()
        fig.savefig(fig_dir / "confusion_matrix.png", dpi=180, bbox_inches="tight")
        plt.close(fig)


def evaluate_detectors(
    config_path: str | Path = "configs/experiment.yaml",
    split: str = "test",
) -> dict[str, Any]:
    """Run frozen detectors on calibration, train2, or held-out test split and attach labels after scoring."""
    cfg = load_experiment_config(config_path)
    raw_dir = resolve_path(cfg, cfg["paths"]["data_raw"])
    proc_dir = resolve_path(cfg, cfg["paths"]["data_processed"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    fig_dir = resolve_path(cfg, cfg["paths"]["artifacts_figures"])
    models_dir = proc_dir / "models"
    metrics_dir.mkdir(parents=True, exist_ok=True)
    fig_dir.mkdir(parents=True, exist_ok=True)

    bundle_path = models_dir / "frozen_detectors.pkl"
    if not bundle_path.is_file():
        raise FileNotFoundError(f"Frozen detector bundle not found at {bundle_path}. Run train-detectors first.")
    with bundle_path.open("rb") as handle:
        bundle = pickle.load(handle)

    feat_cols: list[str] = bundle["feature_cols"]
    merge_gap = int(cfg["detection"].get("alert_merge_gap_samples", 1))

    if split == "calibration":
        df1 = load_batadal_csv(raw_dir / cfg["dataset"]["files"]["train1"])
        n_fit = int(len(df1) * float(cfg["detection"]["train_fit_fraction"]))
        df = df1.iloc[n_fit:].reset_index(drop=True)
        data_sha = sha256_file(raw_dir / cfg["dataset"]["files"]["train1"])
        label_source = "normal_only_calibration_split"
    elif split == "train2":
        p2 = raw_dir / cfg["dataset"]["files"]["train2"]
        df = load_batadal_csv(p2)
        data_sha = sha256_file(p2)
        label_source = "train2_partial_ATT_FLAG_column"
    else:
        test_csv = resolve_test_csv_path(cfg)
        df = load_batadal_csv(test_csv)
        data_sha = sha256_file(test_csv)
        label_source = "official_attack_schedule_image_transcription"

    x_eval = df[feat_cols].to_numpy(dtype=float)
    timestamps = df["DATETIME_PARSED"] if "DATETIME_PARSED" in df.columns else df["DATETIME"]
    run_id = f"RUN-S2-{split.upper()}-{utc_now_iso().replace(':', '').replace('-', '')[:15]}"

    # Step 1: Score with frozen detectors BEFORE touching any labels
    raw_preds: dict[str, dict[str, Any]] = {}

    m1: M1RobustStatDetector = bundle["m1"]
    m1_scores, m1_contrib = m1.score_and_contrib(x_eval)
    raw_preds["M1_robust_median_mad"] = {
        "scores": m1_scores,
        "contrib": m1_contrib,
        "threshold": m1.threshold_,
        "y_pred": (m1_scores > m1.threshold_).astype(int),
        "model_version": m1.model_version,
        "seed": None,
    }

    m2_models: list[M2IsolationForestDetector] = bundle["m2_models"]
    for m2 in m2_models:
        sc = m2.score(x_eval)
        raw_preds[m2.detector_id] = {
            "scores": sc,
            "contrib": None,
            "threshold": m2.threshold_,
            "y_pred": (sc > m2.threshold_).astype(int),
            "model_version": m2.model_version,
            "seed": m2.seed,
        }

    m3: M3TemporalResidualDetector | None = bundle["m3_temporal_fallback"]
    if m3 is not None:
        m3_scores, m3_contrib = m3.score_and_contrib(x_eval)
        raw_preds[m3.detector_id] = {
            "scores": m3_scores,
            "contrib": m3_contrib,
            "threshold": m3.threshold_,
            "y_pred": (m3_scores > m3.threshold_).astype(int),
            "model_version": m3.model_version,
            "seed": None,
        }

    # Save raw score matrix BEFORE attaching labels
    score_df = pd.DataFrame({"DATETIME": timestamps.astype(str)})
    for name, pdata in raw_preds.items():
        score_df[f"{name}_score"] = pdata["scores"]
        score_df[f"{name}_alert"] = pdata["y_pred"]
    score_df.to_csv(proc_dir / f"predictions_{split}.csv", index=False)

    # Step 2: Attach evaluation labels AFTER scoring
    y_true: np.ndarray | None = None
    event_windows: list[dict[str, Any]] = []
    schedule_meta: dict[str, Any] | None = None
    boundary_sensitivity: dict[str, Any] | None = None

    if split == "calibration":
        y_true = np.zeros(len(df), dtype=int)
    elif split == "train2":
        if "ATT_FLAG" in df.columns:
            # Explicit handling: in BATADAL_dataset04.csv, -999 marks UNLABELLED rows!
            flags = df["ATT_FLAG"].to_numpy()
            known_mask = flags != -999
            y_true = np.where(flags == 1, 1, 0)
            # Note partial label coverage clearly
            schedule_meta = {
                "note": "BATADAL_dataset04.csv is partially labelled; -999 rows are NOT confirmed normal.",
                "total_rows": int(len(flags)),
                "rows_flagged_attack_1": int(np.sum(flags == 1)),
                "rows_flagged_zero_0": int(np.sum(flags == 0)),
                "rows_flagged_unlabelled_minus999": int(np.sum(~known_mask)),
            }
    else:
        sched_path = resolve_path(cfg, cfg["dataset"]["test_schedule_json"])
        if sched_path.is_file():
            y_true, event_windows, schedule_meta = _build_labels_from_schedule(timestamps, sched_path)
            # One-sample boundary sensitivity check (shrink/expand endpoints by 1 sample)
            y_minus = np.zeros(len(df), dtype=int)
            y_plus = np.zeros(len(df), dtype=int)
            for ev in event_windows:
                s0 = min(ev["start_idx"] + 1, ev["end_idx"])
                e0 = max(ev["end_idx"] - 1, s0)
                y_minus[s0 : e0 + 1] = 1
                s1 = max(ev["start_idx"] - 1, 0)
                e1 = min(ev["end_idx"] + 1, len(df) - 1)
                y_plus[s1 : e1 + 1] = 1
            boundary_sensitivity = {
                "nominal_attack_rows": int(y_true.sum()),
                "shrunk_1sample_attack_rows": int(y_minus.sum()),
                "expanded_1sample_attack_rows": int(y_plus.sum()),
            }
        else:
            print(
                f"Notice: {sched_path} not found. Saved raw scores/predictions without computing "
                "label-dependent test metrics. Visually verify Attacks_TestDataset.png first."
            )

    # Step 3: Compute metrics & export detection_events.csv + detection_metrics.csv
    metric_rows: list[dict[str, Any]] = []
    event_records: list[dict[str, Any]] = []
    plot_preds: dict[str, dict[str, Any]] = {}

    for name, pdata in raw_preds.items():
        if y_true is not None:
            m = compute_detection_metrics(
                y_true=y_true,
                y_pred=pdata["y_pred"],
                scores=pdata["scores"],
                event_windows=event_windows,
                merge_gap_samples=merge_gap,
            )
            pdata["metrics"] = m
            row = {
                "run_id": run_id,
                "split": split,
                "detector_id": name,
                "model_version": pdata["model_version"],
                "seed": pdata["seed"],
                "threshold": round(float(pdata["threshold"]), 6),
                "data_sha256": data_sha,
                "label_source": label_source,
                "n_samples": int(len(df)),
                **{k: v for k, v in m.items() if k != "detected_event_delays_hours"},
            }
            metric_rows.append(row)

        # Export alert events (cap top details per detector for readability; full binary series saved separately)
        alert_idx = np.flatnonzero(pdata["y_pred"] == 1)
        if name in ("M1_robust_median_mad", m2_models[0].detector_id, (m3.detector_id if m3 else "")):
            plot_preds[name] = pdata
            for i in alert_idx:
                top_feats = (
                    top_k_feature_names(pdata["contrib"][i], feat_cols, k=3)
                    if pdata["contrib"] is not None
                    else []
                )
                event_records.append(
                    {
                        "run_id": run_id,
                        "timestamp": str(timestamps.iloc[i]),
                        "detector_id": name,
                        "model_version": pdata["model_version"],
                        "alert_score": round(float(pdata["scores"][i]), 5),
                        "threshold": round(float(pdata["threshold"]), 5),
                        "affected_features": ";".join(top_feats),
                        "top_contributing_features": ";".join(top_feats),
                        "asset_context": "see_stage1_tag_mapping",
                        "data_quality_flags": "",
                        "evidence_id": f"EV-{split}-{name}-{i}",
                    }
                )

    events_df = pd.DataFrame(event_records)
    events_df.to_csv(metrics_dir / f"detection_events_{split}.csv", index=False)
    if split == "test":
        events_df.to_csv(metrics_dir / "detection_events.csv", index=False)

    summary_payload: dict[str, Any] = {
        "run_id": run_id,
        "split": split,
        "generated_at_utc": utc_now_iso(),
        "data_sha256": data_sha,
        "label_source": label_source,
        "labels_available": y_true is not None,
        "schedule_metadata": schedule_meta,
        "event_windows": event_windows,
        "boundary_sensitivity": boundary_sensitivity,
        "metrics": metric_rows,
        "m2_aggregate": None,
    }

    if metric_rows:
        metrics_df = pd.DataFrame(metric_rows)
        metrics_df.to_csv(metrics_dir / f"detection_metrics_{split}.csv", index=False)
        if split == "test":
            metrics_df.to_csv(metrics_dir / "detection_metrics.csv", index=False)

        # Compute mean +/- SD across the 5 Isolation Forest seeds
        m2_sub = metrics_df[metrics_df["detector_id"].str.startswith("M2_isolation_forest")]
        if not m2_sub.empty:
            agg: dict[str, Any] = {"n_seeds": int(len(m2_sub))}
            for col in ("precision", "recall", "f1", "fpr", "false_alarms_per_24h", "pr_auc", "event_detection_rate"):
                vals = pd.to_numeric(m2_sub[col], errors="coerce").dropna()
                agg[f"{col}_mean"] = float(vals.mean()) if len(vals) else None
                agg[f"{col}_std"] = float(vals.std(ddof=1)) if len(vals) > 1 else 0.0
            summary_payload["m2_aggregate"] = agg

        # Save plots only for test (or calibration if test not yet ready)
        if split == "test":
            _save_detection_plots(
                timestamps=timestamps,
                y_true=y_true,
                predictions=plot_preds,
                event_windows=event_windows,
                fig_dir=fig_dir,
                split_name=split,
            )

    (metrics_dir / f"detection_summary_{split}.json").write_text(
        json.dumps(summary_payload, indent=2), encoding="utf-8"
    )
    print(f"Stage 2 evaluation ({split}) complete: labels_available={y_true is not None}, rows={len(df)}, alert_events={len(events_df)}")
    return summary_payload
