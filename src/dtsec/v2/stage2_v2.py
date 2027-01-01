"""Work Package 2 (Stage 2 V2): Calibration-only threshold sensitivity, M2 occlusion attribution, and drift/synthetic stress suite.

Strictly separates:
  (a) Real BATADAL public benchmark evaluation (schedule-derived post-scoring labels)
  (b) Synthetic telemetry-level perturbations from a reserved normal-only donor split
Never leaks held-out test labels or autonomously updates frozen models/thresholds.
"""

from __future__ import annotations

import json
import math
import pickle
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp

from dtsec.config import resolve_path
from dtsec.data.audit import load_batadal_csv, resolve_test_csv_path
from dtsec.logging_utils import sha256_file
from dtsec.stage2.detectors import (
    M1RobustStatDetector,
    M2IsolationForestDetector,
    M3TemporalResidualDetector,
)
from dtsec.stage2.metrics import compute_detection_metrics
from dtsec.stage2.pipeline import _build_labels_from_schedule, _feature_columns
from dtsec.v2.crypto import sha256_hex


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float | None, float | None]:
    """95% Wilson score confidence interval for binomial proportions."""
    if total == 0:
        return None, None
    p = successes / total
    denom = 1.0 + z**2 / total
    center = (p + z**2 / (2.0 * total)) / denom
    half = z * math.sqrt((p * (1.0 - p) + z**2 / (4.0 * total)) / total) / denom
    return round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)


def compute_psi(ref: np.ndarray, cur: np.ndarray, bins: int = 10) -> float:
    """Population Stability Index (PSI) between 1D reference and current arrays."""
    ref = np.asarray(ref, dtype=float)
    cur = np.asarray(cur, dtype=float)
    if np.std(ref) < 1e-12:
        return 0.0 if np.std(cur) < 1e-12 and abs(np.mean(cur) - np.mean(ref)) < 1e-9 else 1.0
    edges = np.quantile(ref, np.linspace(0.0, 1.0, bins + 1))
    edges = np.unique(edges)
    if len(edges) < 3:
        return 0.0
    edges[0] = -np.inf
    edges[-1] = np.inf
    ref_counts, _ = np.histogram(ref, bins=edges)
    cur_counts, _ = np.histogram(cur, bins=edges)
    ref_pct = np.clip(ref_counts / max(len(ref), 1), 1e-4, 1.0)
    cur_pct = np.clip(cur_counts / max(len(cur), 1), 1e-4, 1.0)
    return float(np.sum((cur_pct - ref_pct) * np.log(cur_pct / ref_pct)))


def m2_occlusion_attribution(
    m2_model: M2IsolationForestDetector,
    x_flagged: np.ndarray,
    fit_median: np.ndarray,
    feature_names: list[str],
    top_k: int = 3,
) -> tuple[list[list[str]], list[dict[str, Any]]]:
    """Model-specific leave-one-feature-out occlusion attribution for M2 Isolation Forest.

    delta_score = original_score - occluded_score (positive = feature increased anomaly score).
    Explicitly NOT SHAP, causal inference, or proof that a feature caused an attack.
    """
    if len(x_flagged) == 0:
        return [], []
    orig_scores = m2_model.score(x_flagged)
    n_rows, n_feats = x_flagged.shape
    deltas = np.zeros((n_rows, n_feats), dtype=float)
    for j in range(n_feats):
        x_occ = x_flagged.copy()
        x_occ[:, j] = fit_median[j]
        occ_scores = m2_model.score(x_occ)
        deltas[:, j] = orig_scores - occ_scores

    top_lists: list[list[str]] = []
    detail_rows: list[dict[str, Any]] = []
    for i in range(n_rows):
        order = np.argsort(deltas[i])[::-1][:top_k]
        feats = [feature_names[int(j)] for j in order]
        top_lists.append(feats)
        for rank, j in enumerate(order, start=1):
            detail_rows.append(
                {
                    "row_offset": i,
                    "rank": rank,
                    "feature": feature_names[int(j)],
                    "original_score": round(float(orig_scores[i]), 6),
                    "delta_score_occlusion": round(float(deltas[i, j]), 6),
                }
            )
    return top_lists, detail_rows


def _apply_synthetic_perturbation(
    base_win: np.ndarray,
    col_stds: np.ndarray,
    condition: str,
    rng: np.random.Generator,
    attack_col_idx: int,
    extra_col_idx: list[int],
) -> tuple[np.ndarray, dict[str, Any]]:
    """Apply deterministic telemetry-level perturbation to a donor window (NOT WNTR hydraulic simulation)."""
    w = base_win.copy()
    t = len(w)
    params: dict[str, Any] = {"condition": condition, "target_col_idx": attack_col_idx}

    if condition == "clean":
        return w, params
    if condition == "benign_offset":
        shift = 0.25 * max(col_stds[attack_col_idx], 0.1)
        w[:, attack_col_idx] += shift
        params["offset_sigma"] = 0.25
    elif condition == "benign_noise":
        sigma = 0.20 * max(col_stds[attack_col_idx], 0.1)
        w[:, attack_col_idx] += rng.normal(0.0, sigma, size=t)
        params["noise_sigma"] = 0.20
    elif condition == "benign_slow_drift":
        drift = np.linspace(0.0, 0.50 * max(col_stds[attack_col_idx], 0.1), t)
        w[:, attack_col_idx] += drift
        params["end_drift_sigma"] = 0.50
    elif condition == "benign_regime_shift":
        for idx in extra_col_idx:
            w[:, idx] += 0.35 * max(col_stds[idx], 0.1)
        params["shifted_cols"] = extra_col_idx
        params["shift_sigma"] = 0.35
    elif condition == "attack_fdi":
        # Sudden sustained false-data injection on second half of window
        s = t // 2
        amp = 4.0 * max(col_stds[attack_col_idx], 0.5)
        w[s:, attack_col_idx] += amp
        params.update({"start_idx": s, "amplitude_sigma": 4.0})
    elif condition == "attack_replay":
        s = t // 2
        src_len = min(24, t // 4)
        src_slice = w[0:src_len, attack_col_idx]
        rep = np.resize(src_slice, t - s)
        w[s:, attack_col_idx] = rep
        params.update({"start_idx": s, "replay_period_hours": src_len})
    elif condition == "attack_stuck_at":
        s = t // 2
        w[s:, attack_col_idx] = w[s, attack_col_idx]
        params.update({"start_idx": s, "stuck_value": float(w[s, attack_col_idx])})
    elif condition == "attack_scaling":
        s = t // 2
        w[s:, attack_col_idx] = w[s:, attack_col_idx] * 2.5 + 1.0
        params.update({"start_idx": s, "scale_factor": 2.5})
    elif condition == "attack_coordinated":
        s = t // 2
        for idx in extra_col_idx:
            w[s:, idx] += 3.5 * max(col_stds[idx], 0.5)
        params.update({"start_idx": s, "cols": extra_col_idx, "amplitude_sigma": 3.5})
    else:
        raise ValueError(f"Unknown synthetic condition: {condition}")
    return w, params


def run_stage2_v2(cfg: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Run full V2 Stage 2 pipeline and save all outputs strictly inside artifacts/experiment_v2/."""
    raw_dir = resolve_path(cfg, cfg["paths"]["data_raw"])
    meta_dir = resolve_path(cfg, cfg["paths"]["data_metadata"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    manifests_dir = resolve_path(cfg, cfg["paths"]["artifacts_manifests"])
    synth_dir = resolve_path(cfg, cfg["paths"]["artifacts_synthetic"])
    for d in (metrics_dir, manifests_dir, synth_dir):
        d.mkdir(parents=True, exist_ok=True)

    s2_cfg = cfg["stage2_v2"]
    train1_path = raw_dir / cfg["dataset"]["files"]["train1"]
    test_csv = resolve_test_csv_path(cfg)
    sched_path = resolve_path(cfg, cfg["dataset"]["test_schedule_json"])

    df1 = load_batadal_csv(train1_path)
    df_test = load_batadal_csv(test_csv)
    feat_cols = _feature_columns(df1)

    n = len(df1)
    n_fit = int(n * float(s2_cfg["fit_fraction"]))
    n_cal = int(n * float(s2_cfg["calibration_fraction"]))
    # Chronological non-overlapping splits
    df_fit = df1.iloc[:n_fit].reset_index(drop=True)
    df_cal = df1.iloc[n_fit : n_fit + n_cal].reset_index(drop=True)
    df_donor = df1.iloc[n_fit + n_cal :].reset_index(drop=True)

    x_fit = df_fit[feat_cols].to_numpy(dtype=float)
    x_cal = df_cal[feat_cols].to_numpy(dtype=float)
    x_donor = df_donor[feat_cols].to_numpy(dtype=float)
    x_test = df_test[feat_cols].to_numpy(dtype=float)
    fit_median = np.nanmedian(x_fit, axis=0)
    fit_std = np.nanstd(x_fit, axis=0)

    # Fit detectors strictly on normal-only fit partition
    m1 = M1RobustStatDetector(
        mad_eps=float(s2_cfg["m1"]["mad_eps"]),
        scale_factor=float(s2_cfg["m1"]["scale_factor"]),
    ).fit(x_fit)
    m2_seeds = [int(s) for s in s2_cfg["m2"]["seeds"]]
    m2_models = [
        M2IsolationForestDetector(
            seed=s,
            n_estimators=int(s2_cfg["m2"]["n_estimators"]),
            max_samples=s2_cfg["m2"]["max_samples"],
            contamination=s2_cfg["m2"]["contamination"],
        ).fit(x_fit)
        for s in m2_seeds
    ]
    rep_seed = int(s2_cfg["m2"]["downstream_representative_seed"])
    m2_rep = next(m for m in m2_models if m.seed == rep_seed)

    m3 = M3TemporalResidualDetector(
        lags=tuple(int(v) for v in s2_cfg["m3_temporal_fallback"]["lags"]),
        alpha=float(s2_cfg["m3_temporal_fallback"]["alpha"]),
    ).fit(x_fit)

    # Save frozen V2 model bundle strictly under artifacts/experiment_v2/snapshots/models/ (gitignored)
    model_dir = resolve_path(cfg, cfg["paths"]["artifacts_snapshots"]) / "models"
    model_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = model_dir / f"frozen_detectors_v2_{run_id}.pkl"
    with bundle_path.open("wb") as handle:
        pickle.dump({"m1": m1, "m2_models": m2_models, "m3": m3, "feat_cols": feat_cols}, handle)
    model_hash = sha256_file(bundle_path)

    # Compute raw scores BEFORE touching any test labels!
    m1_cal_sc, _ = m1.score_and_contrib(x_cal)
    m1_test_sc, m1_test_contrib = m1.score_and_contrib(x_test)
    m3_cal_sc, _ = m3.score_and_contrib(x_cal)
    m3_test_sc, m3_test_contrib = m3.score_and_contrib(x_test)
    max_lag = max(m3.lags)

    m2_cal_scores = {m.seed: m.score(x_cal) for m in m2_models}
    m2_test_scores = {m.seed: m.score(x_test) for m in m2_models}

    # Attach schedule-derived test labels STRICTLY AFTER scoring
    test_ts = df_test["DATETIME_PARSED"] if "DATETIME_PARSED" in df_test.columns else df_test["DATETIME"]
    y_test, event_windows, _ = _build_labels_from_schedule(test_ts, sched_path)
    merge_gap = int(s2_cfg["alert_merge_gap_samples"])
    quantiles = [float(q) for q in s2_cfg["calibration_quantiles"]]
    default_q = float(s2_cfg["default_quantile"])

    # 2.1 Calibration-only threshold sensitivity on held-out BATADAL test set
    sens_rows: list[dict[str, Any]] = []
    for q in quantiles:
        thr_m1 = float(np.quantile(m1_cal_sc, q))
        m_m1 = compute_detection_metrics(
            y_true=y_test, y_pred=(m1_test_sc > thr_m1).astype(int), scores=m1_test_sc,
            event_windows=event_windows, merge_gap_samples=merge_gap,
        )
        sens_rows.append({"run_id": run_id, "detector_id": "M1_robust_median_mad", "seed": None, "calibration_quantile": q, "threshold": round(thr_m1, 6), "model_sha256": model_hash, "evidence_type": "real_batadal_benchmark", **{k: v for k, v in m_m1.items() if k != "detected_event_delays_hours"}})

        for m in m2_models:
            thr_m2 = float(np.quantile(m2_cal_scores[m.seed], q))
            m_m2 = compute_detection_metrics(
                y_true=y_test, y_pred=(m2_test_scores[m.seed] > thr_m2).astype(int), scores=m2_test_scores[m.seed],
                event_windows=event_windows, merge_gap_samples=merge_gap,
            )
            sens_rows.append({"run_id": run_id, "detector_id": m.detector_id, "seed": m.seed, "calibration_quantile": q, "threshold": round(thr_m2, 6), "model_sha256": model_hash, "evidence_type": "real_batadal_benchmark", **{k: v for k, v in m_m2.items() if k != "detected_event_delays_hours"}})

        thr_m3 = float(np.quantile(m3_cal_sc[max_lag:], q))
        m_m3 = compute_detection_metrics(
            y_true=y_test, y_pred=(m3_test_sc > thr_m3).astype(int), scores=m3_test_sc,
            event_windows=event_windows, merge_gap_samples=merge_gap,
        )
        sens_rows.append({"run_id": run_id, "detector_id": m3.detector_id, "seed": None, "calibration_quantile": q, "threshold": round(thr_m3, 6), "model_sha256": model_hash, "evidence_type": "real_batadal_benchmark", **{k: v for k, v in m_m3.items() if k != "detected_event_delays_hours"}})

    sens_df = pd.DataFrame(sens_rows)
    sens_df.to_csv(metrics_dir / "stage2_v2_threshold_sensitivity.csv", index=False)

    # Save default quantile (0.99) held-out test metrics CSV
    def_df = sens_df[sens_df["calibration_quantile"] == default_q].copy()
    def_df.to_csv(metrics_dir / "stage2_v2_batadal_test_metrics.csv", index=False)

    # 2.2 M2 seed-42 genuine occlusion-based feature attribution + verified Stage 1 asset mapping
    tag_map_df = pd.read_csv(meta_dir / "tag_mapping.csv")
    tag_to_asset = dict(zip(tag_map_df["source_column"], tag_map_df["asset_id"]))

    thr_m2_def = float(np.quantile(m2_cal_scores[rep_seed], default_q))
    m2_rep_sc = m2_test_scores[rep_seed]
    flagged_idx = np.flatnonzero(m2_rep_sc > thr_m2_def)
    top_lists, attr_details = m2_occlusion_attribution(m2_rep, x_test[flagged_idx], fit_median, feat_cols, top_k=3)

    m2_event_rows: list[dict[str, Any]] = []
    for k, row_idx in enumerate(flagged_idx):
        feats = top_lists[k]
        assets = [tag_to_asset.get(f, "UNKNOWN") for f in feats]
        m2_event_rows.append(
            {
                "run_id": run_id,
                "evidence_id": f"EV-V2-M2S{rep_seed}-{int(row_idx)}",
                "timestamp": str(test_ts.iloc[int(row_idx)]),
                "detector_id": m2_rep.detector_id,
                "alert_score": round(float(m2_rep_sc[int(row_idx)]), 6),
                "threshold": round(thr_m2_def, 6),
                "affected_features": ";".join(feats),
                "top_contributing_features": ";".join(feats),
                "mapped_assets": ";".join(assets),
                "attribution_method": "leave_one_feature_out_median_occlusion_NOT_SHAP",
            }
        )
    m2_ev_df = pd.DataFrame(m2_event_rows)
    m2_ev_df.to_csv(metrics_dir / "stage2_v2_m2_seed42_events_with_attribution.csv", index=False)

    # Enrich detail rows with feature name, mapped asset, and event_id
    for d in attr_details:
        off = d["row_offset"]
        d["evidence_id"] = m2_event_rows[off]["evidence_id"]
        d["mapped_asset"] = tag_to_asset.get(d["feature"], "UNKNOWN")
    pd.DataFrame(attr_details).to_csv(metrics_dir / "stage2_v2_m2_occlusion_attribution_details.csv", index=False)

    # 2.3 Drift monitoring on real BATADAL test vs fit (advisory only!)
    drift_cfg = s2_cfg["drift"]
    real_drift_rows = []
    for j, col in enumerate(feat_cols):
        psi = compute_psi(x_fit[:, j], x_test[:, j], bins=int(drift_cfg["psi_bins"]))
        ks_stat, ks_p = ks_2samp(x_fit[:, j], x_test[:, j])
        status = (
            "DRIFT_ALERT_REVIEW_RECOMMENDED"
            if psi >= float(drift_cfg["psi_alert_threshold"])
            else ("DRIFT_WARN" if psi >= float(drift_cfg["psi_warn_threshold"]) else "STABLE")
        )
        real_drift_rows.append(
            {
                "run_id": run_id,
                "feature": col,
                "psi": round(psi, 4),
                "ks_statistic": round(float(ks_stat), 4),
                "ks_pvalue": float(ks_p),
                "drift_status": status,
                "autonomous_update": False,
            }
        )
    pd.DataFrame(real_drift_rows).to_csv(metrics_dir / "stage2_v2_real_batadal_drift.csv", index=False)

    # Synthetic telemetry stress suite (30 episodes x 10 conditions from reserved donor)
    syn_cfg = s2_cfg["synthetic_stress"]
    n_ep = int(syn_cfg["episodes_per_condition"])
    win_len = int(syn_cfg["window_length"])
    rng = np.random.default_rng(int(syn_cfg["seed"]))

    active_cols = [j for j in range(len(feat_cols)) if fit_std[j] > 1e-4]
    conditions = [
        "clean",
        "benign_offset",
        "benign_noise",
        "benign_slow_drift",
        "benign_regime_shift",
        "attack_fdi",
        "attack_replay",
        "attack_stuck_at",
        "attack_scaling",
        "attack_coordinated",
    ]
    thr_m3_def = float(np.quantile(m3_cal_sc[max_lag:], default_q))
    max_start = len(x_donor) - win_len
    if max_start <= 0:
        raise ValueError("Reserved donor split smaller than synthetic window length!")

    syn_rows: list[dict[str, Any]] = []
    syn_truth: list[dict[str, Any]] = []

    for cond in conditions:
        is_attack = cond.startswith("attack_")
        is_benign_shift = cond.startswith("benign_")
        for ep in range(n_ep):
            start_pos = int(rng.integers(0, max_start + 1))
            base_win = x_donor[start_pos : start_pos + win_len]
            target_col = int(rng.choice(active_cols))
            extra_cols = [int(c) for c in rng.choice(active_cols, size=min(3, len(active_cols)), replace=False)]

            pert_win, params = _apply_synthetic_perturbation(base_win, fit_std, cond, rng, target_col, extra_cols)
            s_idx = int(params.get("start_idx", win_len // 2))

            m2_sc = m2_rep.score(pert_win)
            m3_sc, _ = m3.score_and_contrib(pert_win)
            m2_alerts = (m2_sc > thr_m2_def).astype(int)
            m3_alerts = (m3_sc > thr_m3_def).astype(int)

            # PSI on target feature vs fit distribution
            psi_val = compute_psi(x_fit[:, target_col], pert_win[:, target_col], bins=int(drift_cfg["psi_bins"]))
            ks_val, _ = ks_2samp(x_fit[:, target_col], pert_win[:, target_col])
            drift_flagged = psi_val >= float(drift_cfg["psi_alert_threshold"])

            # For attack conditions, check alert on second half [s_idx, end); for benign/clean, check full window FP
            eval_slice = slice(s_idx, win_len) if is_attack else slice(max_lag, win_len)
            m2_hit = bool(m2_alerts[eval_slice].any())
            m3_hit = bool(m3_alerts[eval_slice].any())

            m2_delay = int(np.flatnonzero(m2_alerts[s_idx:] == 1)[0]) if (is_attack and m2_hit) else None
            m3_delay = int(np.flatnonzero(m3_alerts[s_idx:] == 1)[0]) if (is_attack and m3_hit) else None

            ep_id = f"SYN-{cond}-{ep+1:02d}"
            syn_truth.append(
                {
                    "episode_id": ep_id,
                    "condition": cond,
                    "is_attack": is_attack,
                    "is_benign_shift": is_benign_shift,
                    "donor_start_row": start_pos,
                    "target_feature": feat_cols[target_col],
                    "params": json.dumps(params),
                }
            )
            syn_rows.append(
                {
                    "run_id": run_id,
                    "episode_id": ep_id,
                    "evidence_type": "synthetic_telemetry_perturbation_NOT_BATADAL",
                    "condition": cond,
                    "is_attack": is_attack,
                    "is_benign_shift": is_benign_shift,
                    "target_feature": feat_cols[target_col],
                    "psi": round(psi_val, 4),
                    "ks_stat": round(float(ks_val), 4),
                    "drift_alert": drift_flagged,
                    "m2_alert_triggered": m2_hit,
                    "m3_alert_triggered": m3_hit,
                    "m2_delay_hours": m2_delay,
                    "m3_delay_hours": m3_delay,
                    "m2_fp_rate_window": round(float(m2_alerts[eval_slice].mean()), 4) if not is_attack else None,
                    "m3_fp_rate_window": round(float(m3_alerts[eval_slice].mean()), 4) if not is_attack else None,
                }
            )

    pd.DataFrame(syn_truth).to_csv(synth_dir / "stage2_v2_synthetic_ground_truth.csv", index=False)
    syn_df = pd.DataFrame(syn_rows)
    syn_df.to_csv(metrics_dir / "stage2_v2_synthetic_stress_episodes.csv", index=False)

    stress_summary = []
    for cond, grp in syn_df.groupby("condition", sort=True):
        n_g = len(grp)
        m2_c = int(grp["m2_alert_triggered"].sum())
        m3_c = int(grp["m3_alert_triggered"].sum())
        dr_c = int(grp["drift_alert"].sum())
        m2_lo, m2_hi = wilson_ci(m2_c, n_g)
        m3_lo, m3_hi = wilson_ci(m3_c, n_g)
        stress_summary.append(
            {
                "condition": cond,
                "episodes": n_g,
                "is_attack": bool(grp["is_attack"].iloc[0]),
                "mean_psi": round(float(grp["psi"].mean()), 4),
                "mean_ks": round(float(grp["ks_stat"].mean()), 4),
                "drift_alert_rate": round(dr_c / n_g, 4),
                "m2_trigger_count": m2_c,
                "m2_trigger_rate": round(m2_c / n_g, 4),
                "m2_ci95_low": m2_lo,
                "m2_ci95_high": m2_hi,
                "m3_trigger_count": m3_c,
                "m3_trigger_rate": round(m3_c / n_g, 4),
                "m3_ci95_low": m3_lo,
                "m3_ci95_high": m3_hi,
                "m2_median_delay_h": float(grp["m2_delay_hours"].dropna().median()) if grp["m2_delay_hours"].notna().any() else None,
                "m3_median_delay_h": float(grp["m3_delay_hours"].dropna().median()) if grp["m3_delay_hours"].notna().any() else None,
            }
        )
    stress_df = pd.DataFrame(stress_summary)
    stress_df.to_csv(metrics_dir / "stage2_v2_synthetic_stress_summary.csv", index=False)

    # Record lineage & summary
    summary = {
        "run_id": run_id,
        "evidence_type": "real_batadal_benchmark_and_separate_synthetic_stress",
        "splits": {
            "train1_total_rows": n,
            "fit_rows": n_fit,
            "fit_range": [str(df_fit["DATETIME_PARSED"].iloc[0]), str(df_fit["DATETIME_PARSED"].iloc[-1])],
            "calibration_rows": n_cal,
            "calibration_range": [str(df_cal["DATETIME_PARSED"].iloc[0]), str(df_cal["DATETIME_PARSED"].iloc[-1])],
            "donor_rows": len(df_donor),
            "donor_range": [str(df_donor["DATETIME_PARSED"].iloc[0]), str(df_donor["DATETIME_PARSED"].iloc[-1])],
            "heldout_test_rows": len(df_test),
        },
        "source_hashes": {
            "train1_sha256": sha256_file(train1_path),
            "test_csv_sha256": sha256_file(test_csv),
            "test_schedule_sha256": sha256_file(sched_path),
        },
        "model_bundle_path": str(bundle_path),
        "model_bundle_sha256": model_hash,
        "quantiles_evaluated": quantiles,
        "default_quantile": default_q,
        "m2_seed42_flagged_rows": int(len(flagged_idx)),
        "m2_seed42_attributed_rows": int(len(m2_ev_df)),
        "m2_attribution_method": "leave_one_feature_out_median_occlusion_NOT_SHAP",
        "real_drift_alert_features": int(sum(1 for r in real_drift_rows if r["drift_status"] == "DRIFT_ALERT_REVIEW_RECOMMENDED")),
        "synthetic_episodes_total": int(len(syn_df)),
        "synthetic_conditions": conditions,
        "autonomous_online_learning": False,
        "test_schedule_exposed_to_fit_or_threshold": False,
    }
    (metrics_dir / "stage2_v2_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(
        f"Stage 2 V2 complete: fit={n_fit}, cal={n_cal}, donor={len(df_donor)}, "
        f"M2s42_attributed={len(m2_ev_df)}, real_drift_alerts={summary['real_drift_alert_features']}, "
        f"synthetic_episodes={len(syn_df)}"
    )
    return summary
