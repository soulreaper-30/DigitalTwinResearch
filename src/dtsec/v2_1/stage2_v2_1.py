"""Stage 2 V2.1: Corrected PSI (discrete/binary/constant-safe), separate normal/attack drift
with Benjamini-Hochberg FDR, non-overlapping paired 48h synthetic donor blocks, persistence/cooldown
operational alert evaluation, and REAL M2 seed-42 handoff to Stage 3 (zero labels leaked).
"""

from __future__ import annotations

import json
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
from dtsec.v2.stage2_v2 import _apply_synthetic_perturbation, m2_occlusion_attribution


def compute_psi_v2(
    ref: np.ndarray,
    cur: np.ndarray,
    *,
    bins: int = 10,
    discrete_max_unique: int = 10,
    eps: float = 1e-4,
) -> float | None:
    """Safe PSI handling empty/NaN, constant, binary, and low-cardinality discrete SCADA features."""
    ref = np.asarray(ref, dtype=float)
    cur = np.asarray(cur, dtype=float)
    ref = ref[np.isfinite(ref)]
    cur = cur[np.isfinite(cur)]
    if len(ref) == 0 or len(cur) == 0:
        return None

    ref_uniq = np.unique(ref)
    cur_uniq = np.unique(cur)

    # Discrete / constant / binary / low-cardinality exact category comparison
    if len(ref_uniq) <= discrete_max_unique or len(cur_uniq) <= discrete_max_unique:
        cats = np.union1d(ref_uniq, cur_uniq)
        if len(cats) == 1:
            return 0.0
        ref_p = np.array([np.sum(ref == c) / len(ref) for c in cats], dtype=float)
        cur_p = np.array([np.sum(cur == c) / len(cur) for c in cats], dtype=float)
        ref_p = np.clip(ref_p, eps, 1.0)
        cur_p = np.clip(cur_p, eps, 1.0)
        ref_p /= ref_p.sum()
        cur_p /= cur_p.sum()
        return float(np.sum((cur_p - ref_p) * np.log(cur_p / ref_p)))

    edges = np.unique(np.quantile(ref, np.linspace(0.0, 1.0, bins + 1)))
    if len(edges) < 3:
        # Fallback to exact category proportions if quantiles collapsed
        cats = np.union1d(ref_uniq, cur_uniq)
        ref_p = np.clip(np.array([np.sum(ref == c) / len(ref) for c in cats]), eps, 1.0)
        cur_p = np.clip(np.array([np.sum(cur == c) / len(cur) for c in cats]), eps, 1.0)
        ref_p /= ref_p.sum()
        cur_p /= cur_p.sum()
        return float(np.sum((cur_p - ref_p) * np.log(cur_p / ref_p)))

    edges[0] = -np.inf
    edges[-1] = np.inf
    ref_cnt, _ = np.histogram(ref, bins=edges)
    cur_cnt, _ = np.histogram(cur, bins=edges)
    ref_p = np.clip(ref_cnt / len(ref), eps, 1.0)
    cur_p = np.clip(cur_cnt / len(cur), eps, 1.0)
    ref_p /= ref_p.sum()
    cur_p /= cur_p.sum()
    return float(np.sum((cur_p - ref_p) * np.log(cur_p / ref_p)))


def benjamini_hochberg(pvalues: list[float]) -> list[float]:
    """Compute Benjamini-Hochberg FDR-adjusted q-values."""
    m = len(pvalues)
    if m == 0:
        return []
    order = np.argsort(pvalues)
    ranked = np.asarray(pvalues, dtype=float)[order]
    adj = np.empty(m, dtype=float)
    prev = 1.0
    for i in range(m - 1, -1, -1):
        val = min(prev, ranked[i] * m / (i + 1))
        adj[i] = val
        prev = val
    out = np.empty(m, dtype=float)
    out[order] = adj
    return [float(x) for x in out]


def apply_persistence_and_cooldown(alerts: np.ndarray, *, min_consecutive: int = 1, cooldown: int = 0) -> np.ndarray:
    """Deterministic causal alert filter (no future leakage)."""
    out = np.zeros(len(alerts), dtype=int)
    run = 0
    cool = 0
    for i, a in enumerate(alerts):
        if a == 1:
            run += 1
        else:
            run = 0
        if cool > 0:
            cool -= 1
            continue
        if run >= min_consecutive:
            out[i] = 1
            if cooldown > 0:
                cool = cooldown
    return out


def run_stage2_v2_1(cfg: dict[str, Any], run_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run Stage 2 V2.1 and return (summary, actual_m2_seed42_events_for_stage3_NO_LABELS)."""
    raw_dir = resolve_path(cfg, cfg["paths"]["data_raw"])
    meta_dir = resolve_path(cfg, cfg["paths"]["data_metadata"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    synth_dir = resolve_path(cfg, cfg["paths"]["artifacts_synthetic"])
    model_dir = resolve_path(cfg, cfg["paths"]["artifacts_snapshots"]) / "models"
    for d in (metrics_dir, synth_dir, model_dir):
        d.mkdir(parents=True, exist_ok=True)

    s2_cfg = cfg["stage2_v2_1"]
    train1_path = raw_dir / cfg["dataset"]["files"]["train1"]
    test_csv = resolve_test_csv_path(cfg)
    sched_path = resolve_path(cfg, cfg["dataset"]["test_schedule_json"])

    df1 = load_batadal_csv(train1_path)
    df_test = load_batadal_csv(test_csv)
    feat_cols = _feature_columns(df1)

    n = len(df1)
    n_fit = int(n * float(s2_cfg["fit_fraction"]))
    n_cal = int(n * float(s2_cfg["calibration_fraction"]))
    df_fit = df1.iloc[:n_fit].reset_index(drop=True)
    df_cal = df1.iloc[n_fit : n_fit + n_cal].reset_index(drop=True)
    df_donor = df1.iloc[n_fit + n_cal :].reset_index(drop=True)

    x_fit = df_fit[feat_cols].to_numpy(dtype=float)
    x_cal = df_cal[feat_cols].to_numpy(dtype=float)
    x_donor = df_donor[feat_cols].to_numpy(dtype=float)
    x_test = df_test[feat_cols].to_numpy(dtype=float)
    fit_median = np.nanmedian(x_fit, axis=0)
    fit_std = np.nanstd(x_fit, axis=0)

    # Fit strictly on normal-only fit partition
    m1 = M1RobustStatDetector(mad_eps=float(s2_cfg["m1"]["mad_eps"]), scale_factor=float(s2_cfg["m1"]["scale_factor"])).fit(x_fit)
    m2_seeds = [int(s) for s in s2_cfg["m2"]["seeds"]]
    m2_models = [M2IsolationForestDetector(seed=s, n_estimators=int(s2_cfg["m2"]["n_estimators"]), max_samples=s2_cfg["m2"]["max_samples"], contamination=s2_cfg["m2"]["contamination"]).fit(x_fit) for s in m2_seeds]
    rep_seed = int(s2_cfg["m2"]["downstream_representative_seed"])
    m2_rep = next(m for m in m2_models if m.seed == rep_seed)
    m3 = M3TemporalResidualDetector(lags=tuple(int(v) for v in s2_cfg["m3_temporal_fallback"]["lags"]), alpha=float(s2_cfg["m3_temporal_fallback"]["alpha"])).fit(x_fit)
    max_lag = max(m3.lags)

    bundle_path = model_dir / f"frozen_detectors_v2_1_{run_id}.pkl"
    with bundle_path.open("wb") as handle:
        pickle.dump({"m1": m1, "m2_models": m2_models, "m3": m3, "feat_cols": feat_cols}, handle)
    model_hash = sha256_file(bundle_path)

    # Score BEFORE attaching any labels
    m1_cal_sc, _ = m1.score_and_contrib(x_cal)
    m1_test_sc, _ = m1.score_and_contrib(x_test)
    m3_cal_sc, _ = m3.score_and_contrib(x_cal)
    m3_test_sc, _ = m3.score_and_contrib(x_test)
    m2_cal_scores = {m.seed: m.score(x_cal) for m in m2_models}
    m2_test_scores = {m.seed: m.score(x_test) for m in m2_models}

    # Build M2 seed-42 flagged events & occlusion attribution BEFORE touching test labels!
    default_q = float(s2_cfg["default_quantile"])
    thr_m2_def = float(np.quantile(m2_cal_scores[rep_seed], default_q))
    m2_rep_sc = m2_test_scores[rep_seed]
    flagged_idx = np.flatnonzero(m2_rep_sc > thr_m2_def)
    top_lists, attr_details = m2_occlusion_attribution(m2_rep, x_test[flagged_idx], fit_median, feat_cols, top_k=3)

    tag_map_df = pd.read_csv(meta_dir / "tag_mapping.csv")
    tag_to_asset = dict(zip(tag_map_df["source_column"], tag_map_df["asset_id"]))
    tag_to_conf = dict(zip(tag_map_df["source_column"], tag_map_df["mapping_confidence"]))
    test_ts = df_test["DATETIME_PARSED"] if "DATETIME_PARSED" in df_test.columns else df_test["DATETIME"]

    m2_stage3_handoff: list[dict[str, Any]] = []
    for k, row_idx in enumerate(flagged_idx):
        feats = top_lists[k]
        assets = [tag_to_asset.get(f, "UNKNOWN") for f in feats]
        confs = [tag_to_conf.get(f, "UNKNOWN") for f in feats]
        ev_id = f"EV-V21-M2S{rep_seed}-{int(row_idx)}"
        m2_stage3_handoff.append(
            {
                "run_id": run_id,
                "evidence_id": ev_id,
                "event_id": ev_id,
                "timestamp": str(test_ts.iloc[int(row_idx)]),
                "detector_id": m2_rep.detector_id,
                "model_version": "2.1.0",
                "model_sha256": model_hash,
                "alert_score": round(float(m2_rep_sc[int(row_idx)]), 6),
                "threshold": round(thr_m2_def, 6),
                "affected_features": feats,
                "matched_assets": assets,
                "mapping_confidences": confs,
                "attribution_method": "leave_one_feature_out_median_occlusion_NOT_SHAP",
                "data_quality_flags": [],
            }
        )

    pd.DataFrame(
        [{**r, "affected_features": ";".join(r["affected_features"]), "matched_assets": ";".join(r["matched_assets"]), "mapping_confidences": ";".join(r["mapping_confidences"])} for r in m2_stage3_handoff]
    ).to_csv(metrics_dir / "stage2_v2_1_m2_seed42_events.csv", index=False)

    for d in attr_details:
        d["evidence_id"] = m2_stage3_handoff[d["row_offset"]]["evidence_id"]
        d["mapped_asset"] = tag_to_asset.get(d["feature"], "UNKNOWN")
    pd.DataFrame(attr_details).to_csv(metrics_dir / "stage2_v2_1_m2_occlusion_details.csv", index=False)

    # NOW attach schedule-derived labels strictly for post-scoring evaluation
    y_test, event_windows, _ = _build_labels_from_schedule(test_ts, sched_path)
    merge_gap = int(s2_cfg["alert_merge_gap_samples"])
    quantiles = [float(q) for q in s2_cfg["calibration_quantiles"]]

    sens_rows: list[dict[str, Any]] = []
    for q in quantiles:
        thr_m1 = float(np.quantile(m1_cal_sc, q))
        m_m1 = compute_detection_metrics(y_true=y_test, y_pred=(m1_test_sc > thr_m1).astype(int), scores=m1_test_sc, event_windows=event_windows, merge_gap_samples=merge_gap)
        sens_rows.append({"run_id": run_id, "detector_id": "M1_robust_median_mad", "seed": None, "calibration_quantile": q, "threshold": round(thr_m1, 6), "model_sha256": model_hash, **{k: v for k, v in m_m1.items() if k != "detected_event_delays_hours"}})
        for m in m2_models:
            thr = float(np.quantile(m2_cal_scores[m.seed], q))
            mm = compute_detection_metrics(y_true=y_test, y_pred=(m2_test_scores[m.seed] > thr).astype(int), scores=m2_test_scores[m.seed], event_windows=event_windows, merge_gap_samples=merge_gap)
            sens_rows.append({"run_id": run_id, "detector_id": m.detector_id, "seed": m.seed, "calibration_quantile": q, "threshold": round(thr, 6), "model_sha256": model_hash, **{k: v for k, v in mm.items() if k != "detected_event_delays_hours"}})
        thr_m3 = float(np.quantile(m3_cal_sc[max_lag:], q))
        mm3 = compute_detection_metrics(y_true=y_test, y_pred=(m3_test_sc > thr_m3).astype(int), scores=m3_test_sc, event_windows=event_windows, merge_gap_samples=merge_gap)
        sens_rows.append({"run_id": run_id, "detector_id": m3.detector_id, "seed": None, "calibration_quantile": q, "threshold": round(thr_m3, 6), "model_sha256": model_hash, **{k: v for k, v in mm3.items() if k != "detected_event_delays_hours"}})

    sens_df = pd.DataFrame(sens_rows)
    sens_df.to_csv(metrics_dir / "stage2_v2_1_threshold_sensitivity.csv", index=False)
    sens_df[sens_df["calibration_quantile"] == default_q].to_csv(metrics_dir / "stage2_v2_1_batadal_test_metrics.csv", index=False)

    # Operational alert evaluation (persistence k=1,2,3 + cooldown=3h, no test tuning!)
    thr_m3_def = float(np.quantile(m3_cal_sc[max_lag:], default_q))
    cd = int(s2_cfg["cooldown_hours"])
    persist_rows = []
    for det_name, sc, thr in (
        (m2_rep.detector_id, m2_rep_sc, thr_m2_def),
        (m3.detector_id, m3_test_sc, thr_m3_def),
    ):
        raw_al = (sc > thr).astype(int)
        for k_val in s2_cfg["persistence_k_values"]:
            filt = apply_persistence_and_cooldown(raw_al, min_consecutive=int(k_val), cooldown=cd if int(k_val) > 1 else 0)
            mm = compute_detection_metrics(y_true=y_test, y_pred=filt, scores=sc, event_windows=event_windows, merge_gap_samples=merge_gap)
            persist_rows.append(
                {
                    "run_id": run_id, "detector_id": det_name, "min_consecutive_k": int(k_val),
                    "cooldown_hours": cd if int(k_val) > 1 else 0,
                    "precision": mm["precision"], "recall": mm["recall"], "f1": mm["f1"],
                    "fpr": mm["fpr"], "false_alarms_per_24h": mm["false_alarms_per_24h"],
                    "events_detected": mm["events_detected"], "events_total": mm["events_total"],
                    "median_delay_h": mm["median_detection_delay_hours"],
                }
            )
    pd.DataFrame(persist_rows).to_csv(metrics_dir / "stage2_v2_1_persistence_evaluation.csv", index=False)

    # Post-scoring 3-way drift diagnostic (normal-only test vs attack windows vs full test) + BH FDR
    d_cfg = s2_cfg["drift"]
    bins = int(d_cfg["psi_bins"])
    dmax = int(d_cfg["psi_discrete_max_unique"])
    norm_mask = y_test == 0
    att_mask = y_test == 1
    drift_rows = []
    pvals_norm = []
    pvals_att = []
    pvals_full = []
    for j, col in enumerate(feat_cols):
        psi_n = compute_psi_v2(x_fit[:, j], x_test[norm_mask, j], bins=bins, discrete_max_unique=dmax)
        psi_a = compute_psi_v2(x_fit[:, j], x_test[att_mask, j], bins=bins, discrete_max_unique=dmax)
        psi_f = compute_psi_v2(x_fit[:, j], x_test[:, j], bins=bins, discrete_max_unique=dmax)
        ks_n, p_n = ks_2samp(x_fit[:, j], x_test[norm_mask, j])
        ks_a, p_a = ks_2samp(x_fit[:, j], x_test[att_mask, j])
        ks_f, p_f = ks_2samp(x_fit[:, j], x_test[:, j])
        pvals_norm.append(float(p_n))
        pvals_att.append(float(p_a))
        pvals_full.append(float(p_f))
        is_disc = len(np.unique(x_fit[:, j])) <= dmax
        drift_rows.append(
            {
                "run_id": run_id, "feature": col, "is_discrete_or_const": is_disc,
                "psi_fit_vs_normal_test": round(psi_n, 4) if psi_n is not None else None,
                "psi_fit_vs_attack_windows": round(psi_a, 4) if psi_a is not None else None,
                "psi_fit_vs_full_test": round(psi_f, 4) if psi_f is not None else None,
                "ks_stat_normal": round(float(ks_n), 4), "ks_p_normal": float(p_n),
                "ks_stat_attack": round(float(ks_a), 4), "ks_p_attack": float(p_a),
                "ks_stat_full": round(float(ks_f), 4), "ks_p_full": float(p_f),
                "normal_drift_alert": bool(psi_n is not None and psi_n >= float(d_cfg["psi_alert_threshold"])),
                "attack_drift_alert": bool(psi_a is not None and psi_a >= float(d_cfg["psi_alert_threshold"])),
            }
        )
    q_norm = benjamini_hochberg(pvals_norm)
    q_att = benjamini_hochberg(pvals_att)
    q_full = benjamini_hochberg(pvals_full)
    for i, r in enumerate(drift_rows):
        r["bh_fdr_q_normal"] = round(q_norm[i], 6)
        r["bh_fdr_q_attack"] = round(q_att[i], 6)
        r["bh_fdr_q_full"] = round(q_full[i], 6)
    pd.DataFrame(drift_rows).to_csv(metrics_dir / "stage2_v2_1_drift_3way_fdr.csv", index=False)

    # Paired NON-OVERLAPPING 48-hour synthetic donor blocks (30 unique blocks x 10 conditions = 300)
    syn_cfg = s2_cfg["synthetic_stress"]
    n_blocks = int(syn_cfg["n_blocks"])
    blk_len = int(syn_cfg["block_length_hours"])
    rng = np.random.default_rng(int(syn_cfg["seed"]))
    # Partition donor sequentially into non-overlapping blocks of length blk_len
    n_possible = len(x_donor) // blk_len
    if n_possible < n_blocks:
        raise ValueError(f"Donor split has only {n_possible} non-overlapping {blk_len}h blocks; need {n_blocks}")
    chosen_slots = sorted(rng.choice(n_possible, size=n_blocks, replace=False).tolist())
    block_starts = [s * blk_len for s in chosen_slots]
    # Assert zero overlap explicitly
    for a, b in zip(block_starts[:-1], block_starts[1:]):
        assert b >= a + blk_len, "Donor block overlap detected!"

    active_cols = [j for j in range(len(feat_cols)) if fit_std[j] > 1e-4]
    conditions = [
        "clean", "benign_offset", "benign_noise", "benign_slow_drift", "benign_regime_shift",
        "attack_fdi", "attack_replay", "attack_stuck_at", "attack_scaling", "attack_coordinated",
    ]
    # Pre-assign target feature per block for true paired comparison across all conditions
    block_targets = [int(rng.choice(active_cols)) for _ in range(n_blocks)]
    block_extras = [[int(c) for c in rng.choice(active_cols, size=min(3, len(active_cols)), replace=False)] for _ in range(n_blocks)]

    syn_rows = []
    for cond in conditions:
        is_att = cond.startswith("attack_")
        for bi, bstart in enumerate(block_starts):
            base_win = x_donor[bstart : bstart + blk_len]
            tcol = block_targets[bi]
            ecols = block_extras[bi]
            pert_win, params = _apply_synthetic_perturbation(base_win, fit_std, cond, rng, tcol, ecols)
            s_idx = int(params.get("start_idx", blk_len // 2))
            m2_sc = m2_rep.score(pert_win)
            m3_sc, _ = m3.score_and_contrib(pert_win)
            m2_al = (m2_sc > thr_m2_def).astype(int)
            m3_al = (m3_sc > thr_m3_def).astype(int)
            eval_sl = slice(s_idx, blk_len) if is_att else slice(max_lag, blk_len)
            psi_v = compute_psi_v2(x_fit[:, tcol], pert_win[:, tcol], bins=bins, discrete_max_unique=dmax)
            syn_rows.append(
                {
                    "run_id": run_id,
                    "block_id": bi + 1,
                    "donor_start_row": bstart,
                    "donor_end_row": bstart + blk_len - 1,
                    "condition": cond,
                    "is_attack": is_att,
                    "target_feature": feat_cols[tcol],
                    "psi": round(psi_v, 4) if psi_v is not None else None,
                    "m2_triggered": bool(m2_al[eval_sl].any()),
                    "m3_triggered": bool(m3_al[eval_sl].any()),
                    "m2_delay_h": int(np.flatnonzero(m2_al[s_idx:] == 1)[0]) if (is_att and m2_al[eval_sl].any()) else None,
                    "m3_delay_h": int(np.flatnonzero(m3_al[s_idx:] == 1)[0]) if (is_att and m3_al[eval_sl].any()) else None,
                }
            )
    syn_df = pd.DataFrame(syn_rows)
    syn_df.to_csv(metrics_dir / "stage2_v2_1_paired_48h_episodes.csv", index=False)
    syn_sum = syn_df.groupby(["condition", "is_attack"], as_index=False).agg(
        blocks=("block_id", "count"),
        mean_psi=("psi", "mean"),
        m2_triggers=("m2_triggered", "sum"),
        m2_rate=("m2_triggered", "mean"),
        m3_triggers=("m3_triggered", "sum"),
        m3_rate=("m3_triggered", "mean"),
    )
    syn_sum.to_csv(metrics_dir / "stage2_v2_1_paired_48h_summary.csv", index=False)

    summary = {
        "run_id": run_id,
        "evidence_type": "real_batadal_benchmark_and_non_overlapping_paired_synthetic_blocks",
        "splits": {"fit_rows": n_fit, "calibration_rows": n_cal, "donor_rows": len(df_donor), "heldout_test_rows": len(df_test)},
        "source_hashes": {
            "train1_sha256": sha256_file(train1_path),
            "test_csv_sha256": sha256_file(test_csv),
            "test_schedule_sha256": sha256_file(sched_path),
        },
        "model_bundle_sha256": model_hash,
        "m2_seed42_flagged_rows": int(len(flagged_idx)),
        "m2_seed42_handoff_to_stage3": len(m2_stage3_handoff),
        "drift_alerts_fit_vs_normal_test": int(sum(1 for r in drift_rows if r["normal_drift_alert"])),
        "drift_alerts_fit_vs_attack_windows": int(sum(1 for r in drift_rows if r["attack_drift_alert"])),
        "drift_alerts_fit_vs_full_test": int(sum(1 for r in drift_rows if (r["psi_fit_vs_full_test"] or 0) >= float(d_cfg["psi_alert_threshold"]))),
        "paired_non_overlapping_blocks": n_blocks,
        "block_length_hours": blk_len,
        "overlap_verified_zero": True,
        "paired_episodes_total": int(len(syn_df)),
        "normal_test_rows": int(norm_mask.sum()),
        "attack_window_rows": int(att_mask.sum()),
    }
    (metrics_dir / "stage2_v2_1_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(
        f"Stage 2 V2.1 complete: M2s42_handoff={len(m2_stage3_handoff)}, "
        f"drift(norm={summary['drift_alerts_fit_vs_normal_test']}, att={summary['drift_alerts_fit_vs_attack_windows']}, full={summary['drift_alerts_fit_vs_full_test']}), "
        f"paired_48h={len(syn_df)} (0 overlap)"
    )
    return summary, m2_stage3_handoff
