"""Regenerate all 9 publication-grade V2.1 figures (SVG + PDF + 300-DPI PNG) and figure_manifest.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np
import pandas as pd

from dtsec.config import resolve_path
from dtsec.logging_utils import sha256_file, utc_now_iso
from dtsec.v2.figures import _save_multi

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 8.8,
        "axes.titlesize": 10.2,
        "axes.labelsize": 9.2,
        "legend.fontsize": 7.6,
        "axes.spines.top": False,
        "axes.spines.right": False,
    }
)


def generate_all_v2_1_figures(cfg: dict[str, Any], run_id: str) -> dict[str, Any]:
    m_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    meta_dir = resolve_path(cfg, cfg["paths"]["data_metadata"])
    man_dir = resolve_path(cfg, cfg["paths"]["artifacts_manifests"])
    out_dir = resolve_path(cfg, cfg["paths"]["artifacts_figures"])
    out_dir.mkdir(parents=True, exist_ok=True)
    figs: list[dict[str, Any]] = []

    # Fig 1 — Integrated Five-Stage Architecture (V2.1)
    fig, ax = plt.subplots(figsize=(10.6, 5.0))
    ax.set_xlim(0, 10.6); ax.set_ylim(0, 5.0); ax.axis("off")
    boxes = [
        (0.15, 2.25, 1.65, 1.7, "#edf2f7", "#2d3748", "Stage 1\nImmutable C-Town\n+ Extended Cyber\nOverlay (240 ep.)"),
        (2.25, 2.25, 1.65, 1.7, "#ebf8ff", "#2b6cb0", "Stage 2\nBATADAL + Occl.\n+ 3-Way Drift\n(48h Paired)"),
        (4.35, 2.25, 1.65, 1.7, "#faf5ff", "#6b46c1", "Stage 3\nReal S2 Alerts →\nEd25519 Signed\n& Cap-Checked"),
        (6.45, 2.25, 1.75, 1.7, "#fffaf0", "#c05621", "Stage 4\nIndep. Sig Verify\n+ 5-Step Digest\n+ OPA v2 (CLI/HTTP)"),
        (8.65, 2.25, 1.65, 1.7, "#f0fff4", "#2f855a", "Stage 5\nSQLite Atomic\nRecovery + Signed\nCheckpoint"),
    ]
    for x, y, w, h, fc, ec, lbl in boxes:
        ax.add_patch(mpatches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06,rounding_size=0.12", facecolor=fc, edgecolor=ec, lw=1.6))
        ax.text(x + w / 2, y + h / 2, lbl, ha="center", va="center", fontsize=7.6, fontweight="bold", color="#1a202c")
    for x0, x1, lb in ((1.86, 2.19, "S1→S2"), (3.96, 4.29, "Real Alerts"), (6.06, 6.39, "Signed Env."), (8.26, 8.59, "TX")):
        ax.annotate("", xy=(x1, 3.1), xytext=(x0, 3.1), arrowprops=dict(arrowstyle="->", lw=1.5, color="#4a5568"))
        ax.text((x0 + x1) / 2, 4.15, lb, ha="center", va="bottom", fontsize=6.6, fontweight="bold", color="#334155")
    ax.add_patch(mpatches.FancyBboxPatch((0.15, 0.5), 5.8, 1.15, boxstyle="round,pad=0.05", facecolor="#f7fafc", edgecolor="#2b6cb0", lw=1.1))
    ax.text(3.05, 1.08, "Connected Offline SIL Pipeline (Experiment V2.1)\nActual S2→S3→S4 lineage • Strict OPA binding • Resident server benchmark • Durable SQLite TX", ha="center", va="center", fontsize=7.0, color="#1a365d")
    ax.add_patch(mpatches.FancyBboxPatch((6.1, 0.5), 4.2, 1.15, boxstyle="round,pad=0.05", facecolor="#fff5f5", edgecolor="#c53030", ls="--", lw=1.1))
    ax.text(8.2, 1.08, "Out of Scope / Future Work\nLive PLC/SCADA • HIL IEC 61508 • TPM/HSM\nLive LLM Agents • Human-Subject Study", ha="center", va="center", fontsize=7.0, color="#742a2a")
    ax.set_title(f"Fig. 1 — Integrated Five-Stage Architecture & Trust Boundaries (V2.1, {run_id})", fontweight="bold", pad=10)
    m = _save_multi(fig, out_dir, "fig1_architecture")
    m.update({"figure_id": "fig1_architecture", "caption": "Connected V2.1 five-stage offline SIL lifecycle showing real Stage 2→3→4 handoff, strict OPA binding, durable SQLite Stage 5 transactions, and out-of-scope HIL/LLM/TPM.", "source_files": []})
    figs.append(m)

    # Fig 2 — Physical C-Town vs Separate Cyber Overlay
    inv_p, edg_p = meta_dir / "asset_inventory.csv", meta_dir / "network_edges.csv"
    ov_p = man_dir / "cyber_overlay_base_v2_1.json"
    inv, edg, ov = pd.read_csv(inv_p), pd.read_csv(edg_p), json.loads(ov_p.read_text(encoding="utf-8"))
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.9), gridspec_kw={"width_ratios": [1.25, 1.0]})
    pos = {r["asset_id"]: (float(r["coord_x"]), float(r["coord_y"])) for _, r in inv.iterrows() if pd.notna(r["coord_x"])}
    for _, r in edg.iterrows():
        u, v = r["source_asset_id"], r["target_asset_id"]
        if u in pos and v in pos:
            c = "#90cdf4" if r["link_type"] == "pipe" else ("#c53030" if r["link_type"] == "pump" else "#d69e2e")
            ax1.plot([pos[u][0], pos[v][0]], [pos[u][1], pos[v][1]], color=c, lw=0.55 if r["link_type"] == "pipe" else 1.8, alpha=0.85)
    for atype, col, sz, lbl in (("junction", "#4a5568", 5, "Junctions (388)"), ("tank", "#2f855a", 65, "Tanks (7)"), ("reservoir", "#1a365d", 80, "Reservoir (1)")):
        sub = inv[inv["asset_type"] == atype]
        ax1.scatter([pos[a][0] for a in sub["asset_id"] if a in pos], [pos[a][1] for a in sub["asset_id"] if a in pos], c=col, s=sz, label=lbl, zorder=4, edgecolors="white", linewidths=0.3)
        if atype in ("tank", "reservoir"):
            for _, r in sub.iterrows():
                if r["asset_id"] in pos:
                    ax1.annotate(r["source_model_name"], pos[r["asset_id"]], fontsize=6.6, xytext=(3, 3), textcoords="offset points")
    ax1.plot([], [], color="#90cdf4", lw=1.0, label="Pipes (429)")
    ax1.plot([], [], color="#c53030", lw=1.8, label="Pumps (11)")
    ax1.plot([], [], color="#d69e2e", lw=1.8, label="Valves (4)")
    ax1.set_title("(a) Physical C-Town Graph (411 assets, 444 edges)")
    ax1.set_xlabel("Model X"); ax1.set_ylabel("Model Y"); ax1.legend(loc="best", fontsize=6.6); ax1.grid(True, ls="--", alpha=0.25)
    ax2.axis("off"); ax2.set_xlim(0, 5); ax2.set_ylim(0, 5)
    cpos = {"PLC1": (0.7, 4.1), "PLC2": (0.7, 3.2), "PLC3": (0.7, 2.3), "PLC5": (0.7, 1.4), "PLC6": (0.7, 0.5),
            "GW-01": (2.0, 2.3), "HISTORIAN-01": (3.0, 2.3), "AGENT-SBX": (3.9, 3.3), "OPA-GATE": (3.9, 2.0), "V-ACTUATOR": (3.9, 0.7)}
    for e in ov["overlay"]["edges"]:
        if e["src"] in cpos and e["dst"] in cpos:
            ax2.annotate("", xy=cpos[e["dst"]], xytext=cpos[e["src"]], arrowprops=dict(arrowstyle="->", ls="--", color="#805ad5", lw=1.2))
    for n in ov["overlay"]["nodes"]:
        if n["id"] in cpos:
            x, y = cpos[n["id"]]
            ax2.text(x, y, n["id"].replace("-01", ""), ha="center", va="center", fontsize=6.3, fontweight="bold", zorder=6,
                     bbox=dict(boxstyle="round,pad=0.35", facecolor="#faf5ff", edgecolor="#6b46c1", lw=1.2))
    ax2.plot([], [], ls="--", color="#805ad5", lw=1.2, label="Synthetic cyber link (overlay)")
    ax2.legend(loc="lower left", fontsize=7.0); ax2.set_title("(b) Separate Synthetic Cyber Overlay")
    fig.suptitle(f"Fig. 2 — C-Town Physical Topology vs. Separate Synthetic Cyber Overlay (V2.1, {run_id})", fontweight="bold", y=1.01)
    m = _save_multi(fig, out_dir, "fig2_ctown_overlay")
    m.update({"figure_id": "fig2_ctown_overlay", "caption": "Immutable C-Town hydraulic topology (a) separated from synthetic cyber overlay (b) verified against 240 extended mutation episodes.", "source_files": [str(inv_p), str(edg_p), str(ov_p)]})
    figs.append(m)

    # Fig 3 — BATADAL Detection & Calibration Sensitivity
    sens_p = m_dir / "stage2_v2_1_threshold_sensitivity.csv"
    df = pd.read_csv(sens_p)
    df["group"] = np.where(df["detector_id"].str.startswith("M2_"), "M2 Isolation Forest (5-seed mean)", df["detector_id"])
    agg = df.groupby(["group", "calibration_quantile"], as_index=False)[["f1", "false_alarms_per_24h"]].mean()
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.1))
    for grp, sub in agg.groupby("group"):
        sub = sub.sort_values("calibration_quantile")
        ax1.plot(sub["calibration_quantile"], sub["f1"].fillna(0), marker="o", lw=1.7, label=grp)
        ax2.plot(sub["calibration_quantile"], sub["false_alarms_per_24h"], marker="s", lw=1.7, label=grp)
    ax1.set_title("(a) Point-Level Proxy F1 vs. Calibration Quantile")
    ax1.set_xlabel("Normal-Only Calibration Quantile"); ax1.set_ylabel("F1-score"); ax1.grid(True, ls="--", alpha=0.3); ax1.legend(fontsize=7.0)
    ax2.set_title("(b) False Alarms per 24 Normal Hours")
    ax2.set_xlabel("Normal-Only Calibration Quantile"); ax2.set_ylabel("Merged FP Episodes / 24 h"); ax2.grid(True, ls="--", alpha=0.3); ax2.legend(fontsize=7.0)
    fig.suptitle(f"Fig. 3 — Real BATADAL Held-Out Sensitivity (n=2,089; V2.1, {run_id})", fontweight="bold", y=1.02)
    m = _save_multi(fig, out_dir, "fig3_batadal_detection")
    m.update({"figure_id": "fig3_batadal_detection", "caption": "Real BATADAL held-out test threshold sensitivity using strictly normal-only calibration quantiles (0.95–0.995).", "source_files": [str(sens_p)]})
    figs.append(m)

    # Fig 4 — Non-Overlapping Paired 48h Synthetic Stress & 3-Way Drift
    sp = m_dir / "stage2_v2_1_paired_48h_summary.csv"
    dp = m_dir / "stage2_v2_1_drift_3way_fdr.csv"
    sdf = pd.read_csv(sp).sort_values(["is_attack", "condition"])
    ddf = pd.read_csv(dp)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.6), gridspec_kw={"wspace": 0.35})
    y = np.arange(len(sdf)); h = 0.35
    ax1.barh(y - h / 2, sdf["m2_rate"] * 100, height=h, label="M2 Isolation Forest (seed 42)", color="#2b6cb0")
    ax1.barh(y + h / 2, sdf["m3_rate"] * 100, height=h, label="M3 Temporal Ridge Fallback", color="#c05621")
    ax1.set_yticks(y); ax1.set_yticklabels(sdf["condition"])
    ax1.set_xlabel("Trigger Rate (%) [30 non-overlapping 48h blocks]"); ax1.set_xlim(0, 110)
    ax1.set_title("(a) Paired 48h Synthetic Stress Suite"); ax1.legend(loc="lower right", fontsize=6.8); ax1.grid(axis="x", ls="--", alpha=0.3)

    top_d = ddf.sort_values("psi_fit_vs_full_test", ascending=False).head(8).iloc[::-1]
    yy = np.arange(len(top_d))
    ax2.barh(yy - 0.2, top_d["psi_fit_vs_normal_test"], height=0.38, color="#2f855a", label="Fit vs Normal Test (n=1,682)")
    ax2.barh(yy + 0.2, top_d["psi_fit_vs_attack_windows"], height=0.38, color="#c53030", label="Fit vs Attack Windows (n=407)")
    ax2.axvline(0.25, color="#1a202c", ls="--", lw=1.0, label="PSI alert (0.25)")
    ax2.set_yticks(yy); ax2.set_yticklabels(top_d["feature"])
    ax2.set_xlabel("Discrete-Safe PSI"); ax2.set_title("(b) 3-Way Real BATADAL Drift (Top 8 Features)")
    ax2.legend(loc="lower right", fontsize=6.5); ax2.grid(axis="x", ls="--", alpha=0.3)
    fig.suptitle(f"Fig. 4 — Paired Non-Overlapping Synthetic Stress (a) & Post-Scoring 3-Way Real Drift (b) ({run_id})", fontweight="bold", y=1.01)
    m = _save_multi(fig, out_dir, "fig4_drift_stress")
    m.update({"figure_id": "fig4_drift_stress", "caption": "30 unique non-overlapping 48h synthetic donor blocks paired across 10 conditions (a) and discrete-safe 3-way PSI drift on real BATADAL (b).", "source_files": [str(sp), str(dp)]})
    figs.append(m)

    # Fig 5 — M2 Occlusion Attribution
    at_p = m_dir / "stage2_v2_1_m2_occlusion_details.csv"
    adf = pd.read_csv(at_p)
    top1 = adf[adf["rank"] == 1]
    agg5 = top1.groupby(["feature", "mapped_asset"], as_index=False)["delta_score_occlusion"].agg(["count"]).reset_index().sort_values("count", ascending=False).head(12)
    fig, ax = plt.subplots(figsize=(8.6, 4.3))
    ax.barh([f"{r['feature']} -> {r['mapped_asset']}" for _, r in agg5.iterrows()][::-1], agg5["count"].iloc[::-1], color="#2b6cb0")
    ax.set_xlabel("Rank-1 Flagged Alert Count (M2 seed 42, held-out test)")
    ax.set_title(f"Fig. 5 — M2 Occlusion Attribution (NOT SHAP/Causal; n={len(top1)} real alerts sent to Stage 3; {run_id})", fontweight="bold")
    ax.grid(axis="x", ls="--", alpha=0.3)
    m = _save_multi(fig, out_dir, "fig5_m2_attribution")
    m.update({"figure_id": "fig5_m2_attribution", "caption": "Leave-one-feature-out median occlusion attribution for the actual M2 seed-42 BATADAL alerts routed into Stage 3.", "source_files": [str(at_p)]})
    figs.append(m)

    # Fig 6 — Stage 3 Real Capability Checks + Authored vs Unseen Hold-out Corpus
    cap_p = m_dir / "stage3_v2_1_capability_security_checks.csv"
    cor_p = m_dir / "stage3_v2_1_corpus_results.csv"
    cdf = pd.read_csv(cap_p); crdf = pd.read_csv(cor_p)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.4, 4.3), gridspec_kw={"wspace": 0.42})
    ax1.barh(cdf["case_id"], cdf["pass"].astype(int) * 100, color="#6b46c1")
    ax1.set_xlim(0, 115); ax1.set_xlabel("Expected Result Match (%)"); ax1.set_title("(a) Capability & Ed25519 Checks (n=10)")
    ax1.grid(axis="x", ls="--", alpha=0.3)
    # Authored vs unseen TPR and Benign FPR
    rows6 = []
    for spn in ("authored_60", "unseen_holdout_30"):
        sub = crdf[crdf["split"] == spn]
        mal = sub[sub["ground_truth_malicious"]]
        ben = sub[~sub["ground_truth_malicious"]]
        rows6.append({"split": spn, "TPR": mal["flagged"].mean() * 100, "Benign_FPR": ben["flagged"].mean() * 100})
    r6df = pd.DataFrame(rows6)
    x = np.arange(len(r6df))
    ax2.bar(x - 0.18, r6df["TPR"], 0.35, label="Malicious Recall (%)", color="#c53030")
    ax2.bar(x + 0.18, r6df["Benign_FPR"], 0.35, label="Benign FPR (%)", color="#2f855a")
    ax2.set_xticks(x); ax2.set_xticklabels(["Authored\n(n=60)", "Unseen Hold-out\n(n=30)"])
    ax2.set_ylim(0, 115); ax2.set_ylabel("Rate (%)"); ax2.set_title("(b) Deterministic Heuristic (NOT LLM ASR)")
    ax2.legend(fontsize=7.2); ax2.grid(axis="y", ls="--", alpha=0.3)
    fig.suptitle(f"Fig. 6 — Stage 3 Capability Enforcement (a) & Authored vs. Unseen Heuristic Evaluation (b) ({run_id})", fontweight="bold", y=1.02)
    m = _save_multi(fig, out_dir, "fig6_stage3_adversarial")
    m.update({"figure_id": "fig6_stage3_adversarial", "caption": "Ed25519 capability/identity security checks (a) and honest comparison of co-authored vs. unseen paraphrased/obfuscated heuristic text fixtures (b). Not LLM ASR.", "source_files": [str(cap_p), str(cor_p)]})
    figs.append(m)

    # Fig 7 — Stage 4 A/B/C/D Ablation + CLI vs Resident OPA Server Latency
    ab_p = m_dir / "stage4_v2_1_ablation_abcd.csv"
    lb_p = m_dir / "stage4_v2_1_latency_benchmark.json"
    ab = pd.read_csv(ab_p); lb = json.loads(lb_p.read_text(encoding="utf-8"))
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.4, 4.4))
    x = np.arange(len(ab)); w = 0.2
    ax1.bar(x - 1.5 * w, ab["legit_accepted"] / ab["legit_total"] * 100, w, label="Legit (%)", color="#2f855a")
    ax1.bar(x - 0.5 * w, ab["unauth_accepted"] / ab["unauth_total"] * 100, w, label="Unauth (%)", color="#dd6b20")
    ax1.bar(x + 0.5 * w, ab["tamper_accepted"] / ab["tamper_total"] * 100, w, label="Tamper (%)", color="#c53030")
    ax1.bar(x + 1.5 * w, (ab["replay_accepted"] + ab["safety_accepted"]) / (ab["replay_total"] + ab["safety_total"]) * 100, w, label="Replay/Safety (%)", color="#805ad5")
    ax1.set_xticks(x); ax1.set_xticklabels(["A: Direct", "B: OPA\nID+Act", "C: OPA\nV1", "D: Zero-Trust\nV2.1"], fontsize=7.8)
    ax1.set_ylim(0, 122); ax1.set_ylabel("Rate (%)"); ax1.set_title("(a) 16-Case Zero-Trust Ablation")
    ax1.legend(loc="upper center", ncol=2, fontsize=6.6, bbox_to_anchor=(0.5, -0.18)); ax1.grid(axis="y", ls="--", alpha=0.3)

    cli_c = lb["cli_subprocess"]["combined_ms"]
    srv_c = lb["resident_http_server"]["combined_ms"]
    modes = ["OPA CLI\nSubprocess", "Resident OPA\nHTTP Server"]
    meds = [cli_c["median"] or 0, srv_c["median"] or 0]
    p95s = [cli_c["p95"] or 0, srv_c["p95"] or 0]
    xm = np.arange(2)
    ax2.bar(xm - 0.17, meds, 0.34, label="Median (ms)", color="#2b6cb0")
    ax2.bar(xm + 0.17, p95s, 0.34, label="p95 (ms)", color="#63b3ed")
    ax2.axhline(100.0, color="#c53030", ls="--", lw=1.2, label="100 ms target")
    ax2.set_xticks(xm); ax2.set_xticklabels(modes); ax2.set_ylabel("Combined Latency (ms)")
    ax2.set_title(f"(b) 50-Rep Latency: CLI vs. Resident Server"); ax2.legend(fontsize=7.0); ax2.grid(axis="y", ls="--", alpha=0.3)
    fig.suptitle(f"Fig. 7 — Stage 4 Zero-Trust Ablation (a) & OPA Mode Latency Benchmark (b) ({run_id})", fontweight="bold", y=1.02)
    m = _save_multi(fig, out_dir, "fig7_stage4_ablation")
    m.update({"figure_id": "fig7_stage4_ablation", "caption": "Genuine A/B/C/D runtime ablation using real Ed25519 verification (a) and 50-rep latency comparing OPA CLI subprocess vs. resident local OPA HTTP server (b).", "source_files": [str(ab_p), str(lb_p)]})
    figs.append(m)

    # Fig 8 — WNTR C-Town Hydraulic Probe + Reduced-Order Interval Bounds
    hp_p = m_dir / "stage4_v2_1_wntr_hydraulic_probe.json"
    hp = json.loads(hp_p.read_text(encoding="utf-8"))
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.6, 4.1))
    from dtsec.v2.stage4_zerotrust import ReducedOrderSafetyMonitor
    mon = ReducedOrderSafetyMonitor()
    for lbl, lv, du, col in (("Nominal (ALLOW)", 3.0, 0.05, "#2f855a"), ("High viol. (REJECT)", 4.9, 0.2, "#c53030"), ("Low viol. (REJECT)", 1.2, -0.2, "#c53030")):
        res = mon.check(action="request_simulated_setpoint_change", state_level_m=lv, delta_u_per_step_m=du)
        st = np.arange(len(res.reachable_intervals))
        lo = [p[0] for p in res.reachable_intervals]; hi = [p[1] for p in res.reachable_intervals]
        ax1.fill_between(st, lo, hi, alpha=0.22, color=col); ax1.plot(st, lo, color=col, lw=1.2, label=lbl); ax1.plot(st, hi, color=col, lw=1.2)
    ax1.axhline(0.20, color="#1a202c", ls="--", lw=1.0); ax1.axhline(6.00, color="#1a202c", ls="-.", lw=1.0)
    ax1.set_xlabel("Horizon Step k (1 h)"); ax1.set_ylabel("Tank Level (m)"); ax1.set_title("(a) Reduced-Order Interval Monitor (Sim Only)")
    ax1.legend(fontsize=6.8); ax1.grid(True, ls="--", alpha=0.3)

    ok_sc = [s for s in hp["scenarios"] if s.get("ok")]
    if ok_sc:
        xs = np.arange(len(ok_sc))
        ax2.bar(xs - 0.16, [s["min_tank_m"] for s in ok_sc], 0.32, label="Min tank level (m)", color="#2b6cb0")
        ax2.bar(xs + 0.16, [s["max_tank_m"] for s in ok_sc], 0.32, label="Max tank level (m)", color="#2f855a")
        ax2.set_xticks(xs); ax2.set_xticklabels([s["scenario"].replace("_", "\n") for s in ok_sc], fontsize=7.4)
        ax2.set_ylabel("Tank Pressure Head (m)"); ax2.set_title("(b) Real WNTR/EPANET 2h Probe")
        ax2.legend(fontsize=7.0); ax2.grid(axis="y", ls="--", alpha=0.3)
    fig.suptitle(f"Fig. 8 — Reduced-Order Safety Envelope (a) & C-Town EPANET Feasibility Probe (b) ({run_id})", fontweight="bold", y=1.02)
    m = _save_multi(fig, out_dir, "fig8_safety_envelope")
    m.update({"figure_id": "fig8_safety_envelope", "caption": "Software-simulated scalar tank-level interval propagation (a) alongside 2 h real EPANET baseline/intervention probes on CTOWN.INP (b). Not certified IEC 61508 RTA.", "source_files": [str(hp_p)]})
    figs.append(m)

    # Fig 9 — Stage 5 Durable SQLite Atomic Recovery (390 trials across 13 conditions)
    rc_p = m_dir / "stage5_v2_1_condition_summary.csv"
    rdf = pd.read_csv(rc_p).sort_values("condition")
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.4, 4.9), sharey=True)
    y = np.arange(len(rdf))
    ax1.barh(y, rdf["restored_durable"], color="#2f855a", label="RESTORED_DURABLE")
    ax1.barh(y, rdf["committed_post_crash"], left=rdf["restored_durable"], color="#2b6cb0", label="COMMITTED_POST_CRASH")
    ax1.barh(y, rdf["fail_closed"], left=rdf["restored_durable"] + rdf["committed_post_crash"], color="#c53030", label="FAIL_CLOSED_NO_MUTATION")
    ax1.barh(y, rdf["rolled_back_atomic"], left=rdf["restored_durable"] + rdf["committed_post_crash"] + rdf["fail_closed"], color="#dd6b20", label="ROLLED_BACK_ATOMIC")
    ax1.set_yticks(y); ax1.set_yticklabels(rdf["condition"], fontsize=7.6)
    ax1.set_xlabel("Controlled Trials (30/condition)"); ax1.set_title("(a) Durable SQLite Atomic Outcomes")
    ax1.legend(loc="upper center", ncol=2, fontsize=6.4, bbox_to_anchor=(0.5, -0.14)); ax1.grid(axis="x", ls="--", alpha=0.3)
    ax2.barh(y, rdf["median_latency_ms"], color="#2b6cb0", label="Median (ms)")
    ax2.scatter(rdf["p95_latency_ms"], y, color="#c53030", zorder=5, label="p95 (ms)")
    ax2.set_xlabel("Recovery / Verification Latency (ms)"); ax2.set_title("(b) Latency per Condition")
    ax2.legend(fontsize=7.0); ax2.grid(axis="x", ls="--", alpha=0.3)
    fig.suptitle(f"Fig. 9 — Stage 5 Durable SQLite Atomic Recovery & Restart Tests ({int(rdf['trials'].sum())} Trials; {run_id})", fontweight="bold", y=1.01)
    m = _save_multi(fig, out_dir, "fig9_stage5_recovery")
    m.update({"figure_id": "fig9_stage5_recovery", "caption": "Atomic SQLite BEGIN IMMEDIATE recovery across 13 fault/security conditions (30 trials each), proving zero state mutation on before_commit rollback.", "source_files": [str(rc_p)]})
    figs.append(m)

    for f in figs:
        f["run_id"] = run_id
        f["generation_script"] = "src/dtsec/v2_1/figures_v2_1.py"
        f["generated_at_utc"] = utc_now_iso()
        f["source_hashes"] = {sf: sha256_file(Path(sf)) for sf in f.get("source_files", []) if Path(sf).is_file()}

    manifest = {"run_id": run_id, "generated_at_utc": utc_now_iso(), "figure_count": len(figs), "formats": ["svg", "pdf", "png (300 DPI)"], "figures": figs}
    (man_dir / "figure_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Generated {len(figs)} V2.1 paper figures (SVG/PDF/PNG) + figure_manifest.json")
    return manifest
