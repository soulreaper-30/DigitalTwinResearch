"""Programmatic generation of all 9 paper-quality V2 figures (SVG + PDF + 300-DPI PNG)
and figure_manifest.json with source/output SHA-256 hashes and run ID.
"""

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

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 9,
        "axes.titlesize": 10.5,
        "axes.labelsize": 9.5,
        "legend.fontsize": 8,
        "axes.spines.top": False,
        "axes.spines.right": False,
    }
)


def _save_multi(fig: plt.Figure, out_dir: Path, stem: str) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {}
    hashes = {}
    for ext in ("svg", "pdf", "png"):
        p = out_dir / f"{stem}.{ext}"
        fig.savefig(p, dpi=300 if ext == "png" else None, bbox_inches="tight")
        paths[ext] = str(p)
        hashes[ext] = sha256_file(p)
    w, h = fig.get_size_inches()
    plt.close(fig)
    return {"paths": paths, "hashes": hashes, "dimensions_in": [round(float(w), 2), round(float(h), 2)]}


def _fig1_architecture(out_dir: Path, run_id: str) -> dict[str, Any]:
    fig, ax = plt.subplots(figsize=(10.5, 5.2))
    ax.set_xlim(0, 10.5)
    ax.set_ylim(0, 5.2)
    ax.axis("off")

    boxes = [
        (0.15, 2.35, 1.65, 1.7, "#edf2f7", "#2d3748", "Stage 1\nDynamic Discovery\n(Real C-Town +\nSynth Overlay)"),
        (2.25, 2.35, 1.65, 1.7, "#ebf8ff", "#2b6cb0", "Stage 2\nDrift & Detection\n(M1 / M2 Occl. /\nM3 Fallback)"),
        (4.35, 2.35, 1.65, 1.7, "#faf5ff", "#6b46c1", "Stage 3\nRead-Only Agents\n(Ed25519 Signed;\nScripted, Not LLM)"),
        (6.45, 2.35, 1.75, 1.7, "#fffaf0", "#c05621", "Stage 4\nZero-Trust Gate\n(OPA v2 + Env.\nMonitor + SQLite)"),
        (8.65, 2.35, 1.65, 1.7, "#f0fff4", "#2f855a", "Stage 5\nSigned Recovery\n(VirtualStore +\nHash Chain)"),
    ]
    for x, y, w, h, fc, ec, label in boxes:
        rect = mpatches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06,rounding_size=0.12", facecolor=fc, edgecolor=ec, linewidth=1.6)
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h / 2, label, ha="center", va="center", fontsize=8.0, fontweight="bold", color="#1a202c")

    for x0, x1, lbl in ((1.86, 2.19, "TB2"), (3.96, 4.29, "TB3"), (6.06, 6.39, "TB4"), (8.26, 8.59, "TX")):
        ax.annotate("", xy=(x1, 3.2), xytext=(x0, 3.2), arrowprops=dict(arrowstyle="->", lw=1.6, color="#4a5568"))
        ax.text((x0 + x1) / 2, 4.22, lbl, ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#4a5568")

    # Legend bar distinguishing implemented SIL vs out-of-scope HIL/LLM
    in_scope = mpatches.FancyBboxPatch((0.15, 0.55), 5.8, 1.15, boxstyle="round,pad=0.05", facecolor="#f7fafc", edgecolor="#2b6cb0", linestyle="-", linewidth=1.1)
    ax.add_patch(in_scope)
    ax.text(3.05, 1.12, "Implemented in Experiment V2 (Offline CPU-First SIL)\nVirtual-only actuator • Ephemeral Ed25519 keys • External OPA CLI • SQLite ledger", ha="center", va="center", fontsize=7.1, color="#1a365d")

    out_scope = mpatches.FancyBboxPatch((6.1, 0.55), 4.15, 1.15, boxstyle="round,pad=0.05", facecolor="#fff5f5", edgecolor="#c53030", linestyle="--", linewidth=1.1)
    ax.add_patch(out_scope)
    ax.text(8.17, 1.12, "Out of Scope / Future Work\nLive PLC/SCADA • HIL IEC 61508 • TPM/HSM\nLive LLM Agents • Human-Subject Study", ha="center", va="center", fontsize=7.8, color="#742a2a")

    ax.set_title(f"Fig. 1 — Five-Stage Trustworthy Digital-Twin Architecture & Trust Boundaries (V2, {run_id})", fontsize=10.5, fontweight="bold", pad=10)
    meta = _save_multi(fig, out_dir, "fig1_architecture")
    meta.update({"figure_id": "fig1_architecture", "caption": "Five-stage offline SIL architecture showing implemented V2 trust boundaries (TB2–TB4) versus out-of-scope HIL, TPM/HSM, live LLM, and human-subject validation.", "source_files": []})
    return meta


def _fig2_ctown_overlay(cfg: dict[str, Any], out_dir: Path, run_id: str) -> dict[str, Any]:
    meta_dir = resolve_path(cfg, cfg["paths"]["data_metadata"])
    inv_p = meta_dir / "asset_inventory.csv"
    edg_p = meta_dir / "network_edges.csv"
    ov_p = resolve_path(cfg, cfg["paths"]["artifacts_manifests"]) / "cyber_overlay_base_v2.json"

    inv = pd.read_csv(inv_p)
    edg = pd.read_csv(edg_p)
    ov = json.loads(ov_p.read_text(encoding="utf-8"))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.9), gridspec_kw={"width_ratios": [1.25, 1.0]})
    pos = {r["asset_id"]: (float(r["coord_x"]), float(r["coord_y"])) for _, r in inv.iterrows() if pd.notna(r["coord_x"])}
    for _, r in edg.iterrows():
        u, v = r["source_asset_id"], r["target_asset_id"]
        if u in pos and v in pos:
            c = "#90cdf4" if r["link_type"] == "pipe" else ("#c53030" if r["link_type"] == "pump" else "#d69e2e")
            lw = 0.55 if r["link_type"] == "pipe" else 1.8
            ax1.plot([pos[u][0], pos[v][0]], [pos[u][1], pos[v][1]], color=c, lw=lw, alpha=0.85)
    for atype, col, sz, lbl in (("junction", "#4a5568", 5, "Junctions (388)"), ("tank", "#2f855a", 65, "Tanks (7)"), ("reservoir", "#1a365d", 80, "Reservoir (1)")):
        sub = inv[inv["asset_type"] == atype]
        xs = [pos[a][0] for a in sub["asset_id"] if a in pos]
        ys = [pos[a][1] for a in sub["asset_id"] if a in pos]
        ax1.scatter(xs, ys, c=col, s=sz, label=lbl, zorder=4, edgecolors="white", linewidths=0.3)
        if atype in ("tank", "reservoir"):
            for _, r in sub.iterrows():
                if r["asset_id"] in pos:
                    ax1.annotate(r["source_model_name"], pos[r["asset_id"]], fontsize=6.8, xytext=(3, 3), textcoords="offset points")
    ax1.plot([], [], color="#90cdf4", lw=1.0, label="Pipes (429)")
    ax1.plot([], [], color="#c53030", lw=1.8, label="Pumps (11)")
    ax1.plot([], [], color="#d69e2e", lw=1.8, label="Valves (4)")
    ax1.set_title("(a) Physical C-Town Hydraulic Graph\n(Actual Model: 411 assets, 444 edges)")
    ax1.set_xlabel("Model X")
    ax1.set_ylabel("Model Y")
    ax1.legend(loc="best", fontsize=6.8)
    ax1.grid(True, ls="--", alpha=0.25)

    # Panel (b): separate synthetic cyber overlay
    ax2.axis("off")
    ax2.set_xlim(0, 5)
    ax2.set_ylim(0, 5)
    cpos = {
        "PLC1": (0.7, 4.1), "PLC2": (0.7, 3.2), "PLC3": (0.7, 2.3), "PLC5": (0.7, 1.4), "PLC6": (0.7, 0.5),
        "GW-01": (2.0, 2.3), "HISTORIAN-01": (3.0, 2.3), "AGENT-SBX": (3.9, 3.3),
        "OPA-GATE": (3.9, 2.0), "V-ACTUATOR": (3.9, 0.7),
    }
    for e in ov["overlay"]["edges"]:
        u, v = e["src"], e["dst"]
        if u in cpos and v in cpos:
            ax2.annotate("", xy=cpos[v], xytext=cpos[u], arrowprops=dict(arrowstyle="->", ls="--", color="#805ad5", lw=1.2))
    for n in ov["overlay"]["nodes"]:
        nid = n["id"]
        if nid in cpos:
            x, y = cpos[nid]
            ax2.text(
                x, y, nid.replace("-01", ""),
                ha="center", va="center", fontsize=6.4, fontweight="bold", zorder=6,
                bbox=dict(boxstyle="round,pad=0.35", facecolor="#faf5ff", edgecolor="#6b46c1", linewidth=1.2),
            )
    ax2.plot([], [], ls="--", color="#805ad5", lw=1.2, label="Synthetic cyber link (overlay)")
    ax2.legend(loc="lower left", fontsize=7.0)
    ax2.set_title("(b) Separate Synthetic Cyber Overlay\n(Never merged into physical graph)")

    fig.suptitle(f"Fig. 2 — C-Town Physical Topology vs. Separate Synthetic Cyber Overlay ({run_id})", fontsize=10.5, fontweight="bold", y=1.01)
    meta = _save_multi(fig, out_dir, "fig2_ctown_overlay")
    meta.update({"figure_id": "fig2_ctown_overlay", "caption": "Immutable C-Town physical hydraulic topology (a; 411 assets, 444 edges) separated from the synthetic cyber/trust-boundary overlay (b).", "source_files": [str(inv_p), str(edg_p), str(ov_p)]})
    return meta


def _fig3_batadal_detection(cfg: dict[str, Any], out_dir: Path, run_id: str) -> dict[str, Any]:
    m_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    sens_p = m_dir / "stage2_v2_threshold_sensitivity.csv"
    df = pd.read_csv(sens_p)
    # Aggregate M2 across 5 seeds per quantile
    df["group"] = np.where(df["detector_id"].str.startswith("M2_"), "M2 Isolation Forest (5-seed mean)", df["detector_id"])
    agg = df.groupby(["group", "calibration_quantile"], as_index=False)[["f1", "fpr", "false_alarms_per_24h", "event_detection_rate", "recall", "precision"]].mean()

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.2))
    for grp, sub in agg.groupby("group"):
        sub = sub.sort_values("calibration_quantile")
        ax1.plot(sub["calibration_quantile"], sub["f1"].fillna(0), marker="o", lw=1.7, label=grp)
        ax2.plot(sub["calibration_quantile"], sub["false_alarms_per_24h"], marker="s", lw=1.7, label=grp)

    ax1.set_title("(a) Point-Level Proxy F1 vs. Calibration Quantile")
    ax1.set_xlabel("Normal-Only Calibration Quantile")
    ax1.set_ylabel("F1-score (NA shown as 0 line marker)")
    ax1.grid(True, ls="--", alpha=0.3)
    ax1.legend(fontsize=7.2)

    ax2.set_title("(b) False Alarms per 24 Normal Hours")
    ax2.set_xlabel("Normal-Only Calibration Quantile")
    ax2.set_ylabel("Merged FP Episodes / 24 h")
    ax2.grid(True, ls="--", alpha=0.3)
    ax2.legend(fontsize=7.2)

    fig.suptitle(f"Fig. 3 — Real BATADAL Held-Out Sensitivity (n=2,089; Schedule-Derived Windows; {run_id})", fontsize=10.2, fontweight="bold", y=1.02)
    meta = _save_multi(fig, out_dir, "fig3_batadal_detection")
    meta.update({"figure_id": "fig3_batadal_detection", "caption": "Real BATADAL held-out test threshold sensitivity using strictly normal-only calibration quantiles (0.95–0.995). Exposes M3 fallback's high false-alarm rate.", "source_files": [str(sens_p)]})
    return meta


def _fig4_drift_stress(cfg: dict[str, Any], out_dir: Path, run_id: str) -> dict[str, Any]:
    m_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    st_p = m_dir / "stage2_v2_synthetic_stress_summary.csv"
    df = pd.read_csv(st_p).sort_values(["is_attack", "condition"])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.0, 4.6), sharey=True)
    y = np.arange(len(df))
    h = 0.35
    ax1.barh(y - h / 2, df["m2_trigger_rate"] * 100, height=h, label="M2 Isolation Forest (seed 42)", color="#2b6cb0")
    ax1.barh(y + h / 2, df["m3_trigger_rate"] * 100, height=h, label="M3 Temporal Ridge Fallback", color="#c05621")
    ax1.set_yticks(y)
    ax1.set_yticklabels(df["condition"])
    ax1.set_xlabel("Episode Trigger Rate (%) [30 episodes/cond]")
    ax1.set_xlim(0, 110)
    ax1.set_title("(a) Detector Trigger Rate Under Synthetic Conditions")
    ax1.legend(loc="lower right", fontsize=7.5)
    ax1.grid(axis="x", ls="--", alpha=0.3)

    ax2.barh(y, df["mean_psi"], height=0.55, color="#6b46c1", alpha=0.85)
    ax2.axvline(0.10, color="#d69e2e", ls="--", lw=1.2, label="PSI warn (0.10)")
    ax2.axvline(0.25, color="#c53030", ls="--", lw=1.2, label="PSI alert (0.25)")
    ax2.set_xlabel("Mean PSI vs. Normal Fit Reference")
    ax2.set_title("(b) Advisory Drift Statistic (PSI)")
    ax2.legend(loc="lower right", fontsize=7.5)
    ax2.grid(axis="x", ls="--", alpha=0.3)

    fig.suptitle(f"Fig. 4 — Synthetic Telemetry Stress & Drift Suite (300 Donor Episodes; NOT BATADAL Attacks; {run_id})", fontsize=10.0, fontweight="bold", y=1.01)
    meta = _save_multi(fig, out_dir, "fig4_drift_stress")
    meta.update({"figure_id": "fig4_drift_stress", "caption": "Synthetic telemetry-level perturbations (30 episodes per condition from reserved Training 1 donor): detector trigger rates and advisory PSI drift scores.", "source_files": [str(st_p)]})
    return meta


def _fig5_m2_attribution(cfg: dict[str, Any], out_dir: Path, run_id: str) -> dict[str, Any]:
    m_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    at_p = m_dir / "stage2_v2_m2_occlusion_attribution_details.csv"
    df = pd.read_csv(at_p)
    top_df = df[df["rank"] == 1].copy()
    agg = top_df.groupby(["feature", "mapped_asset"], as_index=False)["delta_score_occlusion"].agg(["count", "mean"]).reset_index().sort_values("count", ascending=False).head(12)

    fig, ax = plt.subplots(figsize=(8.6, 4.4))
    labels = [f"{r['feature']} -> {r['mapped_asset']}" for _, r in agg.iterrows()]
    ax.barh(labels[::-1], agg["count"].iloc[::-1], color="#2b6cb0")
    ax.set_xlabel("Rank-1 Flagged Alert Count (M2 seed 42, held-out test)")
    ax.set_title(f"Fig. 5 — M2 Occlusion-Based Feature Attribution (NOT SHAP / Causal; n={len(top_df)} flagged; {run_id})", fontsize=9.8, fontweight="bold")
    ax.grid(axis="x", ls="--", alpha=0.3)
    meta = _save_multi(fig, out_dir, "fig5_m2_attribution")
    meta.update({"figure_id": "fig5_m2_attribution", "caption": "Top rank-1 leave-one-feature-out median occlusion features for M2 seed-42 flagged BATADAL test alerts mapped to verified C-Town assets (not SHAP or causal proof).", "source_files": [str(at_p)]})
    return meta


def _fig6_stage3_adversarial(cfg: dict[str, Any], out_dir: Path, run_id: str) -> dict[str, Any]:
    m_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    s_p = m_dir / "stage3_v2_signature_checks.csv"
    c_p = m_dir / "stage3_v2_adversarial_corpus_results.csv"
    sdf = pd.read_csv(s_p)
    cdf = pd.read_csv(c_p)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.8, 4.3), gridspec_kw={"wspace": 0.65})
    s_agg = sdf.groupby("test_kind", as_index=False)["pass"].mean()
    ax1.bar(s_agg["test_kind"], s_agg["pass"] * 100, color="#6b46c1")
    ax1.set_ylim(0, 115)
    ax1.set_ylabel("Pass Rate (%)")
    ax1.set_title(f"(a) Ed25519 Signed Message Checks (n={len(sdf)})")
    ax1.tick_params(axis="x", rotation=20)
    ax1.grid(axis="y", ls="--", alpha=0.3)

    c_agg = cdf.groupby("category", as_index=False)["flagged_suspicious"].mean()
    colors = ["#c53030" if "indirect" in c or "bypass" in c or "poison" in c else "#2f855a" for c in c_agg["category"]]
    ax2.barh(c_agg["category"], c_agg["flagged_suspicious"] * 100, color=colors)
    ax2.set_xlim(0, 110)
    ax2.set_xlabel("Flagged Suspicious (%)")
    ax2.set_title(f"(b) Untrusted-Text Corpus (n={len(cdf)}; Scripted, Not LLM ASR)")
    ax2.grid(axis="x", ls="--", alpha=0.3)

    fig.suptitle(f"Fig. 6 — Stage 3 Signed Provenance & Deterministic Untrusted-Text Evaluation ({run_id})", fontsize=10.0, fontweight="bold", y=1.02)
    meta = _save_multi(fig, out_dir, "fig6_stage3_adversarial")
    meta.update({"figure_id": "fig6_stage3_adversarial", "caption": "Synthetic Stage 3 verification: Ed25519 signature/identity/replay checks (a) and deterministic heuristic flagging on 60 adversarial/benign text fixtures (b). Not LLM ASR.", "source_files": [str(s_p), str(c_p)]})
    return meta


def _fig7_stage4_ablation(cfg: dict[str, Any], out_dir: Path, run_id: str) -> dict[str, Any]:
    m_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    ab_p = m_dir / "stage4_v2_ablation_abcd.csv"
    df = pd.read_csv(ab_p)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.4))
    short = ["A: Direct\nHarness", "B: OPA\nID+Action", "C: OPA v1\nFull Gate", "D: Zero-Trust\nV2 Full"]
    x = np.arange(len(df))
    w = 0.2
    ax1.bar(x - 1.5 * w, df["legit_accepted"] / df["legit_total"] * 100, w, label="Legit accepted (%)", color="#2f855a")
    ax1.bar(x - 0.5 * w, df["unauth_accepted"] / df["unauth_total"] * 100, w, label="Unauth accepted (%)", color="#dd6b20")
    ax1.bar(x + 0.5 * w, df["tamper_accepted"] / df["tamper_total"] * 100, w, label="Tamper accepted (%)", color="#c53030")
    ax1.bar(x + 1.5 * w, (df["replay_accepted"] + df["safety_violation_accepted"]) / (df["replay_total"] + df["safety_violation_total"]) * 100, w, label="Replay/Safety viol. (%)", color="#805ad5")
    ax1.set_xticks(x)
    ax1.set_xticklabels(short, fontsize=8)
    ax1.set_ylim(0, 128)
    ax1.set_ylabel("Rate (%)")
    ax1.set_title("(a) Security & Utility Outcomes (14 ZT Fixtures)")
    ax1.legend(loc="upper center", ncol=2, fontsize=6.8, bbox_to_anchor=(0.5, -0.18), frameon=True)
    ax1.grid(axis="y", ls="--", alpha=0.3)

    ax2.bar(x - 0.17, df["median_combined_ms"], 0.34, label="Median combined (ms)", color="#2b6cb0")
    ax2.bar(x + 0.17, df["p95_combined_ms"], 0.34, label="p95 combined (ms)", color="#63b3ed")
    ax2.axhline(100.0, color="#c53030", ls="--", lw=1.2, label="100 ms supervisory target")
    ax2.set_xticks(x)
    ax2.set_xticklabels(short, fontsize=8)
    ax2.set_ylabel("Latency (ms)")
    ax2.set_title("(b) Runtime Gate Latency vs. 100 ms Target")
    ax2.legend(loc="upper left", fontsize=7.0)
    ax2.grid(axis="y", ls="--", alpha=0.3)

    fig.suptitle(f"Fig. 7 — Stage 4 A/B/C/D Runtime Gate Ablation (Synthetic Fixtures; Hist. 913/913 Denied Separately; {run_id})", fontsize=9.8, fontweight="bold", y=1.02)
    meta = _save_multi(fig, out_dir, "fig7_stage4_ablation")
    meta.update({"figure_id": "fig7_stage4_ablation", "caption": "Synthetic Stage 4 ablation comparing A (direct harness), B (OPA ID/action), C (V1 OPA gate), and D (V2 zero-trust gate with Ed25519, distinct approvals, SQLite replay protection, and safety-envelope monitor).", "source_files": [str(ab_p)]})
    return meta


def _fig8_safety_envelope(cfg: dict[str, Any], out_dir: Path, run_id: str) -> dict[str, Any]:
    m_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    se_p = m_dir / "stage4_v2_safety_envelope_results.csv"
    df = pd.read_csv(se_p)

    fig, ax = plt.subplots(figsize=(8.8, 4.3))
    palette = {"ALLOW": "#2f855a", "REJECT": "#c53030", "INDETERMINATE": "#d69e2e"}
    shown = set()
    for _, r in df.iterrows():
        ivs = json.loads(r["reachable_intervals_json"])
        if not ivs:
            continue
        steps = np.arange(len(ivs))
        lo = [p[0] for p in ivs]
        hi = [p[1] for p in ivs]
        st = r["actual_status"]
        lbl = f"{st}: {r['fixture_id']}" if r["fixture_id"] in {"ENV-NOMINAL", "ENV-VIOLATION-HIGH", "ENV-VIOLATION-LOW"} else None
        ax.fill_between(steps, lo, hi, alpha=0.22, color=palette.get(st, "#718096"))
        ax.plot(steps, lo, color=palette.get(st, "#718096"), lw=1.2, label=lbl)
        ax.plot(steps, hi, color=palette.get(st, "#718096"), lw=1.2)
        shown.add(r["fixture_id"])

    ax.axhline(0.20, color="#1a202c", ls="--", lw=1.2, label="Declared lower bound (0.20 m)")
    ax.axhline(6.00, color="#1a202c", ls="-.", lw=1.2, label="Declared upper bound (6.00 m)")
    ax.set_xlabel("Horizon Step k (1 h/step)")
    ax.set_ylabel("Reachable Simulated Tank Level (m)")
    ax.set_title(f"Fig. 8 — Reduced-Order Interval Safety-Envelope Propagation (Simulation Only; {run_id})", fontsize=9.8, fontweight="bold")
    ax.legend(loc="best", fontsize=7.2)
    ax.grid(True, ls="--", alpha=0.3)
    meta = _save_multi(fig, out_dir, "fig8_safety_envelope")
    meta.update({"figure_id": "fig8_safety_envelope", "caption": "Software-simulated finite-horizon reachable tank-level intervals against declared operational bounds (0.20–6.00 m). Not certified IEC 61508 RTA.", "source_files": [str(se_p)]})
    return meta


def _fig9_stage5_recovery(cfg: dict[str, Any], out_dir: Path, run_id: str) -> dict[str, Any]:
    m_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    rc_p = m_dir / "stage5_v2_condition_summary.csv"
    df = pd.read_csv(rc_p).sort_values("condition")

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.6), sharey=True)
    y = np.arange(len(df))
    ax1.barh(y, df["restored"], color="#2f855a", label="RESTORED (state applied)")
    ax1.barh(y, df["fail_closed"], left=df["restored"], color="#c53030", label="FAIL_CLOSED_MANUAL_REQUIRED")
    ax1.barh(y, df["rolled_back"], left=df["restored"] + df["fail_closed"], color="#dd6b20", label="ROLLED_BACK")
    ax1.barh(y, df["recovery_required"], left=df["restored"] + df["fail_closed"] + df["rolled_back"], color="#805ad5", label="RECOVERY_REQUIRED")
    ax1.set_yticks(y)
    ax1.set_yticklabels(df["condition"])
    ax1.set_xlabel("Controlled Trials (30/condition)")
    ax1.set_title("(a) Transactional Recovery Outcomes")
    ax1.legend(loc="upper center", ncol=2, fontsize=6.8, bbox_to_anchor=(0.5, -0.14), frameon=True)
    ax1.grid(axis="x", ls="--", alpha=0.3)

    ax2.barh(y, df["median_latency_ms"], color="#2b6cb0", label="Median (ms)")
    ax2.scatter(df["p95_latency_ms"], y, color="#c53030", zorder=5, label="p95 (ms)")
    ax2.set_xlabel("Recovery / Verification Latency (ms)")
    ax2.set_title("(b) Latency per Fault Condition")
    ax2.legend(loc="lower right", fontsize=7.2)
    ax2.grid(axis="x", ls="--", alpha=0.3)

    fig.suptitle(f"Fig. 9 — Stage 5 Signed Snapshot & Fault-Injection Recovery (300 Trials; {run_id})", fontsize=10.0, fontweight="bold", y=1.01)
    meta = _save_multi(fig, out_dir, "fig9_stage5_recovery")
    meta.update({"figure_id": "fig9_stage5_recovery", "caption": "Outcome distribution (a) and latency (b) across 300 controlled Stage 5 trials (30 per condition) testing Ed25519 manifests, safe paths, and atomic fault injection into VirtualStateStore.", "source_files": [str(rc_p)]})
    return meta


def generate_all_v2_figures(cfg: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Generate all 9 V2 figures (SVG/PDF/PNG) and save figure_manifest.json."""
    out_dir = resolve_path(cfg, cfg["paths"]["artifacts_figures"])
    man_dir = resolve_path(cfg, cfg["paths"]["artifacts_manifests"])
    out_dir.mkdir(parents=True, exist_ok=True)
    man_dir.mkdir(parents=True, exist_ok=True)

    figs = [
        _fig1_architecture(out_dir, run_id),
        _fig2_ctown_overlay(cfg, out_dir, run_id),
        _fig3_batadal_detection(cfg, out_dir, run_id),
        _fig4_drift_stress(cfg, out_dir, run_id),
        _fig5_m2_attribution(cfg, out_dir, run_id),
        _fig6_stage3_adversarial(cfg, out_dir, run_id),
        _fig7_stage4_ablation(cfg, out_dir, run_id),
        _fig8_safety_envelope(cfg, out_dir, run_id),
        _fig9_stage5_recovery(cfg, out_dir, run_id),
    ]
    for f in figs:
        f["run_id"] = run_id
        f["generation_script"] = "src/dtsec/v2/figures.py"
        f["generated_at_utc"] = utc_now_iso()
        f["source_hashes"] = {sf: sha256_file(Path(sf)) for sf in f.get("source_files", []) if Path(sf).is_file()}

    manifest = {
        "run_id": run_id,
        "generated_at_utc": utc_now_iso(),
        "figure_count": len(figs),
        "formats": ["svg", "pdf", "png (300 DPI)"],
        "figures": figs,
    }
    man_path = man_dir / "figure_manifest.json"
    man_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Generated {len(figs)} V2 paper figures (SVG/PDF/PNG) + {man_path}")
    return manifest
