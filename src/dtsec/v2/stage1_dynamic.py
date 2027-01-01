"""Work Package 1 (Stage 1 V2): Dynamic asset/trust-boundary discovery & cyber overlay.

Keeps the baseline 411-asset / 444-edge C-Town hydraulic graph completely immutable.
All synthetic cyber assets, connections, and configuration-change fixtures reside in
a separate versioned overlay and are explicitly labeled as synthetic SIL fixtures.
"""

from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Any

import networkx as nx
import numpy as np
import pandas as pd

from dtsec.config import resolve_path
from dtsec.stage2.metrics import safe_div
from dtsec.v2.crypto import sha256_hex


def _validate_stage1_metadata(meta_dir: Path) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Validate Stage 1 C-Town CSVs: required columns, duplicate IDs, missing endpoints."""
    inv = pd.read_csv(meta_dir / "asset_inventory.csv")
    edges = pd.read_csv(meta_dir / "network_edges.csv")
    tags = pd.read_csv(meta_dir / "tag_mapping.csv")

    req_inv = {"asset_id", "asset_type", "source_model_name", "criticality"}
    req_edges = {"link_id", "link_type", "source_asset_id", "target_asset_id", "edge_domain"}
    req_tags = {"source_column", "asset_id", "mapping_confidence"}

    if not req_inv.issubset(inv.columns):
        raise ValueError(f"asset_inventory.csv missing columns: {req_inv - set(inv.columns)}")
    if not req_edges.issubset(edges.columns):
        raise ValueError(f"network_edges.csv missing columns: {req_edges - set(edges.columns)}")
    if not req_tags.issubset(tags.columns):
        raise ValueError(f"tag_mapping.csv missing columns: {req_tags - set(tags.columns)}")

    if inv["asset_id"].duplicated().any():
        raise ValueError("Duplicate asset_id detected in asset_inventory.csv")
    if edges["link_id"].duplicated().any():
        raise ValueError("Duplicate link_id detected in network_edges.csv")

    valid_ids = set(inv["asset_id"].astype(str))
    missing_src = set(edges["source_asset_id"].astype(str)) - valid_ids
    missing_dst = set(edges["target_asset_id"].astype(str)) - valid_ids
    if missing_src or missing_dst:
        raise ValueError(f"network_edges.csv has missing endpoints: src={missing_src}, dst={missing_dst}")

    if (edges["edge_domain"] != "physical_hydraulic").any():
        raise ValueError("Baseline physical edges contain non-hydraulic edge_domain!")

    return inv, edges, tags


def _build_base_cyber_overlay() -> dict[str, Any]:
    """Separate synthetic cyber/trust-boundary overlay (never merged into hydraulic graph)."""
    nodes = [
        {"id": "PLC1", "zone": "field_plc", "role": "control_T1_PU1_PU2", "active": True, "criticality": "high"},
        {"id": "PLC2", "zone": "field_plc", "role": "sensing_T1", "active": True, "criticality": "high"},
        {"id": "PLC3", "zone": "field_plc", "role": "control_T2_T3_V2_PU4_PU5", "active": True, "criticality": "high"},
        {"id": "PLC5", "zone": "field_plc", "role": "control_T7_PU10_PU11", "active": True, "criticality": "high"},
        {"id": "PLC6", "zone": "field_plc", "role": "control_T6_PU8_PU9", "active": True, "criticality": "high"},
        {"id": "GW-01", "zone": "scada_dmz", "role": "scada_gateway", "active": True, "criticality": "high"},
        {"id": "HISTORIAN-01", "zone": "twin_tier", "role": "telemetry_historian", "active": True, "criticality": "high"},
        {"id": "AGENT-SBX", "zone": "agent_sandbox", "role": "readonly_investigation", "active": True, "criticality": "medium"},
        {"id": "OPA-GATE", "zone": "policy_plane", "role": "external_opa_policy", "active": True, "criticality": "high"},
        {"id": "V-ACTUATOR", "zone": "virtual_execution", "role": "virtual_only_actuator", "active": True, "criticality": "high"},
    ]
    edges = [
        {"id": "CL-1", "src": "PLC2", "dst": "PLC1", "boundary": "TB1", "gate": "G1/G2", "domain": "synthetic_cyber"},
        {"id": "CL-2", "src": "PLC1", "dst": "GW-01", "boundary": "TB1", "gate": "G1/G2", "domain": "synthetic_cyber"},
        {"id": "CL-3", "src": "PLC3", "dst": "GW-01", "boundary": "TB1", "gate": "G1/G2", "domain": "synthetic_cyber"},
        {"id": "CL-4", "src": "PLC5", "dst": "GW-01", "boundary": "TB1", "gate": "G1/G2", "domain": "synthetic_cyber"},
        {"id": "CL-5", "src": "PLC6", "dst": "GW-01", "boundary": "TB1", "gate": "G1/G2", "domain": "synthetic_cyber"},
        {"id": "CL-6", "src": "GW-01", "dst": "HISTORIAN-01", "boundary": "TB2", "gate": "G3", "domain": "synthetic_cyber"},
        {"id": "CL-7", "src": "HISTORIAN-01", "dst": "AGENT-SBX", "boundary": "TB3", "gate": "G4", "domain": "synthetic_cyber"},
        {"id": "CL-8", "src": "AGENT-SBX", "dst": "OPA-GATE", "boundary": "TB4", "gate": "G5", "domain": "synthetic_cyber"},
        {"id": "CL-9", "src": "OPA-GATE", "dst": "V-ACTUATOR", "boundary": "TB4", "gate": "G5", "domain": "synthetic_cyber"},
    ]
    return {"schema_version": "2.0.0", "nodes": nodes, "edges": edges}


def query_attack_paths(overlay: dict[str, Any], source_zone: str = "field_plc", target_id: str = "V-ACTUATOR") -> list[dict[str, Any]]:
    """Query directed cyber propagation paths (structural traceability, NOT executed attacks)."""
    g = nx.DiGraph()
    active_nodes = {n["id"]: n for n in overlay["nodes"] if n.get("active", True)}
    for nid, n in active_nodes.items():
        g.add_node(nid, **n)
    for e in overlay["edges"]:
        if e["src"] in active_nodes and e["dst"] in active_nodes:
            g.add_edge(e["src"], e["dst"], boundary=e["boundary"], gate=e["gate"], edge_id=e["id"])

    paths: list[dict[str, Any]] = []
    sources = [nid for nid, n in active_nodes.items() if n["zone"] == source_zone]
    if target_id not in g:
        return paths
    for src in sorted(sources):
        for p in nx.all_simple_paths(g, src, target_id, cutoff=6):
            boundaries = []
            gates = []
            for u, v in zip(p[:-1], p[1:]):
                edata = g.get_edge_data(u, v)
                if edata["boundary"] not in boundaries:
                    boundaries.append(edata["boundary"])
                if edata["gate"] not in gates:
                    gates.append(edata["gate"])
            paths.append(
                {
                    "path_nodes": p,
                    "trust_boundaries_traversed": boundaries,
                    "expected_interception_gates": gates,
                    "path_type": "structural_overlay_path_not_executed_attack",
                }
            )
    return paths


def _snapshot_digest(derived_assets: pd.DataFrame, tag_map: pd.DataFrame, overlay: dict[str, Any]) -> str:
    payload = {
        "assets": sorted(
            derived_assets[["asset_id", "criticality"]].to_dict(orient="records"),
            key=lambda r: r["asset_id"],
        ),
        "tags": sorted(
            tag_map[["source_column", "asset_id", "mapping_confidence"]].to_dict(orient="records"),
            key=lambda r: r["source_column"],
        ),
        "overlay": overlay,
    }
    return sha256_hex(payload)


def _detect_changes(
    base_assets: pd.DataFrame,
    base_tags: pd.DataFrame,
    base_overlay: dict[str, Any],
    cur_assets: pd.DataFrame,
    cur_tags: pd.DataFrame,
    cur_overlay: dict[str, Any],
) -> tuple[list[str], list[str], list[str]]:
    """Deterministic diff detector between baseline snapshot and mutated derived snapshot."""
    detected: list[str] = []
    affected_assets: list[str] = []
    affected_boundaries: list[str] = []

    base_nodes = {n["id"]: n for n in base_overlay["nodes"]}
    cur_nodes = {n["id"]: n for n in cur_overlay["nodes"]}

    added_nodes = set(cur_nodes) - set(base_nodes)
    if added_nodes:
        detected.append("new_device_gateway")
        affected_assets.extend(sorted(added_nodes))
        affected_boundaries.append("TB1/TB2")

    disabled_nodes = {
        nid for nid in set(base_nodes) & set(cur_nodes)
        if base_nodes[nid].get("active", True) and not cur_nodes[nid].get("active", True)
    }
    removed_nodes = set(base_nodes) - set(cur_nodes)
    if disabled_nodes or removed_nodes:
        detected.append("removed_device")
        affected_assets.extend(sorted(disabled_nodes | removed_nodes))
        affected_boundaries.append("TB1")

    base_edge_ids = {e["id"] for e in base_overlay["edges"]}
    cur_edge_ids = {e["id"] for e in cur_overlay["edges"]}
    new_edges = cur_edge_ids - base_edge_ids
    if new_edges:
        detected.append("new_cyber_connection")
        for e in cur_overlay["edges"]:
            if e["id"] in new_edges:
                affected_assets.extend([e["src"], e["dst"]])
                affected_boundaries.append(e["boundary"])

    base_tag_dict = dict(zip(base_tags["source_column"], base_tags["asset_id"]))
    cur_tag_dict = dict(zip(cur_tags["source_column"], cur_tags["asset_id"]))
    changed_tags = [c for c in base_tag_dict if base_tag_dict[c] != cur_tag_dict.get(c)]
    if changed_tags:
        detected.append("changed_tag_mapping")
        affected_assets.extend(sorted(changed_tags))
        affected_boundaries.append("TB2")

    base_crit = dict(zip(base_assets["asset_id"], base_assets["criticality"]))
    cur_crit = dict(zip(cur_assets["asset_id"], cur_assets["criticality"]))
    changed_crit = [aid for aid in base_crit if base_crit[aid] != cur_crit.get(aid)]
    if changed_crit:
        detected.append("altered_criticality_config")
        affected_assets.extend(sorted(changed_crit))
        affected_boundaries.append("TB1/TB3")

    return sorted(set(detected)), sorted(set(affected_assets)), sorted(set(affected_boundaries))


def run_stage1_v2(cfg: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Execute Stage 1 V2 dynamic asset/trust-boundary experiment (strictly V2 isolated)."""
    meta_dir = resolve_path(cfg, cfg["paths"]["data_metadata"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    manifests_dir = resolve_path(cfg, cfg["paths"]["artifacts_manifests"])
    synth_dir = resolve_path(cfg, cfg["paths"]["artifacts_synthetic"])
    for d in (metrics_dir, manifests_dir, synth_dir):
        d.mkdir(parents=True, exist_ok=True)

    inv_base, edges_base, tags_base = _validate_stage1_metadata(meta_dir)
    base_physical_hash = sha256_hex(
        {
            "inventory": inv_base[["asset_id", "asset_type", "source_model_name", "criticality"]].to_dict(orient="records"),
            "edges": edges_base[["link_id", "link_type", "source_asset_id", "target_asset_id", "edge_domain"]].to_dict(orient="records"),
        }
    )

    overlay_base = _build_base_cyber_overlay()
    base_paths = query_attack_paths(overlay_base)
    base_snapshot_hash = _snapshot_digest(inv_base, tags_base, overlay_base)

    # Save baseline cyber overlay (separate from physical hydraulic graph)
    overlay_path = manifests_dir / "cyber_overlay_base_v2.json"
    overlay_path.write_text(
        json.dumps(
            {
                "run_id": run_id,
                "physical_graph_sha256": base_physical_hash,
                "physical_asset_count": int(len(inv_base)),
                "physical_edge_count": int(len(edges_base)),
                "verified_tag_mappings": int((tags_base["mapping_confidence"] == "VERIFIED_EXACT_NAME").sum()),
                "overlay": overlay_base,
                "base_attack_paths_count": len(base_paths),
                "sample_paths": base_paths[:5],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    s1_cfg = cfg["stage1_v2"]
    seed = int(s1_cfg["seed"])
    n_ep = int(s1_cfg["episodes_per_condition"])
    conditions = list(s1_cfg["conditions"]) + ["no_change_control"]
    rng = np.random.default_rng(seed)

    tank_ids = sorted(inv_base[inv_base["asset_type"] == "tank"]["asset_id"].tolist())
    tag_cols = sorted(tags_base["source_column"].tolist())
    plc_ids = [n["id"] for n in overlay_base["nodes"] if n["zone"] == "field_plc"]

    events: list[dict[str, Any]] = []
    tp = fp = fn = tn = 0

    for cond in conditions:
        for ep in range(n_ep):
            t0 = time.perf_counter()
            cur_inv = inv_base.copy()
            cur_tags = tags_base.copy()
            cur_overlay = copy.deepcopy(overlay_base)

            ep_id = f"S1-{cond}-{ep+1:02d}"
            is_change = cond != "no_change_control"

            if cond == "new_device_gateway":
                gw_id = f"SYN-GW-TEMP-{ep+1:02d}"
                cur_overlay["nodes"].append(
                    {"id": gw_id, "zone": "scada_dmz", "role": "temp_vendor_gateway", "active": True, "criticality": "medium"}
                )
            elif cond == "removed_device":
                target_plc = str(rng.choice(plc_ids))
                for n in cur_overlay["nodes"]:
                    if n["id"] == target_plc:
                        n["active"] = False
            elif cond == "changed_tag_mapping":
                tcol = str(rng.choice(tag_cols))
                cur_tags.loc[cur_tags["source_column"] == tcol, "asset_id"] = "UNKNOWN_SYN_REMAP"
            elif cond == "altered_criticality_config":
                aid = str(rng.choice(tank_ids))
                cur_inv.loc[cur_inv["asset_id"] == aid, "criticality"] = "low"
            elif cond == "new_cyber_connection":
                src_plc = str(rng.choice(plc_ids))
                cur_overlay["edges"].append(
                    {
                        "id": f"SYN-CL-BYPASS-{ep+1:02d}",
                        "src": src_plc,
                        "dst": "HISTORIAN-01",
                        "boundary": "TB2",
                        "gate": "G3",
                        "domain": "synthetic_cyber",
                    }
                )

            after_hash = _snapshot_digest(cur_inv, cur_tags, cur_overlay)
            detected_types, affected_assets, affected_boundaries = _detect_changes(
                inv_base, tags_base, overlay_base, cur_inv, cur_tags, cur_overlay
            )
            cur_paths = query_attack_paths(cur_overlay)
            latency_ms = (time.perf_counter() - t0) * 1000.0

            hash_changed = after_hash != base_snapshot_hash
            exact_hit = (cond in detected_types) if is_change else (not detected_types)

            if is_change and hash_changed and (cond in detected_types):
                tp += 1
            elif is_change:
                fn += 1
            elif (not is_change) and (hash_changed or detected_types):
                fp += 1
            else:
                tn += 1

            events.append(
                {
                    "run_id": run_id,
                    "episode_id": ep_id,
                    "evidence_type": "synthetic_cyber_fixture_over_common_ctown_template",
                    "condition": cond,
                    "ground_truth_change": is_change,
                    "before_snapshot_sha256": base_snapshot_hash,
                    "after_snapshot_sha256": after_hash,
                    "hash_changed": hash_changed,
                    "detected_change_types": ";".join(detected_types),
                    "affected_assets": ";".join(affected_assets),
                    "affected_trust_boundaries": ";".join(affected_boundaries),
                    "exact_match": exact_hit,
                    "base_path_count": len(base_paths),
                    "after_path_count": len(cur_paths),
                    "path_count_delta": len(cur_paths) - len(base_paths),
                    "update_latency_ms": round(latency_ms, 3),
                }
            )

    # Verify baseline physical C-Town graph hash is completely unchanged
    post_physical_hash = sha256_hex(
        {
            "inventory": inv_base[["asset_id", "asset_type", "source_model_name", "criticality"]].to_dict(orient="records"),
            "edges": edges_base[["link_id", "link_type", "source_asset_id", "target_asset_id", "edge_domain"]].to_dict(orient="records"),
        }
    )
    if post_physical_hash != base_physical_hash:
        raise RuntimeError("Physical C-Town baseline hash mutated during Stage 1 V2!")

    ev_df = pd.DataFrame(events)
    ev_df.to_csv(metrics_dir / "stage1_v2_change_events.csv", index=False)

    prec = safe_div(tp, tp + fp)
    rec = safe_div(tp, tp + fn)
    f1 = safe_div(2 * prec * rec, prec + rec) if (prec is not None and rec is not None) else None

    cond_rows = []
    for cond, grp in ev_df.groupby("condition", sort=True):
        cond_rows.append(
            {
                "condition": cond,
                "episodes": int(len(grp)),
                "exact_matches": int(grp["exact_match"].sum()),
                "accuracy": round(float(grp["exact_match"].mean()), 4),
                "mean_path_delta": round(float(grp["path_count_delta"].mean()), 3),
                "median_latency_ms": round(float(grp["update_latency_ms"].median()), 3),
                "p95_latency_ms": round(float(np.percentile(grp["update_latency_ms"], 95)), 3),
            }
        )
    pd.DataFrame(cond_rows).to_csv(metrics_dir / "stage1_v2_condition_summary.csv", index=False)

    summary = {
        "run_id": run_id,
        "evidence_type": "actual_ctown_topology_plus_synthetic_change_fixtures",
        "fixture_note": "Seed/parameter variations over the common immutable C-Town template; not independent plant experiments.",
        "seed": seed,
        "episodes_per_condition": n_ep,
        "total_episodes": int(len(ev_df)),
        "physical_graph_immutable_verified": True,
        "physical_graph_sha256": base_physical_hash,
        "physical_assets": int(len(inv_base)),
        "physical_edges": int(len(edges_base)),
        "verified_tag_mappings": int((tags_base["mapping_confidence"] == "VERIFIED_EXACT_NAME").sum()),
        "base_attack_path_count": len(base_paths),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "missed_changes": fn,
        "false_change_alarms": fp,
        "median_update_latency_ms": round(float(ev_df["update_latency_ms"].median()), 3),
        "p95_update_latency_ms": round(float(np.percentile(ev_df["update_latency_ms"], 95)), 3),
        "by_condition": cond_rows,
    }
    (metrics_dir / "stage1_v2_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Stage 1 V2 complete: {len(ev_df)} episodes, P={prec}, R={rec}, F1={f1}, physical_immutable=True")
    return summary
