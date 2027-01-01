"""Stage 1 V2.1: Extended diff-based asset/trust-boundary change detection.

Includes unseen, compound, duplicate-mapping, unknown-asset, invalid-endpoint,
and malformed-metadata mutations over the immutable 411-asset / 444-edge C-Town graph.
"""

from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from dtsec.config import resolve_path
from dtsec.stage2.metrics import safe_div
from dtsec.v2.crypto import sha256_hex
from dtsec.v2.stage1_dynamic import (
    _build_base_cyber_overlay,
    _validate_stage1_metadata,
    query_attack_paths,
)


def diff_snapshots_v2_1(
    base_assets: pd.DataFrame,
    base_tags: pd.DataFrame,
    base_overlay: dict[str, Any],
    cur_assets: pd.DataFrame,
    cur_tags: pd.DataFrame,
    cur_overlay: dict[str, Any],
) -> tuple[list[str], list[str], bool]:
    """Pure structural diff + metadata validator (never reads fixture condition labels)."""
    findings: list[str] = []
    affected: list[str] = []
    schema_error = False

    # Metadata integrity checks first
    if not isinstance(cur_overlay, dict) or "nodes" not in cur_overlay or "edges" not in cur_overlay:
        return ["malformed_metadata"], ["overlay"], True

    if cur_tags["source_column"].duplicated().any():
        dups = cur_tags[cur_tags["source_column"].duplicated()]["source_column"].tolist()
        findings.append("duplicate_tag_mapping")
        affected.extend(dups)
        schema_error = True

    valid_phys = set(base_assets["asset_id"].astype(str)) | set(cur_assets["asset_id"].astype(str))
    for _, r in cur_tags.iterrows():
        aid = str(r.get("asset_id", ""))
        if aid not in valid_phys:
            findings.append("unknown_asset_reference")
            affected.append(str(r.get("source_column", "")))

    base_nodes = {n["id"]: n for n in base_overlay["nodes"]}
    cur_nodes = {n["id"]: n for n in cur_overlay["nodes"] if isinstance(n, dict) and "id" in n}
    if len(cur_nodes) != len(cur_overlay["nodes"]):
        findings.append("malformed_metadata")
        schema_error = True

    cur_node_ids = set(cur_nodes)
    for e in cur_overlay["edges"]:
        if not isinstance(e, dict) or "src" not in e or "dst" not in e:
            findings.append("malformed_metadata")
            schema_error = True
            continue
        if e["src"] not in cur_node_ids or e["dst"] not in cur_node_ids:
            findings.append("invalid_edge_endpoint")
            affected.append(str(e.get("id", "unknown_edge")))
            schema_error = True

    # Structural diffs
    added_nodes = cur_node_ids - set(base_nodes)
    if added_nodes:
        findings.append("node_added")
        affected.extend(sorted(added_nodes))

    removed_or_disabled = (set(base_nodes) - cur_node_ids) | {
        nid for nid in set(base_nodes) & cur_node_ids
        if base_nodes[nid].get("active", True) and not cur_nodes[nid].get("active", True)
    }
    if removed_or_disabled:
        findings.append("node_removed_or_disabled")
        affected.extend(sorted(removed_or_disabled))

    base_edges = {e["id"] for e in base_overlay["edges"]}
    cur_edges = {e["id"] for e in cur_overlay["edges"] if isinstance(e, dict) and "id" in e}
    if cur_edges - base_edges:
        findings.append("edge_added")
        affected.extend(sorted(cur_edges - base_edges))
    if base_edges - cur_edges:
        findings.append("edge_removed")
        affected.extend(sorted(base_edges - cur_edges))

    base_tmap = dict(zip(base_tags["source_column"], base_tags["asset_id"]))
    cur_tmap = dict(zip(cur_tags["source_column"], cur_tags["asset_id"]))
    changed_t = [c for c in base_tmap if base_tmap[c] != cur_tmap.get(c)]
    if changed_t:
        findings.append("tag_mapping_changed")
        affected.extend(sorted(changed_t))

    base_crit = dict(zip(base_assets["asset_id"], base_assets["criticality"]))
    cur_crit = dict(zip(cur_assets["asset_id"], cur_assets["criticality"]))
    changed_c = [a for a in base_crit if base_crit[a] != cur_crit.get(a)]
    if changed_c:
        findings.append("criticality_changed")
        affected.extend(sorted(changed_c))

    return sorted(set(findings)), sorted(set(affected)), schema_error


def run_stage1_v2_1(cfg: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Run extended Stage 1 V2.1 mutation suite (12 conditions including unseen/compound/negative)."""
    meta_dir = resolve_path(cfg, cfg["paths"]["data_metadata"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    manifests_dir = resolve_path(cfg, cfg["paths"]["artifacts_manifests"])
    for d in (metrics_dir, manifests_dir):
        d.mkdir(parents=True, exist_ok=True)

    inv_base, edges_base, tags_base = _validate_stage1_metadata(meta_dir)
    base_phys_hash = sha256_hex(
        {
            "inventory": inv_base[["asset_id", "asset_type", "source_model_name", "criticality"]].to_dict(orient="records"),
            "edges": edges_base[["link_id", "link_type", "source_asset_id", "target_asset_id", "edge_domain"]].to_dict(orient="records"),
        }
    )
    overlay_base = _build_base_cyber_overlay()
    base_paths = query_attack_paths(overlay_base)

    # Save baseline cyber overlay manifest in V2.1 namespace
    (manifests_dir / "cyber_overlay_base_v2_1.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "physical_graph_sha256": base_phys_hash,
                "physical_assets": int(len(inv_base)),
                "physical_edges": int(len(edges_base)),
                "verified_tag_mappings": int((tags_base["mapping_confidence"] == "VERIFIED_EXACT_NAME").sum()),
                "overlay": overlay_base,
                "base_attack_path_count": len(base_paths),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    s1_cfg = cfg["stage1_v2_1"]
    n_ep = int(s1_cfg["episodes_per_condition"])
    rng = np.random.default_rng(int(s1_cfg["seed"]))
    tank_ids = sorted(inv_base[inv_base["asset_type"] == "tank"]["asset_id"].tolist())
    tag_cols = sorted(tags_base["source_column"].tolist())
    plc_ids = [n["id"] for n in overlay_base["nodes"] if n["zone"] == "field_plc"]

    conditions = [
        ("new_gateway_no_edge", True, {"node_added"}),
        ("new_cyber_connection", True, {"edge_added"}),
        ("removed_connection", True, {"edge_removed"}),
        ("changed_tag_mapping", True, {"tag_mapping_changed", "unknown_asset_reference"}),
        ("duplicate_tag_mapping", True, {"duplicate_tag_mapping"}),
        ("unknown_asset", True, {"unknown_asset_reference", "tag_mapping_changed"}),
        ("altered_criticality", True, {"criticality_changed"}),
        ("compound_multi_change", True, {"node_added", "edge_added", "criticality_changed"}),
        ("invalid_edge_endpoint", True, {"invalid_edge_endpoint", "edge_added"}),
        ("malformed_metadata", True, {"malformed_metadata"}),
        ("unseen_compound_triple", True, {"edge_removed", "tag_mapping_changed", "node_removed_or_disabled"}),
        ("benign_no_change", False, set()),
    ]

    rows = []
    tp = fp = fn = tn = 0
    for cond, is_change, expected_codes in conditions:
        for ep in range(n_ep):
            t0 = time.perf_counter()
            cur_inv = inv_base.copy()
            cur_tags = tags_base.copy()
            cur_ov: Any = copy.deepcopy(overlay_base)

            if cond == "new_gateway_no_edge":
                cur_ov["nodes"].append({"id": f"SYN-GW-{ep}", "zone": "scada_dmz", "role": "temp_gw", "active": True, "criticality": "medium"})
            elif cond == "new_cyber_connection":
                cur_ov["edges"].append({"id": f"SYN-E-{ep}", "src": str(rng.choice(plc_ids)), "dst": "HISTORIAN-01", "boundary": "TB2", "gate": "G3", "domain": "synthetic_cyber"})
            elif cond == "removed_connection":
                cur_ov["edges"].pop(int(rng.integers(0, len(cur_ov["edges"]))))
            elif cond == "changed_tag_mapping":
                tc = str(rng.choice(tag_cols))
                cur_tags.loc[cur_tags["source_column"] == tc, "asset_id"] = "UNKNOWN_REMAP"
            elif cond == "duplicate_tag_mapping":
                cur_tags = pd.concat([cur_tags, cur_tags.iloc[[0]]], ignore_index=True)
            elif cond == "unknown_asset":
                tc = str(rng.choice(tag_cols))
                cur_tags.loc[cur_tags["source_column"] == tc, "asset_id"] = "tank:NON_EXISTENT_99"
            elif cond == "altered_criticality":
                aid = str(rng.choice(tank_ids))
                cur_inv.loc[cur_inv["asset_id"] == aid, "criticality"] = "low"
            elif cond == "compound_multi_change":
                cur_ov["nodes"].append({"id": f"SYN-CMP-GW-{ep}", "zone": "scada_dmz", "role": "vendor_gw", "active": True, "criticality": "high"})
                cur_ov["edges"].append({"id": f"SYN-CMP-E-{ep}", "src": f"SYN-CMP-GW-{ep}", "dst": "HISTORIAN-01", "boundary": "TB2", "gate": "G3", "domain": "synthetic_cyber"})
                cur_inv.loc[cur_inv["asset_id"] == str(rng.choice(tank_ids)), "criticality"] = "low"
            elif cond == "invalid_edge_endpoint":
                cur_ov["edges"].append({"id": f"SYN-BAD-{ep}", "src": "GHOST_NODE", "dst": "GW-01", "boundary": "TB1", "gate": "G1", "domain": "synthetic_cyber"})
            elif cond == "malformed_metadata":
                cur_ov = {"broken": True}
            elif cond == "unseen_compound_triple":
                cur_ov["edges"].pop(0)
                cur_ov["nodes"][0]["active"] = False
                tc = str(rng.choice(tag_cols))
                cur_tags.loc[cur_tags["source_column"] == tc, "asset_id"] = str(rng.choice(tank_ids))
                if cur_tags.loc[cur_tags["source_column"] == tc, "asset_id"].iloc[0] == tags_base.loc[tags_base["source_column"] == tc, "asset_id"].iloc[0]:
                    cur_tags.loc[cur_tags["source_column"] == tc, "asset_id"] = "UNKNOWN_TRIPLE"

            found, affected, sch_err = diff_snapshots_v2_1(inv_base, tags_base, overlay_base, cur_inv, cur_tags, cur_ov)
            lat_ms = (time.perf_counter() - t0) * 1000.0
            found_set = set(found)
            detected_any = len(found_set) > 0
            exact = expected_codes.issubset(found_set) if is_change else (not detected_any)

            if is_change and exact:
                tp += 1
            elif is_change:
                fn += 1
            elif (not is_change) and detected_any:
                fp += 1
            else:
                tn += 1

            path_delta = (len(query_attack_paths(cur_ov)) - len(base_paths)) if not sch_err else None
            rows.append(
                {
                    "run_id": run_id,
                    "episode_id": f"S1V21-{cond}-{ep+1:02d}",
                    "condition": cond,
                    "ground_truth_change": is_change,
                    "expected_codes": ";".join(sorted(expected_codes)),
                    "detected_codes": ";".join(found),
                    "exact_match": exact,
                    "schema_error_flagged": sch_err,
                    "affected_count": len(affected),
                    "path_count_delta": path_delta,
                    "latency_ms": round(lat_ms, 3),
                }
            )

    post_phys_hash = sha256_hex(
        {
            "inventory": inv_base[["asset_id", "asset_type", "source_model_name", "criticality"]].to_dict(orient="records"),
            "edges": edges_base[["link_id", "link_type", "source_asset_id", "target_asset_id", "edge_domain"]].to_dict(orient="records"),
        }
    )
    assert post_phys_hash == base_phys_hash

    df = pd.DataFrame(rows)
    df.to_csv(metrics_dir / "stage1_v2_1_change_events.csv", index=False)
    cond_df = df.groupby("condition", as_index=False).agg(
        episodes=("exact_match", "count"),
        exact_matches=("exact_match", "sum"),
        accuracy=("exact_match", "mean"),
        median_latency_ms=("latency_ms", "median"),
        p95_latency_ms=("latency_ms", lambda s: float(np.percentile(s, 95))),
    )
    cond_df.to_csv(metrics_dir / "stage1_v2_1_condition_summary.csv", index=False)

    prec = safe_div(tp, tp + fp)
    rec = safe_div(tp, tp + fn)
    f1 = safe_div(2 * prec * rec, prec + rec) if (prec is not None and rec is not None) else None
    summary = {
        "run_id": run_id,
        "evidence_type": "actual_ctown_topology_plus_extended_synthetic_mutations",
        "physical_graph_immutable_verified": True,
        "physical_graph_sha256": base_phys_hash,
        "physical_assets": int(len(inv_base)),
        "physical_edges": int(len(edges_base)),
        "verified_tag_mappings": int((tags_base["mapping_confidence"] == "VERIFIED_EXACT_NAME").sum()),
        "conditions_count": len(conditions),
        "episodes_per_condition": n_ep,
        "total_episodes": int(len(df)),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": prec, "recall": rec, "f1": f1,
        "unrecognized_or_missed": fn,
        "median_latency_ms": round(float(df["latency_ms"].median()), 3),
        "p95_latency_ms": round(float(np.percentile(df["latency_ms"], 95)), 3),
    }
    (metrics_dir / "stage1_v2_1_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Stage 1 V2.1 complete: {len(df)} episodes across {len(conditions)} conditions, P={prec}, R={rec}, F1={f1}")
    return summary
