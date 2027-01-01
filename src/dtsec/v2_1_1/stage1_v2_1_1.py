"""Stage 1 V2.1.1: Separates binary change detection, required-code detection,
and STRICT exact category-set classification (exposing unexpected extra codes honestly).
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
from dtsec.v2.stage1_dynamic import _build_base_cyber_overlay, _validate_stage1_metadata, query_attack_paths
from dtsec.v2_1.stage1_v2_1 import diff_snapshots_v2_1


def run_stage1_v2_1_1(cfg: dict[str, Any], run_id: str) -> dict[str, Any]:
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

    (manifests_dir / "cyber_overlay_base_v2_1_1.json").write_text(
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

    s1_cfg = cfg["stage1_v2_1_1"]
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
        # NOTE: intentionally keep declared expected set to 3 codes; removing edge 0/PLC1 also
        # triggers unexpected extra codes if e.g. node removed cascades — expose honestly!
        ("unseen_compound_triple", True, {"edge_removed", "tag_mapping_changed", "node_removed_or_disabled"}),
        ("benign_no_change", False, set()),
    ]

    rows = []
    bin_tp = bin_fp = bin_fn = bin_tn = 0
    req_ok_count = 0
    strict_exact_count = 0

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
                cur_inv.loc[cur_inv["asset_id"] == str(rng.choice(tank_ids)), "criticality"] = "low"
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
                cur_tags.loc[cur_tags["source_column"] == tc, "asset_id"] = "UNKNOWN_TRIPLE"

            found, affected, sch_err = diff_snapshots_v2_1(inv_base, tags_base, overlay_base, cur_inv, cur_tags, cur_ov)
            lat_ms = (time.perf_counter() - t0) * 1000.0
            found_set = set(found)
            detected_any = len(found_set) > 0

            # 1. Binary detection
            if is_change and detected_any:
                bin_tp += 1
            elif is_change:
                bin_fn += 1
            elif (not is_change) and detected_any:
                bin_fp += 1
            else:
                bin_tn += 1

            # 2. Required-code detection (expected subset of detected)
            all_expected_present = expected_codes.issubset(found_set)
            if all_expected_present:
                req_ok_count += 1

            # 3. STRICT exact category-set match (no missing AND no unexpected extras!)
            missing = sorted(expected_codes - found_set)
            unexpected = sorted(found_set - expected_codes)
            strict_exact = (found_set == expected_codes)
            if strict_exact:
                strict_exact_count += 1

            rows.append(
                {
                    "run_id": run_id,
                    "episode_id": f"S1V211-{cond}-{ep+1:02d}",
                    "condition": cond,
                    "ground_truth_change": is_change,
                    "expected_codes": ";".join(sorted(expected_codes)),
                    "detected_codes": ";".join(found),
                    "missing_expected_codes": ";".join(missing),
                    "unexpected_extra_codes": ";".join(unexpected),
                    "binary_detected": detected_any,
                    "all_expected_present": all_expected_present,
                    "strict_exact_category_match": strict_exact,
                    "schema_error_flagged": sch_err,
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
    df.to_csv(metrics_dir / "stage1_v2_1_1_change_events.csv", index=False)
    csum = df.groupby("condition", as_index=False).agg(
        episodes=("episode_id", "count"),
        required_present_rate=("all_expected_present", "mean"),
        strict_exact_rate=("strict_exact_category_match", "mean"),
        any_unexpected_extra_count=("unexpected_extra_codes", lambda s: int((s.str.len() > 0).sum())),
        median_latency_ms=("latency_ms", "median"),
    )
    csum.to_csv(metrics_dir / "stage1_v2_1_1_condition_summary.csv", index=False)

    bp = safe_div(bin_tp, bin_tp + bin_fp)
    br = safe_div(bin_tp, bin_tp + bin_fn)
    bf1 = safe_div(2 * bp * br, bp + br) if (bp is not None and br is not None) else None
    n_tot = len(df)
    summary = {
        "run_id": run_id,
        "physical_graph_immutable_verified": True,
        "physical_graph_sha256": base_phys_hash,
        "physical_assets": int(len(inv_base)),
        "physical_edges": int(len(edges_base)),
        "verified_tag_mappings": int((tags_base["mapping_confidence"] == "VERIFIED_EXACT_NAME").sum()),
        "conditions_count": len(conditions),
        "total_episodes": n_tot,
        "binary_tp": bin_tp, "binary_fp": bin_fp, "binary_fn": bin_fn, "binary_tn": bin_tn,
        "binary_precision": bp, "binary_recall": br, "binary_f1": bf1,
        "required_codes_present_count": req_ok_count,
        "required_codes_present_rate": round(req_ok_count / n_tot, 4),
        "strict_exact_category_match_count": strict_exact_count,
        "strict_exact_category_match_rate": round(strict_exact_count / n_tot, 4),
        "unexpected_extra_episodes": int((df["unexpected_extra_codes"].str.len() > 0).sum()),
        "median_latency_ms": round(float(df["latency_ms"].median()), 3),
        "p95_latency_ms": round(float(np.percentile(df["latency_ms"], 95)), 3),
    }
    (metrics_dir / "stage1_v2_1_1_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(
        f"Stage 1 V2.1.1 complete: binary F1={bf1:.3f}, req_present={summary['required_codes_present_rate']:.3f}, "
        f"STRICT exact={summary['strict_exact_category_match_rate']:.3f} (unexpected_extra_ep={summary['unexpected_extra_episodes']})"
    )
    return summary
