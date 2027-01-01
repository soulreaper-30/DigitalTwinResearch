"""Stage 1: C-Town EPANET asset/topology discovery and evidence-based SCADA tag mapping."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
import pandas as pd

from dtsec.config import load_experiment_config, resolve_path
from dtsec.data.audit import infer_batadal_unit, load_batadal_csv
from dtsec.logging_utils import sha256_bytes, sha256_file, utc_now_iso


def compute_graph_hash(assets_df: pd.DataFrame, edges_df: pd.DataFrame) -> str:
    """Deterministic SHA-256 digest of the canonical asset inventory and edge table."""
    a_sorted = assets_df.sort_values("asset_id").reset_index(drop=True)
    e_sorted = edges_df.sort_values(["source_asset_id", "target_asset_id", "link_id"]).reset_index(drop=True)
    payload = (
        a_sorted.to_csv(index=False) + "\n---\n" + e_sorted.to_csv(index=False)
    ).encode("utf-8")
    return sha256_bytes(payload)


def map_scada_columns_to_ctown(
    scada_columns: list[str],
    asset_index: dict[str, str],
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Evidence-based exact match of BATADAL column names against C-Town INP component IDs.

    Unknown mappings remain strictly UNKNOWN — never guessed from similar-looking names.
    """
    rows: list[dict[str, Any]] = []
    unmapped: list[dict[str, Any]] = []

    prefix_to_type = {
        "L_": "tank_level",
        "F_": "link_flow",
        "S_": "link_status",
        "P_": "junction_pressure",
    }

    for col in scada_columns:
        if col in ("DATETIME", "DATETIME_PARSED", "ATT_FLAG"):
            continue
        unit = infer_batadal_unit(col)
        matched_asset = "UNKNOWN"
        variable = "UNKNOWN"
        source = "UNMAPPED"
        confidence = "UNKNOWN"

        for prefix, var_name in prefix_to_type.items():
            if col.startswith(prefix):
                candidate = col[len(prefix):]
                variable = var_name
                if candidate in asset_index:
                    matched_asset = f"{asset_index[candidate]}:{candidate}"
                    source = "exact_prefix_match_against_CTOWN.INP"
                    confidence = "VERIFIED_EXACT_NAME"
                break

        row = {
            "source_column": col,
            "asset_id": matched_asset,
            "variable": variable,
            "unit": unit,
            "mapping_source": source,
            "mapping_confidence": confidence,
        }
        rows.append(row)
        if matched_asset == "UNKNOWN":
            unmapped.append(row)

    return pd.DataFrame(rows), pd.DataFrame(unmapped)


def probe_simulators(inp_path: Path) -> dict[str, Any]:
    """Check whether EPANET and WNTRSimulator engines run on the provided INP model."""
    import wntr

    info: dict[str, Any] = {
        "wntr_version": getattr(wntr, "__version__", "unknown"),
        "epanet_available": False,
        "epanet_error": None,
        "epanet_sample_rows": 0,
        "wntr_sim_available": False,
        "wntr_sim_error": None,
        "wntr_sim_sample_rows": 0,
        "preferred_engine": "NONE",
    }

    try:
        wn_ep = wntr.network.WaterNetworkModel(str(inp_path))
        wn_ep.options.time.duration = 24 * 3600  # 24h baseline sanity simulation
        sim = wntr.sim.EpanetSimulator(wn_ep)
        res = sim.run_sim()
        info["epanet_available"] = True
        info["epanet_sample_rows"] = int(len(res.node["pressure"]))
        info["preferred_engine"] = "EpanetSimulator"
    except Exception as exc:  # noqa: BLE001
        info["epanet_error"] = f"{type(exc).__name__}: {exc}"

    if not info["epanet_available"]:
        try:
            wn_ws = wntr.network.WaterNetworkModel(str(inp_path))
            wn_ws.options.time.duration = 24 * 3600
            sim = wntr.sim.WNTRSimulator(wn_ws)
            res = sim.run_sim()
            info["wntr_sim_available"] = True
            info["wntr_sim_sample_rows"] = int(len(res.node["pressure"]))
            info["preferred_engine"] = "WNTRSimulator"
        except Exception as exc:  # noqa: BLE001
            info["wntr_sim_error"] = f"{type(exc).__name__}: {exc}"
    else:
        # Also record WNTRSimulator availability without blocking on long runtime
        info["wntr_sim_available"] = "not_run_epanet_preferred"

    return info


def build_stage1_artifacts(
    config_path: str | Path = "configs/experiment.yaml",
    extra_config_note: str | None = None,
) -> dict[str, Any]:
    """Parse CTOWN.INP with WNTR, export inventory/graph/mapping/report, and return summary."""
    import wntr

    cfg = load_experiment_config(config_path)
    raw_dir = resolve_path(cfg, cfg["paths"]["data_raw"])
    meta_dir = resolve_path(cfg, cfg["paths"]["data_metadata"])
    fig_dir = resolve_path(cfg, cfg["paths"]["artifacts_figures"])
    reports_dir = resolve_path(cfg, cfg["paths"]["artifacts_reports"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    for d in (meta_dir, fig_dir, reports_dir, metrics_dir):
        d.mkdir(parents=True, exist_ok=True)

    inp_path = raw_dir / cfg["dataset"]["files"]["inp_model"]
    if not inp_path.is_file():
        raise FileNotFoundError(f"Missing {inp_path}. Run validate-data --download first.")

    wn = wntr.network.WaterNetworkModel(str(inp_path))
    inp_sha256 = sha256_file(inp_path)

    # Extract node assets
    asset_rows: list[dict[str, Any]] = []
    asset_index: dict[str, str] = {}

    for name in sorted(wn.reservoir_name_list):
        node = wn.get_node(name)
        asset_id = f"reservoir:{name}"
        asset_index[name] = "reservoir"
        asset_rows.append(
            {
                "asset_id": asset_id,
                "asset_type": "reservoir",
                "source_model_name": name,
                "elevation_or_head_m": float(getattr(node, "base_head", 0.0)),
                "coord_x": float(node.coordinates[0]) if node.coordinates else None,
                "coord_y": float(node.coordinates[1]) if node.coordinates else None,
                "criticality": "high",
            }
        )

    for name in sorted(wn.tank_name_list):
        node = wn.get_node(name)
        asset_id = f"tank:{name}"
        asset_index[name] = "tank"
        asset_rows.append(
            {
                "asset_id": asset_id,
                "asset_type": "tank",
                "source_model_name": name,
                "elevation_or_head_m": float(node.elevation),
                "coord_x": float(node.coordinates[0]) if node.coordinates else None,
                "coord_y": float(node.coordinates[1]) if node.coordinates else None,
                "criticality": "high",
            }
        )

    for name in sorted(wn.junction_name_list):
        node = wn.get_node(name)
        asset_id = f"junction:{name}"
        asset_index[name] = "junction"
        asset_rows.append(
            {
                "asset_id": asset_id,
                "asset_type": "junction",
                "source_model_name": name,
                "elevation_or_head_m": float(node.elevation),
                "coord_x": float(node.coordinates[0]) if node.coordinates else None,
                "coord_y": float(node.coordinates[1]) if node.coordinates else None,
                "criticality": "medium",
            }
        )

    # Extract link edges (pipes, pumps, valves)
    edge_rows: list[dict[str, Any]] = []
    graph = nx.MultiDiGraph()
    for r in asset_rows:
        graph.add_node(
            r["asset_id"],
            asset_type=r["asset_type"],
            source_model_name=r["source_model_name"],
            criticality=r["criticality"],
        )

    for link_type, name_list in (
        ("pipe", sorted(wn.pipe_name_list)),
        ("pump", sorted(wn.pump_name_list)),
        ("valve", sorted(wn.valve_name_list)),
    ):
        for name in name_list:
            link = wn.get_link(name)
            asset_index[name] = link_type
            src_id = f"{asset_index.get(link.start_node_name, 'node')}:{link.start_node_name}"
            dst_id = f"{asset_index.get(link.end_node_name, 'node')}:{link.end_node_name}"
            edge_rows.append(
                {
                    "link_id": f"{link_type}:{name}",
                    "link_type": link_type,
                    "source_model_name": name,
                    "source_asset_id": src_id,
                    "target_asset_id": dst_id,
                    "edge_domain": "physical_hydraulic",
                }
            )
            graph.add_edge(
                src_id,
                dst_id,
                key=f"{link_type}:{name}",
                link_type=link_type,
                source_model_name=name,
                edge_domain="physical_hydraulic",
            )
            if link_type in ("pump", "valve"):
                # Record controllable hydraulic assets in inventory as well
                asset_rows.append(
                    {
                        "asset_id": f"{link_type}:{name}",
                        "asset_type": link_type,
                        "source_model_name": name,
                        "elevation_or_head_m": None,
                        "coord_x": None,
                        "coord_y": None,
                        "criticality": "high",
                    }
                )

    assets_df = pd.DataFrame(asset_rows)
    edges_df = pd.DataFrame(edge_rows)
    if extra_config_note:
        assets_df["config_note"] = extra_config_note

    # Save physical inventory and graph
    inv_csv = meta_dir / "asset_inventory.csv"
    edges_csv = meta_dir / "network_edges.csv"
    graphml_path = meta_dir / "asset_graph.graphml"
    assets_df.to_csv(inv_csv, index=False)
    edges_df.to_csv(edges_csv, index=False)
    # Write GraphML using stringified attributes for compatibility
    g_export = nx.MultiDiGraph()
    for n, attrs in graph.nodes(data=True):
        g_export.add_node(n, **{k: str(v) for k, v in attrs.items()})
    for u, v, k, attrs in graph.edges(keys=True, data=True):
        g_export.add_edge(u, v, key=k, **{ak: str(av) for ak, av in attrs.items()})
    nx.write_graphml(g_export, str(graphml_path))

    graph_hash = compute_graph_hash(assets_df, edges_df)

    # Separate cyber/trust-boundary attack-path representation (NOT mixed with hydraulic edges)
    attack_paths = {
        "schema_version": "1.0.0",
        "note": "Conceptual cyber trust-boundary representation kept strictly separate from physical hydraulic edges.",
        "source": "configs/scenario_config.yaml + C-Town topology summary",
        "trust_boundaries": [
            {"id": "TB1", "from_zone": "field_sensors_plc", "to_zone": "scada_gateway_GW-01", "gate": "G1/G2"},
            {"id": "TB2", "from_zone": "scada_gateway_GW-01", "to_zone": "digital_twin_historian", "gate": "G3"},
            {"id": "TB3", "from_zone": "digital_twin_historian", "to_zone": "readonly_agent_sandbox", "gate": "G4"},
            {"id": "TB4", "from_zone": "readonly_agent_sandbox", "to_zone": "external_opa_gate_and_virtual_actuator", "gate": "G5"},
        ],
        "example_paths": [
            {
                "id": "AP-CTOWN-01",
                "entry": "spoofed_tank_level_telemetry",
                "steps": ["TB1", "TB2", "TB3", "TB4"],
                "interception": "Stage 2 anomaly detection + Stage 3 read-only triage + Stage 4 external OPA gate",
            }
        ],
    }
    (meta_dir / "attack_path_graph.json").write_text(
        json.dumps(attack_paths, indent=2), encoding="utf-8"
    )

    # SCADA tag mapping against Training Dataset 1 headers
    train1_path = raw_dir / cfg["dataset"]["files"]["train1"]
    mapping_df = pd.DataFrame()
    unmapped_df = pd.DataFrame()
    if train1_path.is_file():
        df1 = load_batadal_csv(train1_path)
        mapping_df, unmapped_df = map_scada_columns_to_ctown(list(df1.columns), asset_index)
        mapping_df.to_csv(meta_dir / "tag_mapping.csv", index=False)
        unmapped_df.to_csv(meta_dir / "unmapped_tags.csv", index=False)

    # Render readable topology plot
    fig, ax = plt.subplots(figsize=(9, 7))
    pos = {}
    for _, row in assets_df.iterrows():
        if pd.notna(row["coord_x"]) and pd.notna(row["coord_y"]):
            pos[row["asset_id"]] = (float(row["coord_x"]), float(row["coord_y"]))
    if len(pos) < len(graph.nodes):
        pos = nx.spring_layout(graph, seed=42)

    for _, row in edges_df.iterrows():
        u, v = row["source_asset_id"], row["target_asset_id"]
        if u in pos and v in pos:
            color = "#2b6cb0" if row["link_type"] == "pipe" else ("#c53030" if row["link_type"] == "pump" else "#d69e2e")
            lw = 0.8 if row["link_type"] == "pipe" else 2.2
            ax.plot([pos[u][0], pos[v][0]], [pos[u][1], pos[v][1]], color=color, linewidth=lw, alpha=0.8)

    # Add line legend handles for pipes, pumps, valves
    ax.plot([], [], color="#2b6cb0", linewidth=1.2, label=f"Pipes ({len(wn.pipe_name_list)})")
    ax.plot([], [], color="#c53030", linewidth=2.2, label=f"Pumps ({len(wn.pump_name_list)})")
    ax.plot([], [], color="#d69e2e", linewidth=2.2, label=f"Valves ({len(wn.valve_name_list)})")

    for atype, color, size, label in (
        ("junction", "#4a5568", 12, f"Junctions ({len(wn.junction_name_list)})"),
        ("tank", "#2f855a", 95, f"Tanks ({len(wn.tank_name_list)})"),
        ("reservoir", "#1a365d", 110, f"Reservoirs ({len(wn.reservoir_name_list)})"),
    ):
        sub = assets_df[assets_df["asset_type"] == atype]
        xs = [pos[aid][0] for aid in sub["asset_id"] if aid in pos]
        ys = [pos[aid][1] for aid in sub["asset_id"] if aid in pos]
        ax.scatter(xs, ys, c=color, s=size, label=label, zorder=4, edgecolors="white", linewidths=0.4)
        if atype in ("tank", "reservoir"):
            for _, r in sub.iterrows():
                aid = r["asset_id"]
                if aid in pos:
                    ax.annotate(r["source_model_name"], pos[aid], fontsize=7, xytext=(4, 4), textcoords="offset points")

    ax.set_title("C-Town Water Distribution Network Topology (WNTR / CTOWN.INP)")
    ax.set_xlabel("Model X Coordinate")
    ax.set_ylabel("Model Y Coordinate")
    ax.legend(loc="best", frameon=True)
    ax.grid(True, linestyle="--", alpha=0.3)
    fig.tight_layout()
    topo_png = fig_dir / "ctown_topology.png"
    fig.savefig(topo_png, dpi=180)
    plt.close(fig)

    # Probe hydraulic simulators
    sim_info = probe_simulators(inp_path)

    version_record = {
        "generated_at_utc": utc_now_iso(),
        "inp_file": str(inp_path),
        "inp_sha256": inp_sha256,
        "graph_sha256": graph_hash,
        "counts": {
            "reservoirs": len(wn.reservoir_name_list),
            "tanks": len(wn.tank_name_list),
            "junctions": len(wn.junction_name_list),
            "pipes": len(wn.pipe_name_list),
            "pumps": len(wn.pump_name_list),
            "valves": len(wn.valve_name_list),
            "inventory_rows": int(len(assets_df)),
            "edge_rows": int(len(edges_df)),
        },
        "simulator_probe": sim_info,
        "tag_mapping": {
            "total_scada_columns": int(len(mapping_df)),
            "verified_exact_matches": int(len(mapping_df) - len(unmapped_df)),
            "unknown_unmapped": int(len(unmapped_df)),
        },
    }
    (meta_dir / "asset_graph_version.json").write_text(
        json.dumps(version_record, indent=2), encoding="utf-8"
    )

    # Write twin_mapping_report.md
    lines = [
        "# Digital-Twin Reference Model & Stage 1 Mapping Report",
        "",
        f"- **Generated (UTC):** {version_record['generated_at_utc']}",
        f"- **INP model:** `{inp_path}` (SHA-256: `{inp_sha256}`)",
        f"- **Asset graph SHA-256:** `{graph_hash}`",
        f"- **WNTR version:** `{sim_info['wntr_version']}`",
        f"- **Hydraulic engine probe:** preferred=`{sim_info['preferred_engine']}` "
        f"(EPANET available={sim_info['epanet_available']}, sample_rows={sim_info['epanet_sample_rows']})",
        "",
        "## C-Town Component Counts (reconciled with WNTR)",
        "",
        "| Component | Count |",
        "|---|---:|",
        f"| Reservoirs | {len(wn.reservoir_name_list)} |",
        f"| Tanks | {len(wn.tank_name_list)} |",
        f"| Junctions | {len(wn.junction_name_list)} |",
        f"| Pipes | {len(wn.pipe_name_list)} |",
        f"| Pumps | {len(wn.pump_name_list)} |",
        f"| Valves | {len(wn.valve_name_list)} |",
        f"| Total physical edges | {len(edges_df)} |",
        "",
        "## SCADA-to-C-Town Tag Mapping Audit",
        "",
        f"- **Total SCADA columns evaluated:** {version_record['tag_mapping']['total_scada_columns']}",
        f"- **Verified exact-name matches:** {version_record['tag_mapping']['verified_exact_matches']}",
        f"- **UNKNOWN / unmapped tags:** {version_record['tag_mapping']['unknown_unmapped']} (saved in `data/metadata/unmapped_tags.csv`)",
        "",
        "> **Mapping discipline:** No mapping was guessed from similar-looking names. Only exact ID matches against `CTOWN.INP` component lists are marked `VERIFIED_EXACT_NAME`.",
        "",
        "## Hydraulic Residual Calibration Decision",
        "",
        "For this software-in-the-loop prototype, `CTOWN.INP` is loaded with WNTR for Stage 1 topology/context and baseline engine verification. "
        "Unless full hydraulic time-step, control-rule, initial-level, and demand calibration against normal BATADAL telemetry passes the documented residual gate, "
        "**physics-informed residual detection (M3) remains DISABLED**, and a clearly named **statistical temporal prediction residual** (`lag1_ridge_residual`) "
        "is evaluated as the third comparative method instead. Never describe this statistical residual as a physics-informed digital-twin residual.",
        "",
    ]
    if not mapping_df.empty:
        lines.extend(
            [
                "| SCADA Column | Mapped Asset | Variable | Unit | Confidence |",
                "|---|---|---|---|---|",
            ]
        )
        for _, r in mapping_df.iterrows():
            lines.append(
                f"| `{r['source_column']}` | `{r['asset_id']}` | `{r['variable']}` | {r['unit']} | `{r['mapping_confidence']}` |"
            )
    report_path = reports_dir / "twin_mapping_report.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print(
        f"Stage 1 complete: assets={len(assets_df)}, edges={len(edges_df)}, "
        f"mapped={version_record['tag_mapping']['verified_exact_matches']}/{version_record['tag_mapping']['total_scada_columns']}, "
        f"engine={sim_info['preferred_engine']}"
    )
    return version_record
