"""Dataset loading and schema/integrity audit (no silent cleaning)."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

import pandas as pd

from dtsec.config import load_experiment_config, resolve_path
from dtsec.logging_utils import sha256_file, utc_now_iso


def infer_batadal_unit(col: str) -> str:
    """Return documented BATADAL units from https://www.batadal.net/data.html (or UNKNOWN)."""
    if col == "DATETIME":
        return "timestamp (hourly)"
    if col == "ATT_FLAG":
        return "binary_label (partial/approx in train2)"
    if col.startswith("L_"):
        return "m (water level)"
    if col.startswith("F_"):
        return "L/s (flow rate)"
    if col.startswith("P_"):
        return "m (pressure head)"
    if col.startswith("S_"):
        return "status (0=closed/off, 1=open/on)"
    return "UNKNOWN"


def load_batadal_csv(path: Path) -> pd.DataFrame:
    """Load a BATADAL CSV, stripping whitespace from column headers only."""
    df = pd.read_csv(path)
    df.columns = [str(c).strip() for c in df.columns]
    if "DATETIME" in df.columns:
        raw_dt = df["DATETIME"].astype(str).str.strip()
        # BATADAL format is typically 'DD/MM/YY HH' (e.g. '06/01/14 00')
        parsed = pd.to_datetime(raw_dt, format="%d/%m/%y %H", errors="coerce")
        if parsed.isna().sum() > len(df) * 0.5:
            parsed = pd.to_datetime(raw_dt, dayfirst=True, errors="coerce")
        df["DATETIME_PARSED"] = parsed
    return df


def resolve_test_csv_path(cfg: dict[str, Any]) -> Path:
    """Locate the extracted held-out test CSV without modifying data/raw/."""
    extracted_dir = resolve_path(cfg, cfg["paths"]["data_processed"]) / "extracted_test"
    if extracted_dir.is_dir():
        csvs = sorted(extracted_dir.glob("*.csv"))
        if csvs:
            return csvs[0]
    raw_dir = resolve_path(cfg, cfg["paths"]["data_raw"])
    zip_path = raw_dir / cfg["dataset"]["files"]["test_zip"]
    if zip_path.is_file() and zipfile.is_zipfile(zip_path):
        extracted_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zip_path, "r") as zf:
            csv_members = [m for m in zf.namelist() if m.lower().endswith(".csv")]
            if not csv_members:
                raise FileNotFoundError(f"No CSV found inside {zip_path}")
            target = extracted_dir / Path(csv_members[0]).name
            target.write_bytes(zf.read(csv_members[0]))
            return target
    raise FileNotFoundError(f"Held-out test CSV not found in {extracted_dir} or {zip_path}")


def audit_single_csv(path: Path, label_name: str) -> dict[str, Any]:
    """Compute non-destructive schema, timestamp, missingness, and range diagnostics."""
    df = load_batadal_csv(path)
    ts = df["DATETIME_PARSED"] if "DATETIME_PARSED" in df.columns else None
    raw_cols = [c for c in df.columns if c != "DATETIME_PARSED"]

    ts_summary: dict[str, Any] = {}
    if ts is not None:
        diffs = ts.diff().dropna()
        ts_summary = {
            "raw_format_sample": [str(v) for v in df["DATETIME"].head(3).tolist()],
            "parse_failures": int(ts.isna().sum()),
            "start": str(ts.min()),
            "end": str(ts.max()),
            "is_monotonic_increasing": bool(ts.is_monotonic_increasing),
            "duplicate_timestamps": int(ts.duplicated().sum()),
            "step_counts": {str(k): int(v) for k, v in diffs.value_counts().head(5).items()},
        }

    col_records: list[dict[str, Any]] = []
    for col in raw_cols:
        series = df[col]
        rec: dict[str, Any] = {
            "column": col,
            "dtype": str(series.dtype),
            "unit": infer_batadal_unit(col),
            "missing_count": int(series.isna().sum()),
            "n_unique": int(series.nunique(dropna=True)),
        }
        if pd.api.types.is_numeric_dtype(series):
            rec["min"] = float(series.min()) if not series.isna().all() else None
            rec["max"] = float(series.max()) if not series.isna().all() else None
            rec["mean"] = float(series.mean()) if not series.isna().all() else None
            rec["std"] = float(series.std()) if not series.isna().all() else None
        col_records.append(rec)

    label_summary: dict[str, Any] | None = None
    if "ATT_FLAG" in df.columns:
        vc = df["ATT_FLAG"].value_counts(dropna=False).to_dict()
        label_summary = {str(k): int(v) for k, v in vc.items()}

    return {
        "dataset": label_name,
        "path": str(path),
        "sha256": sha256_file(path),
        "row_count": int(len(df)),
        "column_count": int(len(raw_cols)),
        "timestamp_audit": ts_summary,
        "label_distribution": label_summary,
        "total_missing_cells": int(df[raw_cols].isna().sum().sum()),
        "columns": col_records,
    }


def run_dataset_audit(config_path: str | Path = "configs/experiment.yaml") -> dict[str, Any]:
    """Audit all downloaded BATADAL CSVs and emit artifacts/reports/data_schema_report.md."""
    cfg = load_experiment_config(config_path)
    raw_dir = resolve_path(cfg, cfg["paths"]["data_raw"])
    meta_dir = resolve_path(cfg, cfg["paths"]["data_metadata"])
    reports_dir = resolve_path(cfg, cfg["paths"]["artifacts_reports"])
    meta_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    train1 = raw_dir / cfg["dataset"]["files"]["train1"]
    train2 = raw_dir / cfg["dataset"]["files"]["train2"]
    audits: list[dict[str, Any]] = []

    if train1.is_file():
        audits.append(audit_single_csv(train1, "Training Dataset 1 (BATADAL_dataset03.csv)"))
    else:
        raise FileNotFoundError(f"Missing {train1}. Run validate-data --download first.")

    if train2.is_file():
        audits.append(audit_single_csv(train2, "Training Dataset 2 (BATADAL_dataset04.csv)"))

    try:
        test_csv = resolve_test_csv_path(cfg)
        audits.append(audit_single_csv(test_csv, "Held-out Test Dataset (extracted)"))
    except FileNotFoundError as exc:
        print(f"Warning: {exc}")

    # Verify manifest exists
    manifest_path = meta_dir / "dataset_manifest.json"
    audit_json_path = meta_dir / "data_schema_audit.json"
    audit_payload = {
        "generated_at_utc": utc_now_iso(),
        "manifest_present": manifest_path.is_file(),
        "datasets": audits,
    }
    audit_json_path.write_text(json.dumps(audit_payload, indent=2), encoding="utf-8")

    # Render Markdown report
    lines = [
        "# BATADAL Dataset Schema & Integrity Audit Report",
        "",
        f"- **Generated (UTC):** {audit_payload['generated_at_utc']}",
        f"- **Official source:** https://www.batadal.net/data.html",
        f"- **Manifest present:** `{audit_payload['manifest_present']}`",
        "- **Cleaning policy:** No rows dropped, interpolated, or silently modified during audit.",
        "- **Label warning:** `BATADAL_dataset04.csv` contains partial/approximate labels (including `-999` for unlabelled rows if present). The held-out test CSV contains no row-by-row ground-truth labels; evaluation uses the official attack schedule image (`Attacks_TestDataset.png`) kept strictly outside training and tuning.",
        "",
    ]

    for a in audits:
        ts = a["timestamp_audit"]
        lines.extend(
            [
                f"## {a['dataset']}",
                f"- **File:** `{a['path']}`",
                f"- **SHA-256:** `{a['sha256']}`",
                f"- **Rows:** {a['row_count']} | **Columns:** {a['column_count']} | **Total missing cells:** {a['total_missing_cells']}",
                f"- **Time range:** `{ts.get('start')}` to `{ts.get('end')}` (sample raw: `{ts.get('raw_format_sample')}`)",
                f"- **Parse failures:** {ts.get('parse_failures')} | **Monotonic increasing:** {ts.get('is_monotonic_increasing')} | **Duplicate timestamps:** {ts.get('duplicate_timestamps')}",
                f"- **Dominant time steps:** `{ts.get('step_counts')}`",
            ]
        )
        if a["label_distribution"] is not None:
            lines.append(f"- **ATT_FLAG value counts:** `{a['label_distribution']}`")
        lines.extend(
            [
                "",
                "| Column | Dtype | Documented Unit | Missing | Unique | Min | Max |",
                "|---|---|---|---:|---:|---:|---:|",
            ]
        )
        for c in a["columns"]:
            cmin = f"{c['min']:.4g}" if c.get("min") is not None else "—"
            cmax = f"{c['max']:.4g}" if c.get("max") is not None else "—"
            lines.append(
                f"| `{c['column']}` | `{c['dtype']}` | {c['unit']} | {c['missing_count']} | {c['n_unique']} | {cmin} | {cmax} |"
            )
        lines.append("")

    report_path = reports_dir / "data_schema_report.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote schema audit report: {report_path}")
    return audit_payload
