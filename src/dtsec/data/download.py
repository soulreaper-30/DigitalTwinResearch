"""Downloader for official BATADAL benchmark files only."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

import requests

from dtsec.config import load_experiment_config, resolve_path
from dtsec.logging_utils import sha256_file, utc_now_iso

OFFICIAL_BATADAL_FILES: dict[str, dict[str, str]] = {
    "BATADAL_dataset03.csv": {
        "url": "https://www.batadal.net/data/BATADAL_dataset03.csv",
        "role": "Training Dataset 1 (primary normal-only training source)",
    },
    "BATADAL_dataset04.csv": {
        "url": "https://www.batadal.net/data/BATADAL_dataset04.csv",
        "role": "Training Dataset 2 (partially labelled dev/validation source)",
    },
    "BATADAL_test_dataset.zip": {
        "url": "https://www.batadal.net/data/BATADAL_test_dataset.zip",
        "role": "Final held-out test dataset ZIP (do not train or tune on it)",
    },
    "CTOWN.INP": {
        "url": "https://www.batadal.net/data/CTOWN.INP",
        "role": "Official C-Town EPANET network model",
    },
    "Attacks_TrainingDataset2.png": {
        "url": "https://www.batadal.net/images/Attacks_TrainingDataset2.png",
        "role": "Official Training Dataset 2 attack schedule image",
    },
    "Attacks_TestDataset.png": {
        "url": "https://www.batadal.net/images/Attacks_TestDataset.png",
        "role": "Official test dataset attack schedule image",
    },
}

CITATION_NOTE = (
    "Taormina, R., et al. (2018). Journal of Water Resources Planning and Management, "
    "144(8). DOI: 10.1061/(ASCE)WR.1943-5452.0000969. Verify full author list at "
    "https://www.batadal.net/data.html."
)


def download_batadal_files(
    config_path: str | Path = "configs/experiment.yaml",
    timeout: int = 60,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Download official BATADAL files into data/raw/ and write dataset_manifest.json.

    Never overwrites existing raw files unless overwrite=True. Never substitutes a mirror.
    """
    cfg = load_experiment_config(config_path)
    raw_dir = resolve_path(cfg, cfg["paths"]["data_raw"])
    meta_dir = resolve_path(cfg, cfg["paths"]["data_metadata"])
    raw_dir.mkdir(parents=True, exist_ok=True)
    meta_dir.mkdir(parents=True, exist_ok=True)

    results: dict[str, Any] = {
        "schema_version": "1.0.0",
        "official_source_page": "https://www.batadal.net/data.html",
        "licence_and_citation_note": CITATION_NOTE,
        "generated_at_utc": utc_now_iso(),
        "files": [],
        "failures": [],
    }

    session = requests.Session()
    session.headers.update({"User-Agent": "dtsec-research-prototype/0.1"})

    for filename, meta in OFFICIAL_BATADAL_FILES.items():
        url = meta["url"]
        dest = raw_dir / filename
        if dest.is_file() and not overwrite:
            status = "already_present_preserved"
            downloaded_at = None
        else:
            try:
                resp = session.get(url, timeout=timeout, stream=True)
                resp.raise_for_status()
                with dest.open("wb") as handle:
                    for chunk in resp.iter_content(chunk_size=65536):
                        if chunk:
                            handle.write(chunk)
                status = "downloaded"
                downloaded_at = utc_now_iso()
            except Exception as exc:  # noqa: BLE001
                msg = (
                    f"FAILED to download {filename} from {url}: {exc}. "
                    f"Manual download required: open {url} and save unchanged to {dest}"
                )
                print(msg)
                results["failures"].append({"file_name": filename, "url": url, "error": str(exc)})
                continue

        entry: dict[str, Any] = {
            "file_name": filename,
            "local_path": str(dest),
            "source_url": url,
            "role": meta["role"],
            "status": status,
            "download_timestamp_utc": downloaded_at,
            "size_bytes": dest.stat().st_size,
            "sha256": sha256_file(dest),
        }

        if filename.lower().endswith(".zip") and zipfile.is_zipfile(dest):
            with zipfile.ZipFile(dest, "r") as zf:
                entry["zip_members"] = [
                    {"name": info.filename, "size_bytes": info.file_size} for info in zf.infolist()
                ]
                # Extract read-only copies into data/processed/extracted_test/ keeping raw zip untouched
                extract_dir = resolve_path(cfg, cfg["paths"]["data_processed"]) / "extracted_test"
                extract_dir.mkdir(parents=True, exist_ok=True)
                for member in zf.namelist():
                    out_file = extract_dir / Path(member).name
                    if not out_file.is_file() or overwrite:
                        out_file.write_bytes(zf.read(member))
                entry["extracted_dir"] = str(extract_dir)

        results["files"].append(entry)

    manifest_path = meta_dir / "dataset_manifest.json"
    manifest_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Wrote dataset manifest: {manifest_path}")
    return results
