# Trustworthy Industrial Digital Twins — Research Prototype (`dtsec`)

Offline, CPU-first, software-in-the-loop (SIL) implementation of the five-stage lifecycle architecture from *Trustworthy Industrial Digital Twins: A Lifecycle Architecture for Machine-Learning Detection and Policy-Governed Agentic Response*.

> **Claim boundary:** This is an offline software-in-the-loop research prototype using the public BATADAL C-Town benchmark and synthetic software fixtures. It does **not** connect to any PLC/SCADA device, does **not** provide hardware-in-the-loop (HIL) or physical safety certification, and uses **deterministic scripted read-only Python agents** (not live LLMs). SHA-256 snapshot digests provide integrity checking against a separately retained digest—not tamper-proof storage or cryptographic attestation.

## Environment Setup (Windows PowerShell)

```powershell
# Recommended: official 64-bit Python 3.11 (CPython)
.\scripts\setup.ps1

# Activate virtual environment
.\.venv\Scripts\Activate.ps1

# Verify CLI & smoke test
python -m dtsec.cli --help
pytest tests/unit/test_smoke.py
```

### Open Policy Agent (OPA)
Place `opa.exe` in `tools\opa.exe` (excluded from Git) or add it to `PATH`, or set `$env:OPA_BIN`:
```powershell
Invoke-WebRequest -Uri "https://openpolicyagent.org/downloads/latest/opa_windows_amd64.exe" -OutFile "tools\opa.exe" -UseBasicParsing
.\tools\opa.exe version
```

## CLI Commands

```powershell
python -m dtsec.cli --help
python -m dtsec.cli validate-data
python -m dtsec.cli inspect-network
python -m dtsec.cli train-detectors --config configs/experiment.yaml
python -m dtsec.cli evaluate-detectors --config configs/experiment.yaml --split test
python -m dtsec.cli run-policy-tests
python -m dtsec.cli run-scenarios --all
python -m dtsec.cli run-all --config configs/experiment.yaml
```

## Official Data Sources (BATADAL)
All raw data are downloaded unchanged into `data/raw/` (gitignored) from:
- https://www.batadal.net/data.html
  - `https://www.batadal.net/data/BATADAL_dataset03.csv` (Training Dataset 1, normal-only)
  - `https://www.batadal.net/data/BATADAL_dataset04.csv` (Training Dataset 2, partially labelled)
  - `https://www.batadal.net/data/BATADAL_test_dataset.zip` (Held-out test dataset)
  - `https://www.batadal.net/data/CTOWN.INP` (C-Town EPANET model)
  - `https://www.batadal.net/images/Attacks_TrainingDataset2.png`
  - `https://www.batadal.net/images/Attacks_TestDataset.png`

## Citation
Taormina, R., Galelli, S., Tippenhauer, N. O., Salomons, E., Ostfeld, A., Eliades, D. G., et al. (2018). Battle of the Attack Detection Algorithms: Disclosing Cyber Attacks on Water Distribution Networks. *Journal of Water Resources Planning and Management*, 144(8), 04018048. DOI: `10.1061/(ASCE)WR.1943-5452.0000969` (verify full author list on the official BATADAL page).

## Known Limitations
See `reports/experiment_report.md` (generated at Gate G7) for verified environment versions, hashes, experimental denominators, and unresolved limitations.
