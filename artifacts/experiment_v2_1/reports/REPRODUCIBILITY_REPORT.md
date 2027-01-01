# Reproducibility Report (RUN-V21-20270101T141714)

- **Source commit SHA:** `f31764e9d6f9096dd5f8bbb34e828c9344454068`
- **Branch:** `experiment-v2-sil-validation`
- **Source working tree clean before run:** `True`
- **Config SHA-256:** `f33120fad1381118bd458e7e73ce79901d67c0eb7a33030351f457c201a2d4fd`
- **Model bundle SHA-256:** `13f4183b899703566cc0eca26c8a48bdf77eeada30d1fd446d1373f2c817cc4f`
- **OPA binary SHA-256:** `1e437b6baad831479e3a87a269095cfd2886c1e0c2fe50b017137e25beee650e`

## Exact Commands (Windows PowerShell)

```powershell
Set-Location D:\DigitalTwinResearch
.\.venv\Scripts\python.exe -m pytest tests/unit tests/policy -v
.\tools\opa.exe test policies -v
.\.venv\Scripts\python.exe -m dtsec.cli run-all --config configs/experiment_v2_1.yaml
```
