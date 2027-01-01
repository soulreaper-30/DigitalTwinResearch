# Reproducibility Report — V2.1.1 (RUN-V211-20270101T144338)

- **Source Commit SHA:** `9fe92e6c4ad7f8f010fb9105bae9626870f25e7c`
- **Branch:** `experiment-v2-sil-validation`
- **Source Tree Clean:** `True` | **Full Repo Clean:** `False`
- **Config SHA-256:** `652a13ea11106986b062a349e3665b09029541850699a926394b18337f901b82`
- **OPA Binary SHA-256:** `1e437b6baad831479e3a87a269095cfd2886c1e0c2fe50b017137e25beee650e` (`Version: 1.23.3`)
- **WNTR Version:** `1.5.0`
- **Model Bundle SHA-256:** `13f4183b899703566cc0eca26c8a48bdf77eeada30d1fd446d1373f2c817cc4f`
- **Source Data Hashes Verified vs Prior Manifest:** `True`

## Reproduction Commands (Windows PowerShell)

```powershell
Set-Location D:\DigitalTwinResearch
.\.venv\Scripts\python.exe -m pytest tests/unit tests/policy -v
.\tools\opa.exe test policies -v
.\.venv\Scripts\python.exe -m dtsec.cli run-all --config configs/experiment_v2_1_1.yaml
```
