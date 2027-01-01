# Final Handover — Experiment V2.1.1

- **Authoritative Run ID:** `RUN-V211-20270101T144338`
- **Branch:** `experiment-v2-sil-validation` (protected `main` untouched)
- **Source Commit SHA:** `9fe92e6c4ad7f8f010fb9105bae9626870f25e7c`
- **Artifact Commit SHA:** recorded in final delivery commit after audit
- **Acceptance Summary (`V21-01`..`V21-28`):** PASS=`27`, PARTIAL=`1`, FAIL=`0`, TOTAL=`28`
- **Key Improvements:** OPA-native SHA-256 canonical digest recomputation (`20/20`), cross-envelope bundle provenance (`16/16`), integrated S4→S5 Tier 4 virtual recovery (`21/21`, zero mutation on denied), fair 100-rep full Config D latency benchmark (CLI med=`228.937 ms`, Resident HTTP med=`117.837 ms`), real OS subprocess crash/restart durability (`4/4`), durable SQLite hash-chained audit + signed checkpoint (`11/11`), Stage 1 binary vs strict exact category metrics (binary F1=`1.000`, strict exact=`91.7%`), honest centralized acceptance evaluator.
- **All 9 Figures:** `artifacts/experiment_v2_1_1/figures/fig1_architecture..fig9_stage5_recovery.{svg,pdf,png}`
- **Reports:** All 10 documents + this handover under `artifacts/experiment_v2_1_1/reports/`.
- **Limitations:** See `SCIENTIFIC_LIMITATIONS_V2_1_1.md`.
- **Reproduction:** `Set-Location D:\DigitalTwinResearch; .\.venv\Scripts\python.exe -m dtsec.cli run-all --config configs/experiment_v2_1_1.yaml`
