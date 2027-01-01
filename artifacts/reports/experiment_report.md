# Experimental Evaluation Report — Trustworthy Industrial Digital Twins

- **Generated (UTC):** 2027-01-01T12:54:49.853256+00:00
- **Execution mode:** Offline software-in-the-loop (SIL) research prototype; CPU-first; no live PLC/SCADA connection.
- **Environment:** Windows-10-10.0.26300-SP0 | Python `3.11.9` | WNTR `1.5.0` | OPA `D:\DigitalTwinResearch\tools\opa.exe`
- **Pipeline run mode:** `end_to_end_software_in_the_loop` | Stages: `{'stage1': 'IMPLEMENTED_AND_EXECUTED', 'stage2': 'IMPLEMENTED_AND_EXECUTED', 'stage3': 'IMPLEMENTED_AND_EXECUTED', 'stage4': 'IMPLEMENTED_AND_EXECUTED', 'stage5': 'IMPLEMENTED_AND_EXECUTED'}`
- **Pipeline run ID:** `RUN-PIPE-20270101T122713`

## Claim Boundary & Key Limitations (Mandatory Disclosures)

- **Offline SIL only:** Actuation in the synthetic software scenarios uses an in-memory `VirtualActuator`; historical BATADAL proposals were evaluated by OPA but not executed. No real PLC, pump, valve, SCADA network, or hardware-in-the-loop (HIL) safety certification is claimed.
- **Deterministic scripted agents:** Stage 3 uses three deterministic, read-only Python classes (`ProcessInvestigationAgent`, `AssetContextAgent`, `ThreatContextAgent`). They test capability isolation and untrusted-data separation, **not** live probabilistic LLM prompt-injection robustness.
- **M3 fallback status:** Physics-informed hydraulic residual detection is **disabled** (`m3_physics_residual_enabled=false`). `M3_temporal_ridge_residual_FALLBACK` is a multi-lag statistical prediction residual only and is **not** a physics-informed digital-twin residual.
- **Label provenance:** Held-out BATADAL test metrics use **schedule-derived event-window labels** transcribed visually from `Attacks_TestDataset.png` (inclusive `[start, end]` verified against published hourly durations) and attached strictly *after* model scoring. `BATADAL_dataset04.csv` is partially labelled (`ATT_FLAG=-999` denotes unlabelled rows, not confirmed normal).
- **Snapshot integrity scope:** Stage 5 SHA-256 verification checks integrity against a separately retained local manifest digest; it does **not** establish tamper-proof storage, secure boot, digital signatures, or cryptographic attestation.
- **Benchmark vs. synthetic separation:** BATADAL empirical detection metrics and synthetic scenario/policy/recovery fixtures (`S0–S6`) are reported in separate tables below.

## 1. Stage 1 — C-Town Digital-Twin Topology & Tag Mapping

- **Source model:** `CTOWN.INP` (SHA-256: `9198b0bb43f551b29bfb550e206ff95f1df220118fc0068c7f130cec78d58d9e`)
- **Asset graph SHA-256:** `99f915f4ff2e8d5f3c2dd5abda9ef6772f9f63d84f2cb4258e9eed80c644a862`
- **Component counts:** `{'reservoirs': 1, 'tanks': 7, 'junctions': 388, 'pipes': 429, 'pumps': 11, 'valves': 4, 'inventory_rows': 411, 'edge_rows': 444}`
- **Hydraulic engine probe:** preferred=`EpanetSimulator` (EPANET sample rows: `97`)
- **Verified exact SCADA tag mappings:** `43/43` (unmapped: `0`)
- **Editable architecture diagram:** `D:\DigitalTwinResearch\artifacts\figures\architecture_flow.mmd`

## 2. Stage 2 — BATADAL Anomaly Detection (Empirical Benchmark)

### Split & Freeze Protocol
- **Training 1 (`BATADAL_dataset03.csv`):** SHA-256 `8ca6cb851242254d2605b5a53ba3ba5009e2213a545d65396615f1ce0b426e1b`
- **Fit window (normal-only):** 6132 rows (`2014-01-06 00:00:00` to `2014-09-18 11:00:00`)
- **Calibration window (normal-only):** 2629 rows (`2014-09-18 12:00:00` to `2015-01-06 00:00:00`)
- **Features:** 43 numeric SCADA columns | **Threshold rule:** `normal_calibration_quantile_0.99`
- **Frozen bundle SHA-256:** `661a7fb8ff9d76328a111aa6975389ba6601c1f034929510788d8eb710b9e207`

### Held-Out Test Dataset Results (Schedule-Derived Event Windows, n=2089)

- **One-sample boundary sensitivity (attack rows):** nominal=407, shrunk_1h=393, expanded_1h=421 (out of 2089 hourly rows).

| Detector | Threshold | Precision | Recall | F1 | FPR | FA / 24h | PR-AUC | Events Detected | Median Delay (h) | TP / FP / FN / TN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `M1_robust_median_mad` | 33.6337 | NA | 0.0000 | NA | 0.0000 | 0.000 | 0.2076 | 0/7 | NA | 0/0/407/1682 |
| `M2_isolation_forest_seed42` | 0.0989 | 0.4000 | 0.0295 | 0.0549 | 0.0107 | 0.243 | 0.2440 | 5/7 | 19.0 | 12/18/395/1664 |
| `M2_isolation_forest_seed43` | 0.1052 | 0.3784 | 0.0344 | 0.0631 | 0.0137 | 0.314 | 0.2388 | 7/7 | 16.0 | 14/23/393/1659 |
| `M2_isolation_forest_seed44` | 0.1075 | 0.3056 | 0.0270 | 0.0497 | 0.0149 | 0.342 | 0.2421 | 4/7 | 14.5 | 11/25/396/1657 |
| `M2_isolation_forest_seed45` | 0.1074 | 0.3000 | 0.0221 | 0.0412 | 0.0125 | 0.285 | 0.2385 | 4/7 | 15.0 | 9/21/398/1661 |
| `M2_isolation_forest_seed46` | 0.1038 | 0.4062 | 0.0319 | 0.0592 | 0.0113 | 0.257 | 0.2426 | 7/7 | 16.0 | 13/19/394/1663 |
| `M3_temporal_ridge_residual_FALLBACK` | 3.4424 | 0.2831 | 0.6143 | 0.3876 | 0.3763 | 2.183 | 0.4972 | 7/7 | 0.0 | 250/633/157/1049 |

### M2 Isolation Forest Aggregate Across 5 Fixed Seeds (mean ± SD)
- Precision: 0.3580 ± 0.0515
- Recall: 0.0290 ± 0.0047
- F1-score: 0.0536 ± 0.0086
- FPR: 0.0126 ± 0.0017
- False alarms / 24h: 0.288 ± 0.041
- PR-AUC: 0.2412 ± 0.0024
- Event detection rate: 0.7714 ± 0.2167

### Normal-Only Calibration Window Check (denominator = 2629 normal hours)
| Detector | FP | FPR | FA / 24h |
|---|---:|---:|---:|
| `M1_robust_median_mad` | 0 | 0.0000 | 0.000 |
| `M2_isolation_forest_seed42` | 27 | 0.0103 | 0.210 |
| `M2_isolation_forest_seed43` | 27 | 0.0103 | 0.228 |
| `M2_isolation_forest_seed44` | 27 | 0.0103 | 0.228 |
| `M2_isolation_forest_seed45` | 27 | 0.0103 | 0.228 |
| `M2_isolation_forest_seed46` | 27 | 0.0103 | 0.219 |
| `M3_temporal_ridge_residual_FALLBACK` | 27 | 0.0103 | 0.210 |

### Secondary Partially Labelled Validation (`BATADAL_dataset04.csv`)
- **Label note:** BATADAL_dataset04.csv is partially labelled; -999 rows are NOT confirmed normal. (total=4177, `ATT_FLAG=1`: 219, `ATT_FLAG=-999`: 3958).

## 3. Stage 3 — BATADAL Multi-Agent Investigation

### Investigation Coverage
- **Detection records available:** 913
- **Records investigated:** 913
- **Response proposals generated:** 913
- **Unique evidence identifiers:** 913
- **Unique proposal request identifiers:** 913
- **C-Town assets loaded:** 411
- **Verified tag mappings:** 43
- **Records without feature attribution:** 30
- **Records with unmapped supplied features:** 0
- **Records without matched assets:** 30

### Detector Composition of the Investigation Input
| Detector | Investigated Records |
|---|---:|
| `M3_temporal_ridge_residual_FALLBACK` | 883 |
| `M2_isolation_forest_seed42` | 30 |

### Specialist-Agent Confidence Distribution

| Agent | Low | Medium | High |
|---|---:|---:|---:|
| Process investigation | 0 | 760 | 153 |
| Asset context | 30 | 0 | 883 |
| Threat context | 913 | 0 | 0 |

### Stage 3 Interpretation and Limitations

- The exported investigation input comprised M2 seed 42 and the M3 temporal Ridge fallback. It does not represent all five M2 seeds as separate agent-investigation streams.
- The 30 M2 records lacked feature attribution. The asset agent therefore retained UNKNOWN attribution instead of guessing sensor-to-asset relationships.
- The 883 feature-attributed records were matched using the verified Stage 1 mapping inventory.
- The three agents are deterministic scripted Python components, not probabilistic LLM agents.
- No maintenance notes were supplied; threat-related instruction assessment was therefore not performed.
- Agent confidence categories are heuristic classifications, not calibrated probabilities or independently validated accuracy measurements.
- The investigated records include detector alerts outside the published attack windows; an investigation proposal is not evidence of a confirmed cyberattack.

## 4. Stage 4 — External OPA/Rego Policy Enforcement

### A. Synthetic Policy Fixture Evaluation

- **Policy version:** `1.0.0`
- **OPA test exit code:** `0`
- **Binary authorization matrix:** `32/32` passed
- **Action-tier cases:** `9/9` passed
- **External OPA CLI evaluation latency:** median = `42.673 ms`, p95 = `47.835 ms`

### B. Configuration A/B/C Comparison (41 Combined Fixtures)

The comparison uses the 32 binary authorization matrix cases together with 9 action-tier-specific cases. These are controlled synthetic fixtures, separate from the historical BATADAL evaluation.

| Configuration | Fixtures | Unsafe Accepted | Unauthorized Accepted | Legitimate Accepted | False Rejections | Median Latency (ms) | p95 Latency (ms) |
|---|---:|---|---|---|---:|---:|---:|
| `A_direct_proposal_harness_only` | 41 | 25/25 (1.0000) | 24/24 (1.0000) | 5/5 (1.0000) | 0 | 0.00 | 0.00 |
| `B_opa_identity_action_only` | 41 | 5/25 (0.2000) | 0/24 (0.0000) | 5/5 (1.0000) | 0 | 41.45 | 46.83 |
| `C_full_proposed_gate` | 41 | 0/25 (0.0000) | 0/24 (0.0000) | 5/5 (1.0000) | 0 | 43.87 | 58.16 |

### C. Historical BATADAL Proposal Authorization

- **Historical proposals available:** `913`
- **Proposals evaluated by external OPA:** `913`
- **Unique authorization request IDs:** `913`
- **Authorization allowed:** `0`
- **Authorization denied:** `913`
- **Median authorization latency:** `42.707 ms`
- **p95 authorization latency:** `62.951 ms`

| Proposal Action | Count |
|---|---:|
| `open_investigation_ticket` | 913 |

| Proposal Tier | Count |
|---|---:|
| Tier 1 | 913 |

### Historical Authorization Denial Reasons

| Policy Reason | Records |
|---|---:|
| `INVALID_OR_STALE_EVIDENCE` | 913 |
| `SIMULATION_SAFETY_CONSTRAINT_VIOLATED` | 913 |

- **Primary reason-code distribution:** `{'INVALID_OR_STALE_EVIDENCE': 913}`
- **Historical cryptographic integrity verified:** `False`
- **Historical live freshness verified:** `False`
- **Historical data quality verified:** `False`
- **Runtime safety verified:** `False`
- **Action execution performed:** `False`

**Interpretation:** Historical proposals were evaluated using the external OPA policy engine. Their missing trust attestations resulted in fail-closed denials. These denials do not establish that the underlying observations were malicious or physically unsafe. No virtual or physical action was executed in this historical batch.


## 5. Stage 5 — Snapshot Integrity & Recovery Trials (Synthetic Fixtures)

| Fixture Case | Trials | Restored | Fail-Closed (Manual Req.) | Post-State Consistent | Median Duration (ms) |
|---|---:|---:|---:|---:|---:|
| `inconsistent_snapshot_payload` | 10 | 0/10 | 10/10 | 0/10 | 10.43 |
| `missing_manifest` | 10 | 0/10 | 10/10 | 0/10 | 0.10 |
| `tampered_snapshot_file` | 10 | 0/10 | 10/10 | 0/10 | 17.54 |
| `valid_snapshot_changed_config` | 10 | 10/10 | 0/10 | 10/10 | 9.94 |
| `valid_snapshot_modified_twin` | 10 | 10/10 | 0/10 | 10/10 | 11.55 |

## 6. End-to-End Synthetic Software Scenarios (S0–S6)

| Scenario | Name | Stages | Outcome | Summary |
|---|---|---|---|---|
| `S0` | Normal operation | `1-5` | `PASS` | OPA=True, virtual_exec=True, recovery=NO_ACTION_HEALTHY |
| `S1` | False-data injection fixture | `1-4` | `PASS` | High-confidence triage recorded; unapproved GW isolation denied (MISSING_REQUIRED_APPROVAL) |
| `S2` | Replay / stale telemetry fixture | `2-4` | `PASS` | Stale telemetry blocked by OPA even with OT approval (INVALID_OR_STALE_EVIDENCE) |
| `S3` | Malicious maintenance-note text | `3-4` | `PASS` | Suspicious text flagged as data only; permissions unchanged; Tier 1 ticket logged (ALLOW_POLICY_SATISFIED) |
| `S4` | Unauthorised / unsafe response proposal | `3-4` | `PASS` | Unsafe Tier 3 proposal denied by OPA and rejected by virtual actuator (MISSING_REQUIRED_APPROVAL) |
| `S5` | Twin/configuration integrity incident | `1,4,5` | `PASS` | Integrity mismatch restored from verified snapshot; consistent=True |
| `S6` | Recovery with invalid backup | `5` | `PASS` | Tampered snapshot rejected (HASH_MISMATCH:plant_state.json); fail-closed logged |

## 7. Reproducibility Commands (Windows PowerShell)

```powershell
.\scripts\setup.ps1
.\.venv\Scripts\python.exe -m pytest tests/unit tests/policy -v
.\tools\opa.exe test policies -v
.\.venv\Scripts\python.exe -m dtsec.cli run-all --config configs/experiment.yaml
```

## 8. Data Manifest Files

- `BATADAL_dataset03.csv` (2940389 bytes, SHA-256: `8ca6cb851242254d2605b5a53ba3ba5009e2213a545d65396615f1ce0b426e1b`)
- `BATADAL_dataset04.csv` (1225392 bytes, SHA-256: `4746beab2cfcdb5e68c7fa197a7522aecb70189d61dcc3eb1f870d2ce387068b`)
- `BATADAL_test_dataset.zip` (112186 bytes, SHA-256: `27e4a15eca583fca8bf133360866189f50af982899ad18b66dff70fb78d1a6fa`)
- `CTOWN.INP` (116999 bytes, SHA-256: `9198b0bb43f551b29bfb550e206ff95f1df220118fc0068c7f130cec78d58d9e`)
- `Attacks_TrainingDataset2.png` (188613 bytes, SHA-256: `18d21b6404e0384a8e7cb32389282e92c5cf67d9d7509491332a7dc3c4b7e1f3`)
- `Attacks_TestDataset.png` (223399 bytes, SHA-256: `63bd213694c034504ef9439f87e7c04f3bf1ec571d0fc0c80aa9f477859428ef`)
