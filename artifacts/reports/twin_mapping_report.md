# Digital-Twin Reference Model & Stage 1 Mapping Report

- **Generated (UTC):** 2027-01-01T05:53:50.463671+00:00
- **INP model:** `D:\DigitalTwinResearch\data\raw\CTOWN.INP` (SHA-256: `9198b0bb43f551b29bfb550e206ff95f1df220118fc0068c7f130cec78d58d9e`)
- **Asset graph SHA-256:** `99f915f4ff2e8d5f3c2dd5abda9ef6772f9f63d84f2cb4258e9eed80c644a862`
- **WNTR version:** `1.5.0`
- **Hydraulic engine probe:** preferred=`EpanetSimulator` (EPANET available=True, sample_rows=97)

## C-Town Component Counts (reconciled with WNTR)

| Component | Count |
|---|---:|
| Reservoirs | 1 |
| Tanks | 7 |
| Junctions | 388 |
| Pipes | 429 |
| Pumps | 11 |
| Valves | 4 |
| Total physical edges | 444 |

## SCADA-to-C-Town Tag Mapping Audit

- **Total SCADA columns evaluated:** 43
- **Verified exact-name matches:** 43
- **UNKNOWN / unmapped tags:** 0 (saved in `data/metadata/unmapped_tags.csv`)

> **Mapping discipline:** No mapping was guessed from similar-looking names. Only exact ID matches against `CTOWN.INP` component lists are marked `VERIFIED_EXACT_NAME`.

## Hydraulic Residual Calibration Decision

For this software-in-the-loop prototype, `CTOWN.INP` is loaded with WNTR for Stage 1 topology/context and baseline engine verification. Unless full hydraulic time-step, control-rule, initial-level, and demand calibration against normal BATADAL telemetry passes the documented residual gate, **physics-informed residual detection (M3) remains DISABLED**, and a clearly named **statistical temporal prediction residual** (`lag1_ridge_residual`) is evaluated as the third comparative method instead. Never describe this statistical residual as a physics-informed digital-twin residual.

| SCADA Column | Mapped Asset | Variable | Unit | Confidence |
|---|---|---|---|---|
| `L_T1` | `tank:T1` | `tank_level` | m (water level) | `VERIFIED_EXACT_NAME` |
| `L_T2` | `tank:T2` | `tank_level` | m (water level) | `VERIFIED_EXACT_NAME` |
| `L_T3` | `tank:T3` | `tank_level` | m (water level) | `VERIFIED_EXACT_NAME` |
| `L_T4` | `tank:T4` | `tank_level` | m (water level) | `VERIFIED_EXACT_NAME` |
| `L_T5` | `tank:T5` | `tank_level` | m (water level) | `VERIFIED_EXACT_NAME` |
| `L_T6` | `tank:T6` | `tank_level` | m (water level) | `VERIFIED_EXACT_NAME` |
| `L_T7` | `tank:T7` | `tank_level` | m (water level) | `VERIFIED_EXACT_NAME` |
| `F_PU1` | `pump:PU1` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_PU1` | `pump:PU1` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `F_PU2` | `pump:PU2` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_PU2` | `pump:PU2` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `F_PU3` | `pump:PU3` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_PU3` | `pump:PU3` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `F_PU4` | `pump:PU4` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_PU4` | `pump:PU4` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `F_PU5` | `pump:PU5` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_PU5` | `pump:PU5` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `F_PU6` | `pump:PU6` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_PU6` | `pump:PU6` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `F_PU7` | `pump:PU7` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_PU7` | `pump:PU7` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `F_PU8` | `pump:PU8` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_PU8` | `pump:PU8` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `F_PU9` | `pump:PU9` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_PU9` | `pump:PU9` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `F_PU10` | `pump:PU10` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_PU10` | `pump:PU10` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `F_PU11` | `pump:PU11` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_PU11` | `pump:PU11` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `F_V2` | `valve:V2` | `link_flow` | L/s (flow rate) | `VERIFIED_EXACT_NAME` |
| `S_V2` | `valve:V2` | `link_status` | status (0=closed/off, 1=open/on) | `VERIFIED_EXACT_NAME` |
| `P_J280` | `junction:J280` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |
| `P_J269` | `junction:J269` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |
| `P_J300` | `junction:J300` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |
| `P_J256` | `junction:J256` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |
| `P_J289` | `junction:J289` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |
| `P_J415` | `junction:J415` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |
| `P_J302` | `junction:J302` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |
| `P_J306` | `junction:J306` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |
| `P_J307` | `junction:J307` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |
| `P_J317` | `junction:J317` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |
| `P_J14` | `junction:J14` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |
| `P_J422` | `junction:J422` | `junction_pressure` | m (pressure head) | `VERIFIED_EXACT_NAME` |