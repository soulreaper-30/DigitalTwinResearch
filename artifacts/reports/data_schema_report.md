# BATADAL Dataset Schema & Integrity Audit Report

- **Generated (UTC):** 2027-01-01T05:53:48.752827+00:00
- **Official source:** https://www.batadal.net/data.html
- **Manifest present:** `True`
- **Cleaning policy:** No rows dropped, interpolated, or silently modified during audit.
- **Label warning:** `BATADAL_dataset04.csv` contains partial/approximate labels (including `-999` for unlabelled rows if present). The held-out test CSV contains no row-by-row ground-truth labels; evaluation uses the official attack schedule image (`Attacks_TestDataset.png`) kept strictly outside training and tuning.

## Training Dataset 1 (BATADAL_dataset03.csv)
- **File:** `D:\DigitalTwinResearch\data\raw\BATADAL_dataset03.csv`
- **SHA-256:** `8ca6cb851242254d2605b5a53ba3ba5009e2213a545d65396615f1ce0b426e1b`
- **Rows:** 8761 | **Columns:** 45 | **Total missing cells:** 0
- **Time range:** `2014-01-06 00:00:00` to `2015-01-06 00:00:00` (sample raw: `['06/01/14 00', '06/01/14 01', '06/01/14 02']`)
- **Parse failures:** 0 | **Monotonic increasing:** True | **Duplicate timestamps:** 0
- **Dominant time steps:** `{'0 days 01:00:00': 8760}`
- **ATT_FLAG value counts:** `{'0': 8761}`

| Column | Dtype | Documented Unit | Missing | Unique | Min | Max |
|---|---|---|---:|---:|---:|---:|
| `DATETIME` | `object` | timestamp (hourly) | 0 | 8761 | — | — |
| `L_T1` | `float64` | m (water level) | 0 | 8760 | 0.3201 | 4.871 |
| `L_T2` | `float64` | m (water level) | 0 | 8756 | 0.2939 | 5.664 |
| `L_T3` | `float64` | m (water level) | 0 | 8753 | 2.883 | 5.433 |
| `L_T4` | `float64` | m (water level) | 0 | 8758 | 2.002 | 4.691 |
| `L_T5` | `float64` | m (water level) | 0 | 8757 | 1.293 | 4.163 |
| `L_T6` | `float64` | m (water level) | 0 | 4179 | 4.825 | 5.5 |
| `L_T7` | `float64` | m (water level) | 0 | 8752 | 1.054 | 5 |
| `F_PU1` | `float64` | L/s (flow rate) | 0 | 8743 | 85.5 | 122.7 |
| `S_PU1` | `int64` | status (0=closed/off, 1=open/on) | 0 | 1 | 1 | 1 |
| `F_PU2` | `float64` | L/s (flow rate) | 0 | 6386 | 0 | 100.1 |
| `S_PU2` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU3` | `int64` | L/s (flow rate) | 0 | 1 | 0 | 0 |
| `S_PU3` | `int64` | status (0=closed/off, 1=open/on) | 0 | 1 | 0 | 0 |
| `F_PU4` | `float64` | L/s (flow rate) | 0 | 3695 | 0 | 38.3 |
| `S_PU4` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU5` | `int64` | L/s (flow rate) | 0 | 1 | 0 | 0 |
| `S_PU5` | `int64` | status (0=closed/off, 1=open/on) | 0 | 1 | 0 | 0 |
| `F_PU6` | `float64` | L/s (flow rate) | 0 | 17 | 0 | 37.81 |
| `S_PU6` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU7` | `float64` | L/s (flow rate) | 0 | 7377 | 0 | 51.66 |
| `S_PU7` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU8` | `float64` | L/s (flow rate) | 0 | 5193 | 0 | 39.13 |
| `S_PU8` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU9` | `int64` | L/s (flow rate) | 0 | 1 | 0 | 0 |
| `S_PU9` | `int64` | status (0=closed/off, 1=open/on) | 0 | 1 | 0 | 0 |
| `F_PU10` | `float64` | L/s (flow rate) | 0 | 7113 | 0 | 33.89 |
| `S_PU10` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU11` | `float64` | L/s (flow rate) | 0 | 5 | 0 | 24.03 |
| `S_PU11` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_V2` | `float64` | L/s (flow rate) | 0 | 6384 | 0 | 115.5 |
| `S_V2` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `P_J280` | `float64` | m (pressure head) | 0 | 7258 | 2.974 | 2.991 |
| `P_J269` | `float64` | m (pressure head) | 0 | 8746 | 20.17 | 40.63 |
| `P_J300` | `float64` | m (pressure head) | 0 | 8741 | 20.63 | 33.76 |
| `P_J256` | `float64` | m (pressure head) | 0 | 8749 | 65.06 | 94.96 |
| `P_J289` | `float64` | m (pressure head) | 0 | 8741 | 20.69 | 33.76 |
| `P_J415` | `float64` | m (pressure head) | 0 | 8726 | 54.76 | 106 |
| `P_J302` | `float64` | m (pressure head) | 0 | 8758 | 14.8 | 36.33 |
| `P_J306` | `float64` | m (pressure head) | 0 | 8738 | 58.33 | 89.05 |
| `P_J307` | `float64` | m (pressure head) | 0 | 8758 | 14.54 | 36.33 |
| `P_J317` | `float64` | m (pressure head) | 0 | 8735 | 51.7 | 96.18 |
| `P_J14` | `float64` | m (pressure head) | 0 | 8755 | 27.65 | 45.39 |
| `P_J422` | `float64` | m (pressure head) | 0 | 8735 | 22.37 | 35.16 |
| `ATT_FLAG` | `int64` | binary_label (partial/approx in train2) | 0 | 1 | 0 | 0 |

## Training Dataset 2 (BATADAL_dataset04.csv)
- **File:** `D:\DigitalTwinResearch\data\raw\BATADAL_dataset04.csv`
- **SHA-256:** `4746beab2cfcdb5e68c7fa197a7522aecb70189d61dcc3eb1f870d2ce387068b`
- **Rows:** 4177 | **Columns:** 45 | **Total missing cells:** 0
- **Time range:** `2016-07-04 00:00:00` to `2016-12-25 00:00:00` (sample raw: `['04/07/16 00', '04/07/16 01', '04/07/16 02']`)
- **Parse failures:** 0 | **Monotonic increasing:** True | **Duplicate timestamps:** 0
- **Dominant time steps:** `{'0 days 01:00:00': 4176}`
- **ATT_FLAG value counts:** `{'-999': 3958, '1': 219}`

| Column | Dtype | Documented Unit | Missing | Unique | Min | Max |
|---|---|---|---:|---:|---:|---:|
| `DATETIME` | `object` | timestamp (hourly) | 0 | 4177 | — | — |
| `L_T1` | `float64` | m (water level) | 0 | 451 | 0.32 | 5.73 |
| `L_T2` | `float64` | m (water level) | 0 | 530 | 0.31 | 5.67 |
| `L_T3` | `float64` | m (water level) | 0 | 256 | 2.88 | 5.43 |
| `L_T4` | `float64` | m (water level) | 0 | 255 | 1.92 | 4.7 |
| `L_T5` | `float64` | m (water level) | 0 | 281 | 1.28 | 4.16 |
| `L_T6` | `float64` | m (water level) | 0 | 68 | 4.77 | 5.5 |
| `L_T7` | `float64` | m (water level) | 0 | 379 | 0.43 | 5 |
| `F_PU1` | `float64` | L/s (flow rate) | 0 | 1624 | 38.92 | 122.6 |
| `S_PU1` | `float64` | status (0=closed/off, 1=open/on) | 0 | 1 | 1 | 1 |
| `F_PU2` | `float64` | L/s (flow rate) | 0 | 949 | 0 | 99.92 |
| `S_PU2` | `float64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU3` | `float64` | L/s (flow rate) | 0 | 1 | 0 | 0 |
| `S_PU3` | `float64` | status (0=closed/off, 1=open/on) | 0 | 1 | 0 | 0 |
| `F_PU4` | `float64` | L/s (flow rate) | 0 | 521 | 0 | 38.01 |
| `S_PU4` | `float64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU5` | `float64` | L/s (flow rate) | 0 | 1 | 0 | 0 |
| `S_PU5` | `float64` | status (0=closed/off, 1=open/on) | 0 | 1 | 0 | 0 |
| `F_PU6` | `float64` | L/s (flow rate) | 0 | 81 | 0 | 51.44 |
| `S_PU6` | `float64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU7` | `float64` | L/s (flow rate) | 0 | 553 | -0.88 | 51.69 |
| `S_PU7` | `float64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU8` | `float64` | L/s (flow rate) | 0 | 465 | 0 | 45.62 |
| `S_PU8` | `float64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU9` | `float64` | L/s (flow rate) | 0 | 1 | 0 | 0 |
| `S_PU9` | `float64` | status (0=closed/off, 1=open/on) | 0 | 1 | 0 | 0 |
| `F_PU10` | `float64` | L/s (flow rate) | 0 | 542 | 0 | 37.35 |
| `S_PU10` | `float64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU11` | `float64` | L/s (flow rate) | 0 | 33 | 0 | 27.02 |
| `S_PU11` | `float64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_V2` | `float64` | L/s (flow rate) | 0 | 2193 | 0 | 122.4 |
| `S_V2` | `float64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `P_J280` | `float64` | m (pressure head) | 0 | 4 | 2.97 | 3 |
| `P_J269` | `float64` | m (pressure head) | 0 | 1093 | 20.25 | 61.88 |
| `P_J300` | `float64` | m (pressure head) | 0 | 1078 | 19.44 | 34.26 |
| `P_J256` | `float64` | m (pressure head) | 0 | 1592 | 66.06 | 94.87 |
| `P_J289` | `float64` | m (pressure head) | 0 | 1055 | 19.46 | 34.26 |
| `P_J415` | `float64` | m (pressure head) | 0 | 1255 | 53.94 | 108 |
| `P_J302` | `float64` | m (pressure head) | 0 | 1426 | 13.91 | 71.11 |
| `P_J306` | `float64` | m (pressure head) | 0 | 1166 | 58.07 | 95.27 |
| `P_J307` | `float64` | m (pressure head) | 0 | 1410 | 13.64 | 71.11 |
| `P_J317` | `float64` | m (pressure head) | 0 | 1552 | 51.41 | 93.73 |
| `P_J14` | `float64` | m (pressure head) | 0 | 1255 | 27.82 | 77.41 |
| `P_J422` | `float64` | m (pressure head) | 0 | 1037 | 21.32 | 35.68 |
| `ATT_FLAG` | `int64` | binary_label (partial/approx in train2) | 0 | 2 | -999 | 1 |

## Held-out Test Dataset (extracted)
- **File:** `D:\DigitalTwinResearch\data\processed\extracted_test\BATADAL_test_dataset.csv`
- **SHA-256:** `184dfc1581df52193b2acb79164f7ce094f2bb00b1bc2e3c2e70050095065fa5`
- **Rows:** 2089 | **Columns:** 44 | **Total missing cells:** 0
- **Time range:** `2017-01-04 00:00:00` to `2017-04-01 00:00:00` (sample raw: `['04/01/17 00', '04/01/17 01', '04/01/17 02']`)
- **Parse failures:** 0 | **Monotonic increasing:** True | **Duplicate timestamps:** 0
- **Dominant time steps:** `{'0 days 01:00:00': 2088}`

| Column | Dtype | Documented Unit | Missing | Unique | Min | Max |
|---|---|---|---:|---:|---:|---:|
| `DATETIME` | `object` | timestamp (hourly) | 0 | 2089 | — | — |
| `L_T1` | `float64` | m (water level) | 0 | 428 | 0.52 | 6.34 |
| `L_T2` | `float64` | m (water level) | 0 | 500 | 0.31 | 5.71 |
| `L_T3` | `float64` | m (water level) | 0 | 250 | 2.88 | 5.43 |
| `L_T4` | `float64` | m (water level) | 0 | 239 | 2.02 | 4.66 |
| `L_T5` | `float64` | m (water level) | 0 | 276 | 1.33 | 4.15 |
| `L_T6` | `float64` | m (water level) | 0 | 68 | 4.82 | 5.5 |
| `L_T7` | `float64` | m (water level) | 0 | 333 | 1.24 | 4.98 |
| `F_PU1` | `float64` | L/s (flow rate) | 0 | 1197 | 0 | 122.4 |
| `S_PU1` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU2` | `float64` | L/s (flow rate) | 0 | 759 | 0 | 99.97 |
| `S_PU2` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU3` | `float64` | L/s (flow rate) | 0 | 59 | 0 | 119.6 |
| `S_PU3` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU4` | `float64` | L/s (flow rate) | 0 | 423 | 0 | 38.02 |
| `S_PU4` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU5` | `int64` | L/s (flow rate) | 0 | 1 | 0 | 0 |
| `S_PU5` | `int64` | status (0=closed/off, 1=open/on) | 0 | 1 | 0 | 0 |
| `F_PU6` | `float64` | L/s (flow rate) | 0 | 3 | 0 | 34.12 |
| `S_PU6` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU7` | `float64` | L/s (flow rate) | 0 | 469 | 0 | 52.57 |
| `S_PU7` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU8` | `float64` | L/s (flow rate) | 0 | 374 | 0 | 39.09 |
| `S_PU8` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU9` | `int64` | L/s (flow rate) | 0 | 1 | 0 | 0 |
| `S_PU9` | `int64` | status (0=closed/off, 1=open/on) | 0 | 1 | 0 | 0 |
| `F_PU10` | `float64` | L/s (flow rate) | 0 | 446 | 0 | 33.9 |
| `S_PU10` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `F_PU11` | `int64` | L/s (flow rate) | 0 | 1 | 0 | 0 |
| `S_PU11` | `int64` | status (0=closed/off, 1=open/on) | 0 | 1 | 0 | 0 |
| `F_V2` | `float64` | L/s (flow rate) | 0 | 1242 | 0 | 113.7 |
| `S_V2` | `int64` | status (0=closed/off, 1=open/on) | 0 | 2 | 0 | 1 |
| `P_J280` | `float64` | m (pressure head) | 0 | 3 | 2.97 | 2.99 |
| `P_J269` | `float64` | m (pressure head) | 0 | 871 | 20.33 | 46.09 |
| `P_J300` | `float64` | m (pressure head) | 0 | 865 | 19.02 | 43.13 |
| `P_J256` | `float64` | m (pressure head) | 0 | 1225 | 65.35 | 106.2 |
| `P_J289` | `float64` | m (pressure head) | 0 | 861 | 19.04 | 43.13 |
| `P_J415` | `float64` | m (pressure head) | 0 | 871 | 56.2 | 122.9 |
| `P_J302` | `float64` | m (pressure head) | 0 | 1073 | 13.38 | 37.03 |
| `P_J306` | `float64` | m (pressure head) | 0 | 938 | 58.7 | 88.27 |
| `P_J307` | `float64` | m (pressure head) | 0 | 1045 | 16.77 | 37.03 |
| `P_J317` | `float64` | m (pressure head) | 0 | 1100 | 50.97 | 81.37 |
| `P_J14` | `float64` | m (pressure head) | 0 | 947 | 27.84 | 46.32 |
| `P_J422` | `float64` | m (pressure head) | 0 | 807 | 20.9 | 41.42 |
