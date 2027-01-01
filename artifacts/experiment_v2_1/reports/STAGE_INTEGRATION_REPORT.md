# Stage Integration Report (RUN-V21-20270101T141714)

- **Stage 1 → Stage 2:** Immutable C-Town (`411` assets, `444` edges, `43/43` exact maps) supplies verified asset context.
- **Stage 2 → Stage 3:** `28` actual `M2_isolation_forest_seed42` alerts with leave-one-feature-out median occlusion attribution entered Stage 3 with zero ground-truth labels.
- **Stage 3 → Stage 4:** `84` real specialist findings + `28` real Tier 1 proposals signed with Ed25519 were independently verified by Stage 4 (`28/28` valid). All `28` historical alerts remained fail-closed (not live-fresh).
- **Stage 4 → Stage 5:** Strict OPA binding (`bound_request_id`, `bound_request_digest`, `policy_version`) + SQLite replay-safe ledger + durable SQLite `BEGIN IMMEDIATE` atomic plant/twin recovery verified across `390` trials.
