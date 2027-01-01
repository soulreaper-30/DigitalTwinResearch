# Baseline Audit — Experiment V2.1 → V2.1.1 (RUN-V211-20270101T144338)

Verified weaknesses in V2.1 and V2.1.1 remediation:

1. **Digest echo weakness:** V2.1 `response_v2.rego` checked digest string length and echoed client-supplied digest. **Fixed** in `policies/response_v2_1_1.rego` via OPA-native `crypto.sha256(json.marshal(canonical_auth_payload))` verified byte-for-byte against Python.
2. **Individual-only Stage 3 verification:** V2.1 did not enforce cross-envelope transaction binding. **Fixed** via `verify_bundle_v2_1_1()` (`XENV-01`..`XENV-16`).
3. **Disconnected Tier 4 recovery:** V2.1 Stage 4 and Stage 5 ran separately. **Fixed** via `run_integrated_tier4_recovery_suite()` (`T4-00`..`T4-20`, zero mutation on denied requests).
4. **Unfair latency comparison:** V2.1 compared resident policy-only HTTP vs full CLI path. **Fixed** via 100-rep full Config D CLI vs full Config D resident HTTP benchmark.
5. **In-process close/reopen & in-memory audit:** V2.1 did not kill an OS subprocess or commit audit in the same SQLite txn. **Fixed** via `recovery_worker.py` (`os._exit(137)`) + single `BEGIN IMMEDIATE` `durable_audit`.
6. **Stage 1 category-match label ambiguity:** **Fixed** by separating binary detection, required-code subset, and strict exact category-set match (`unseen_compound_triple` extra code exposed honestly).
7. **Stage 2 persistence tuning clarity:** Documented `k=2, cooldown=3h` as predeclared illustrative setting; full `k=1,2,3` retained without test-tuning claims.
8. **Run-status honesty:** Centralized acceptance evaluator distinguishes implementation, execution, validation, and research performance; exits nonzero on mandatory failure.
