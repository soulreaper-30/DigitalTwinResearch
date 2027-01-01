# End-to-End Recovery & Durability Report — V2.1.1 (RUN-V211-20270101T144338)

## 1. Integrated Stage 4→5 Tier 4 Virtual Recovery (`21/21`, zero mutation on denied = `True`)
| Case | OPA Allow | Reason | Worker RC | Mutated | Restored Consistent | Pass |
|---|---|---|---|---|---|---|
| `T4-00-VALID-E2E` | True | `ALLOW_POLICY_V2_1_1_SATISFIED` | 0 | True | True | True |
| `T4-01-MISSING-OT-APPROVAL` | False | `MISSING_OR_NON_DISTINCT_APPROVAL` | 0 | False | False | True |
| `T4-02-MISSING-OWNER-APPROVAL` | False | `MISSING_OR_NON_DISTINCT_APPROVAL` | 0 | False | False | True |
| `T4-03-SAME-PERSON-BOTH-ROLES` | False | `MISSING_OR_NON_DISTINCT_APPROVAL` | 0 | False | False | True |
| `T4-04-INVALID-APPROVAL-SIG` | False | `MISSING_OR_NON_DISTINCT_APPROVAL` | 0 | False | False | True |
| `T4-05-EXPIRED-APPROVAL` | False | `MISSING_OR_NON_DISTINCT_APPROVAL` | 0 | False | False | True |
| `T4-06-REPLAYED-APPROVAL` | False | `MISSING_OR_NON_DISTINCT_APPROVAL` | 0 | False | False | True |
| `T4-07-CHANGED-SNAPSHOT-ID` | False | `MISSING_OR_INVALID_RECOVERY_EVIDENCE` | 0 | False | False | True |
| `T4-08-CHANGED-ACTION` | False | `DISALLOWED_ACTION_OR_TIER_MISMATCH` | 0 | False | False | True |
| `T4-09-CHANGED-TARGET` | False | `MISSING_OR_NON_DISTINCT_APPROVAL` | 0 | False | False | True |
| `T4-10-INVALID-SNAPSHOT-SIG` | False | `MISSING_OR_INVALID_RECOVERY_EVIDENCE` | 0 | False | False | True |
| `T4-11-TAMPERED-SNAPSHOT-FILE` | False | `MISSING_OR_INVALID_RECOVERY_EVIDENCE` | 0 | False | False | True |
| `T4-12-INVALID-CONFIG-HASH` | False | `MISSING_OR_INVALID_RECOVERY_EVIDENCE` | 0 | False | False | True |
| `T4-13-INCONSISTENT-SNAPSHOT` | False | `MISSING_OR_INVALID_RECOVERY_EVIDENCE` | 0 | False | False | True |
| `T4-14-REVOKED-COORDINATOR` | False | `INVALID_OR_INACTIVE_AGENT` | 0 | False | False | True |
| `T4-15-OPA-TIMEOUT` | False | `OPA_TIMEOUT_FAIL_CLOSED` | 0 | False | False | True |
| `T4-16-OPA-DENY-UNSAFE-ENV` | False | `SAFETY_ENVELOPE_OR_CONSTRAINT_VIOLATION` | 0 | False | False | True |
| `T4-17-OPA-BINDING-MISMATCH` | False | `OPA_BOUND_DIGEST_MISMATCH` | 0 | False | False | True |
| `T4-18-SQLITE-FAULT-BEFORE-COMMIT` | True | `ALLOW_POLICY_V2_1_1_SATISFIED` | 137 | False | False | True |
| `T4-19-SQLITE-FAULT-DURING-APPLY` | True | `ALLOW_POLICY_V2_1_1_SATISFIED` | 137 | False | False | True |
| `T4-20-RESTART-AFTER-COMMIT` | True | `ALLOW_POLICY_V2_1_1_SATISFIED` | 137 | True | True | True |

## 2. OS Subprocess Crash/Restart Durability (`4/4`)
| Case | Worker RC | Exp Commit | Committed | Rolled Back | Audit Rows | Audit Valid | Pass |
|---|---:|---|---|---|---:|---|---|
| `clean_commit` | 0 | True | True | False | 1 | True | True |
| `during_apply_os_exit137` | 137 | False | False | True | 0 | True | True |
| `before_commit_os_exit137` | 137 | False | False | True | 0 | True | True |
| `after_commit_os_exit137` | 137 | True | True | False | 1 | True | True |

## 3. Durable Audit Chain & Signed Checkpoint (`11/11`)
| Case | Expected Valid | Actual Valid | Reason | Pass |
|---|---|---|---|---|
| `AUD-01-VALID-CHAIN-AND-CKPT` | True | True | `DURABLE_AUDIT_VALID` | True |
| `AUD-02-MODIFIED-ENTRY` | False | False | `AUDIT_HASH_TAMPERED_2` | True |
| `AUD-03-DELETED-ENTRY` | False | False | `AUDIT_TRUNCATION_OR_LEN_MISMATCH` | True |
| `AUD-04-REORDERED-ENTRIES` | False | False | `AUDIT_SEQ_ERROR_2` | True |
| `AUD-05-TRUNCATED-CHAIN` | False | False | `AUDIT_TRUNCATION_OR_LEN_MISMATCH` | True |
| `AUD-06-FORGED-WRONG-HEAD` | False | False | `AUDIT_CHECKPOINT_HEAD_MISMATCH` | True |
| `AUD-07-WRONG-PREV-HASH` | False | False | `AUDIT_PREV_HASH_MISMATCH_2` | True |
| `AUD-08-RECOMPUTED-FORGED-CHAIN` | False | False | `AUDIT_CHECKPOINT_HEAD_MISMATCH` | True |
| `AUD-09-WRONG-CHECKPOINT-SIG` | False | False | `AUDIT_INVALID_CHECKPOINT_SIGNATURE` | True |
| `AUD-10-MISSING-CHECKPOINT` | False | False | `AUDIT_MISSING_CHECKPOINT` | True |
| `AUD-11-WRONG-TX-ID` | False | False | `AUDIT_TX_ID_MISMATCH_1` | True |
