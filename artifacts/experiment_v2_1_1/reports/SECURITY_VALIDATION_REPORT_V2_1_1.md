# Security Validation Report — V2.1.1 (RUN-V211-20270101T144338)

## 1. Canonical Digest Substitution (`20/20`)
| Case | Expected Allow | Actual Allow | Reason | Pass |
|---|---|---|---|---|
| `DIG-00-VALID` | True | True | `ALLOW_POLICY_V2_1_1_SATISFIED` | True |
| `DIG-01-MOD-ACTION` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-02-MOD-TARGET` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-03-MOD-TIER` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-04-MOD-REQUEST-ID` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-05-MOD-EVIDENCE-DIGEST` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-06-MOD-AGENT-ID` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-07-MOD-CAPABILITY` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-08-MOD-APPROVAL-ID` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-09-MOD-APPROVAL-ROLE` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-10-MOD-APPROVAL-EXPIRY` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-11-MOD-SNAPSHOT-ID` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-12-MOD-RECOVERY-STATE` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-13-MOD-SAFETY-RESULT` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-14-MOD-POLICY-VERSION` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-15-MISSING-DIGEST` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-16-MALFORMED-DIGEST` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-17-WRONG-LEN-DIGEST` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-18-MALFORMED-PAYLOAD` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |
| `DIG-19-NON-SIM-ENV` | False | False | `OPA_BOUND_DIGEST_MISMATCH` | True |

## 2. Cross-Envelope Stage 3 Provenance (`16/16`)
| Case | Expected Accept | Actual Accept | Reason | Pass |
|---|---|---|---|---|
| `XENV-01-VALID` | True | True | `BUNDLE_VERIFIED_OK` | True |
| `XENV-02-FINDING-REPLAY-OTHER-REQ` | False | False | `EVIDENCE_INVALID:REPLAYED_NONCE` | True |
| `XENV-03-PROPOSAL-REPLAY` | False | False | `EVIDENCE_INVALID:REPLAYED_NONCE` | True |
| `XENV-04-DIFF-EVIDENCE-DIGEST` | False | False | `CROSS_ENVELOPE_EVIDENCE_DIGEST_MISMATCH` | True |
| `XENV-05-DIFF-EVENT-ID` | False | False | `CROSS_ENVELOPE_EVENT_ID_MISMATCH` | True |
| `XENV-06-DIFF-RUN-ID` | False | False | `CROSS_ENVELOPE_RUN_ID_MISMATCH` | True |
| `XENV-07-DIFF-REQUEST-ID` | False | False | `CROSS_ENVELOPE_REQUEST_ID_MISMATCH` | True |
| `XENV-08-EXPIRED-FINDING` | False | False | `FINDING_INVALID:EXPIRED_MESSAGE` | True |
| `XENV-09-EXPIRED-PROPOSAL` | False | False | `PROPOSAL_INVALID:EXPIRED_MESSAGE` | True |
| `XENV-10-REVOKED-AGENT` | False | False | `FINDING_INVALID:REVOKED_IDENTITY` | True |
| `XENV-11-WRONG-SIGNING-KEY` | False | False | `PROPOSAL_INVALID:INVALID_SIGNATURE` | True |
| `XENV-12-CHANGED-PAYLOAD` | False | False | `PROPOSAL_INVALID:MODIFIED_PAYLOAD_DIGEST_MISMATCH` | True |
| `XENV-13-DUPLICATE-NONCE` | False | False | `FINDING_INVALID:REPLAYED_NONCE` | True |
| `XENV-14-CAPABILITY-ESCALATION` | False | False | `PROPOSAL_INVALID:CAPABILITY_CLAIM_MISMATCH` | True |
| `XENV-15-WRONG-ROLE` | False | False | `PROPOSAL_INVALID:ROLE_MISMATCH` | True |
| `XENV-16-MISSING-ENVELOPE` | False | False | `MISSING_SPECIALIST_FINDINGS` | True |

## 3. Real Stage 3→4 Fail-Closed Handling
- Actual BATADAL Tier 1 bundles: `28/28` cryptographically verified; `28/28` denied fail-closed because historical 2017 observations are not live-fresh.
