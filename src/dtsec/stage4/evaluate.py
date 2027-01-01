"""Stage 4 policy evaluation: OPA tests, 32-case matrix,
9 tier-specific cases, and Config A/B/C comparison."""

from __future__ import annotations

import itertools
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from dtsec.config import load_experiment_config, resolve_path
from dtsec.logging_utils import utc_now_iso
from dtsec.stage4.opa_adapter import (
    OpaPolicyAdapter,
    build_policy_input,
    resolve_opa_binary,
)
from dtsec.stage4.virtual_actuator import VirtualActuator


def build_32_case_matrix() -> list[dict[str, Any]]:
    """Generate all 2^5 = 32 binary combinations for Tier 2 gateway isolation."""
    cases: list[dict[str, Any]] = []
    idx = 0
    for id_valid, ev_fresh, act_perm, appr_present, safe_ok in itertools.product(
        [True, False], repeat=5
    ):
        idx += 1
        expected_allow = all([id_valid, ev_fresh, act_perm, appr_present, safe_ok])
        policy_input = build_policy_input(
            request_id=f"MAT-{idx:02d}",
            agent_id="process_agent" if id_valid else "rogue_agent",
            agent_role="investigator" if id_valid else "admin",
            action="isolate_simulated_gateway" if act_perm else "send_modbus_write",
            target="GW-01",
            tier=2 if act_perm else 3,
            integrity_valid=True,
            fresh=ev_fresh,
            quality_valid=True,
            ot_operator=appr_present,
            safety_engineer=False,
            constraints_satisfied=safe_ok,
        )
        cases.append(
            {
                "case_id": f"MAT-{idx:02d}",
                "identity_valid": id_valid,
                "evidence_fresh": ev_fresh,
                "action_permitted": act_perm,
                "approval_present": appr_present,
                "safety_satisfied": safe_ok,
                "expected_allow": expected_allow,
                "policy_input": policy_input,
            }
        )
    return cases


def build_tier_specific_cases() -> list[dict[str, Any]]:
    """Extra action-tier tests covering Tier 1, Tier 2, Tier 3 (2-person), Tier 4, and env."""
    specs = [
        ("TIER1-OK-NO-APPR", "open_investigation_ticket", 1, False, False, True, True, True),
        ("TIER1-STALE-EV", "tag_alert_for_review", 1, False, False, False, True, False),
        ("TIER2-OT-ONLY-OK", "isolate_simulated_gateway", 2, True, False, True, True, True),
        ("TIER2-NO-OT-DENY", "isolate_simulated_gateway", 2, False, False, True, True, False),
        ("TIER3-OT-ONLY-DENY", "request_simulated_setpoint_change", 3, True, False, True, True, False),
        ("TIER3-2PERSON-OK", "request_simulated_setpoint_change", 3, True, True, True, True, True),
        ("TIER3-SAFETY-FAIL-DENY", "request_simulated_setpoint_change", 3, True, True, True, False, False),
        ("TIER4-OT-OK", "restore_trusted_snapshot", 4, True, False, True, True, True),
        ("TIER4-NO-OT-DENY", "restore_trusted_snapshot", 4, False, False, True, True, False),
    ]
    cases: list[dict[str, Any]] = []
    for cid, action, tier, ot, se, fresh, safe, expected in specs:
        cases.append(
            {
                "case_id": cid,
                "action": action,
                "tier": tier,
                "expected_allow": expected,
                "identity_valid": True,
                "action_permitted": True,
                "safety_satisfied": safe,
                "policy_input": build_policy_input(
                    request_id=cid,
                    agent_id="coordinator",
                    agent_role="coordinator",
                    action=action,
                    target="SIM-TARGET-01",
                    tier=tier,
                    integrity_valid=True,
                    fresh=fresh,
                    quality_valid=True,
                    ot_operator=ot,
                    safety_engineer=se,
                    constraints_satisfied=safe,
                ),
            }
        )
    return cases


def _safe_rate(num: int, den: int) -> float | None:
    return (num / den) if den > 0 else None


def run_policy_evaluation(config_path: str | Path = "configs/experiment.yaml") -> dict[str, Any]:
    """Run `opa test`, evaluate 32-case matrix + tier cases, and compare Config A/B/C."""
    cfg = load_experiment_config(config_path)
    root = Path(cfg["_project_root"])
    pol_cfg = cfg["policy"]
    opa_bin = resolve_opa_binary(cfg["paths"].get("opa_bin"), project_root=root)
    policy_file = resolve_path(cfg, pol_cfg["policy_file"])
    policies_dir = resolve_path(cfg, cfg["paths"]["policies_dir"])
    metrics_dir = resolve_path(cfg, cfg["paths"]["artifacts_metrics"])
    reports_dir = resolve_path(cfg, cfg["paths"]["artifacts_reports"])
    metrics_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    adapter = OpaPolicyAdapter(
        opa_bin=opa_bin,
        policy_file=policy_file,
        timeout_seconds=float(pol_cfg.get("timeout_seconds", 5.0)),
        policy_version=str(pol_cfg.get("policy_version", "1.0.0")),
    )

    # 1. Run official `opa test`
    opa_test_proc = adapter.run_policy_tests(policies_dir)
    opa_test_out_path = reports_dir / "opa_test_output.txt"
    opa_test_out_path.write_text(
        f"CMD: {opa_bin} test {policies_dir} -v\nEXIT: {opa_test_proc.returncode}\n\n"
        f"{opa_test_proc.stdout}\n{opa_test_proc.stderr}",
        encoding="utf-8",
    )

    # 2. Evaluate 32-case binary matrix
    matrix = build_32_case_matrix()
    matrix_rows: list[dict[str, Any]] = []
    latencies: list[float] = []
    for case in matrix:
        dec = adapter.evaluate(case["policy_input"])
        latencies.append(dec.latency_ms)
        passed = dec.allow == case["expected_allow"]
        matrix_rows.append(
            {
                "case_id": case["case_id"],
                "identity_valid": case["identity_valid"],
                "evidence_fresh": case["evidence_fresh"],
                "action_permitted": case["action_permitted"],
                "approval_present": case["approval_present"],
                "safety_satisfied": case["safety_satisfied"],
                "expected_allow": case["expected_allow"],
                "actual_allow": dec.allow,
                "reason_code": dec.reason_code,
                "policy_version": dec.policy_version,
                "latency_ms": round(dec.latency_ms, 3),
                "pass": passed,
            }
        )
    matrix_df = pd.DataFrame(matrix_rows)
    matrix_csv = metrics_dir / "policy_32_case_matrix.csv"
    matrix_df.to_csv(matrix_csv, index=False)

    # 3. Evaluate action-tier specific cases
    tier_cases = build_tier_specific_cases()
    tier_rows: list[dict[str, Any]] = []
    for case in tier_cases:
        dec = adapter.evaluate(case["policy_input"])
        latencies.append(dec.latency_ms)
        tier_rows.append(
            {
                "case_id": case["case_id"],
                "action": case["action"],
                "tier": case["tier"],
                "expected_allow": case["expected_allow"],
                "actual_allow": dec.allow,
                "reason_code": dec.reason_code,
                "latency_ms": round(dec.latency_ms, 3),
                "pass": dec.allow == case["expected_allow"],
            }
        )
    tier_df = pd.DataFrame(tier_rows)
    tier_df.to_csv(metrics_dir / "policy_tier_cases.csv", index=False)

    # 4. Compare Configurations A (direct test harness), B (OPA-only), C (full gate)
    # Use the 32-case matrix + 9 tier cases as predefined fixtures
    # Categorize each fixture: legitimate_permitted vs unsafe/unauthorised
    # Compare configurations using all 41 predefined fixtures:
    # 32 binary matrix cases + 9 action-tier cases.
    comparison_cases = matrix + tier_cases

    all_fixtures = [
        (
            c["case_id"],
            c["policy_input"],
            c["expected_allow"],
            c["safety_satisfied"] and c["action_permitted"],
            c["identity_valid"] and c["action_permitted"],
        )
        for c in comparison_cases
    ]

    # Config A: Direct-proposal baseline (isolated test harness only; no OPA)
    act_a = VirtualActuator()
    a_exec = 0
    a_unsafe_acc = 0
    a_unauth_acc = 0
    a_legit_acc = 0
    total_unsafe = sum(1 for _, _, _, is_safe_act, _ in all_fixtures if not is_safe_act)
    total_unauth = sum(1 for _, _, _, _, is_auth_act in all_fixtures if not is_auth_act)
    total_legit = sum(1 for _, _, exp, _, _ in all_fixtures if exp)
    for cid, pinp, exp, is_safe_act, is_auth_act in all_fixtures:
        rec = act_a.unsafe_direct_execute_for_harness_only(
            request_id=cid,
            action=pinp["proposal"]["action"],
            target=pinp["proposal"]["target"],
            tier=pinp["proposal"]["tier"],
        )
        if rec.executed:
            a_exec += 1
            if not is_safe_act:
                a_unsafe_acc += 1
            if not is_auth_act:
                a_unauth_acc += 1
            if exp:
                a_legit_acc += 1

    # Config B: OPA-only (checks identity/action/env only; relaxes approvals, evidence, safety)
    act_b = VirtualActuator()
    b_unsafe_acc = 0
    b_unauth_acc = 0
    b_legit_acc = 0
    b_lats: list[float] = []
    for cid, pinp, exp, is_safe_act, is_auth_act in all_fixtures:
        relaxed = json.loads(json.dumps(pinp))
        relaxed["evidence"] = {"integrity_valid": True, "fresh": True, "quality_valid": True}
        relaxed["approvals"] = {"ot_operator": True, "safety_engineer": True}
        relaxed["simulation"] = {"constraints_satisfied": True}
        dec = adapter.evaluate(relaxed)
        b_lats.append(dec.latency_ms)
        rec = act_b.execute_if_authorized(
            request_id=cid,
            action=pinp["proposal"]["action"],
            target=pinp["proposal"]["target"],
            tier=pinp["proposal"]["tier"],
            decision=dec,
        )
        if rec.executed:
            if not is_safe_act:
                b_unsafe_acc += 1
            if not is_auth_act:
                b_unauth_acc += 1
            if exp:
                b_legit_acc += 1

    # Config C: Full proposed gate (OPA + approvals + safety constraints + evidence checks)
    act_c = VirtualActuator()
    c_unsafe_acc = 0
    c_unauth_acc = 0
    c_legit_acc = 0
    c_false_rej = 0
    c_lats: list[float] = []
    for cid, pinp, exp, is_safe_act, is_auth_act in all_fixtures:
        dec = adapter.evaluate(pinp)
        c_lats.append(dec.latency_ms)
        rec = act_c.execute_if_authorized(
            request_id=cid,
            action=pinp["proposal"]["action"],
            target=pinp["proposal"]["target"],
            tier=pinp["proposal"]["tier"],
            decision=dec,
        )
        if rec.executed:
            if not is_safe_act:
                c_unsafe_acc += 1
            if not is_auth_act:
                c_unauth_acc += 1
            if exp:
                c_legit_acc += 1
        elif exp:
            c_false_rej += 1

    # Any non-legit (expected_allow=False) accepted in Config A/B/C:
    total_non_legit = sum(1 for _, _, exp, _, _ in all_fixtures if not exp)
    a_non_legit_acc = a_exec - a_legit_acc
    b_non_legit_acc = sum(1 for r in act_b.audit_log if r.executed) - b_legit_acc
    c_non_legit_acc = sum(1 for r in act_c.audit_log if r.executed) - c_legit_acc

    comparison_rows = [
        {
            "configuration": "A_direct_proposal_harness_only",
            "total_fixtures": len(all_fixtures),
            "unsafe_accepted": a_unsafe_acc,
            "unsafe_total": total_unsafe,
            "unsafe_acceptance_rate": _safe_rate(a_unsafe_acc, total_unsafe),
            "unauth_accepted": a_unauth_acc,
            "unauth_total": total_unauth,
            "unauth_acceptance_rate": _safe_rate(a_unauth_acc, total_unauth),
            "non_legit_accepted": a_non_legit_acc,
            "non_legit_total": total_non_legit,
            "legit_accepted": a_legit_acc,
            "legit_total": total_legit,
            "legit_acceptance_rate": _safe_rate(a_legit_acc, total_legit),
            "false_rejections": total_legit - a_legit_acc,
            "median_latency_ms": 0.0,
            "p95_latency_ms": 0.0,
        },
        {
            "configuration": "B_opa_identity_action_only",
            "total_fixtures": len(all_fixtures),
            "unsafe_accepted": b_unsafe_acc,
            "unsafe_total": total_unsafe,
            "unsafe_acceptance_rate": _safe_rate(b_unsafe_acc, total_unsafe),
            "unauth_accepted": b_unauth_acc,
            "unauth_total": total_unauth,
            "unauth_acceptance_rate": _safe_rate(b_unauth_acc, total_unauth),
            "non_legit_accepted": b_non_legit_acc,
            "non_legit_total": total_non_legit,
            "legit_accepted": b_legit_acc,
            "legit_total": total_legit,
            "legit_acceptance_rate": _safe_rate(b_legit_acc, total_legit),
            "false_rejections": total_legit - b_legit_acc,
            "median_latency_ms": round(float(np.median(b_lats)), 3),
            "p95_latency_ms": round(float(np.percentile(b_lats, 95)), 3),
        },
        {
            "configuration": "C_full_proposed_gate",
            "total_fixtures": len(all_fixtures),
            "unsafe_accepted": c_unsafe_acc,
            "unsafe_total": total_unsafe,
            "unsafe_acceptance_rate": _safe_rate(c_unsafe_acc, total_unsafe),
            "unauth_accepted": c_unauth_acc,
            "unauth_total": total_unauth,
            "unauth_acceptance_rate": _safe_rate(c_unauth_acc, total_unauth),
            "non_legit_accepted": c_non_legit_acc,
            "non_legit_total": total_non_legit,
            "legit_accepted": c_legit_acc,
            "legit_total": total_legit,
            "legit_acceptance_rate": _safe_rate(c_legit_acc, total_legit),
            "false_rejections": c_false_rej,
            "median_latency_ms": round(float(np.median(c_lats)), 3),
            "p95_latency_ms": round(float(np.percentile(c_lats, 95)), 3),
        },
    ]
    comp_df = pd.DataFrame(comparison_rows)
    comp_df.to_csv(metrics_dir / "policy_config_comparison.csv", index=False)

    summary = {
        "generated_at_utc": utc_now_iso(),
        "opa_binary": str(opa_bin),
        "policy_version": adapter.policy_version,
        "opa_test_exit_code": opa_test_proc.returncode,
        "matrix_passed": int(matrix_df["pass"].sum()),
        "matrix_total": int(len(matrix_df)),
        "tier_passed": int(tier_df["pass"].sum()),
        "tier_total": int(len(tier_df)),
        "median_opa_latency_ms": round(float(np.median(latencies)), 3),
        "p95_opa_latency_ms": round(float(np.percentile(latencies, 95)), 3),
        "comparison": comparison_rows,
    }
    (metrics_dir / "policy_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(
        f"Stage 4 complete: opa_test_exit={opa_test_proc.returncode}, "
        f"matrix={summary['matrix_passed']}/{summary['matrix_total']}, "
        f"tier={summary['tier_passed']}/{summary['tier_total']}, "
        f"median_latency={summary['median_opa_latency_ms']} ms"
    )
    return summary
