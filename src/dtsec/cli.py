"""Command-line entry point for the dtsec five-stage research prototype."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from dtsec import __version__


def _cmd_validate_data(args: argparse.Namespace) -> int:
    from dtsec.data.download import download_batadal_files
    from dtsec.data.audit import run_dataset_audit

    if args.download:
        download_batadal_files(args.config)
    run_dataset_audit(args.config)
    return 0


def _cmd_inspect_network(args: argparse.Namespace) -> int:
    from dtsec.stage1.network import build_stage1_artifacts

    build_stage1_artifacts(args.config)
    return 0


def _cmd_train_detectors(args: argparse.Namespace) -> int:
    from dtsec.stage2.pipeline import train_and_freeze_detectors

    train_and_freeze_detectors(args.config)
    return 0


def _cmd_evaluate_detectors(args: argparse.Namespace) -> int:
    from dtsec.stage2.pipeline import evaluate_detectors

    evaluate_detectors(args.config, split=args.split)
    return 0


def _cmd_run_policy_tests(args: argparse.Namespace) -> int:
    from dtsec.stage4.evaluate import run_policy_evaluation

    run_policy_evaluation(args.config)
    return 0


def _cmd_run_scenarios(args: argparse.Namespace) -> int:
    from dtsec.scenarios.runner import run_scenarios

    scenario_ids = None if args.all else args.scenario
    run_scenarios(args.config, scenario_ids=scenario_ids)
    return 0


def _cmd_run_all(args: argparse.Namespace) -> int:
    from dtsec.config import load_experiment_config
    cfg = load_experiment_config(args.config)
    pv = cfg.get("project", {}).get("pipeline_version")

    if pv == "v2_1_2":
        from dtsec.v2_1_2.orchestrator_v2_1_2 import (
            run_v2_1_2_pipeline,
        )
        return run_v2_1_2_pipeline(args.config)

    if pv == "v2_1_1":
        from dtsec.v2_1_1.orchestrator_v2_1_1 import run_v2_1_1_pipeline
        return run_v2_1_1_pipeline(args.config)
    if pv == "v2_1":
        from dtsec.v2_1.orchestrator_v2_1 import run_v2_1_pipeline
        run_v2_1_pipeline(args.config)
        return 0
    if pv == "v2":
        from dtsec.v2.orchestrator import run_v2_pipeline
        run_v2_pipeline(args.config)
        return 0

    from dtsec.pipeline.orchestrator import run_pipeline

    stages = None
    if args.stages:
        stages = [int(s.strip()) for s in args.stages.split(",") if s.strip()]
    run_pipeline(args.config, stages=stages, download=args.download)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m dtsec.cli",
        description=(
            "Trustworthy Industrial Digital Twins — offline software-in-the-loop "
            "five-stage research prototype."
        ),
    )
    parser.add_argument("--version", action="version", version=f"dtsec {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate-data", help="Audit (and optionally download) BATADAL datasets.")
    p_val.add_argument("--config", default="configs/experiment.yaml")
    p_val.add_argument("--download", action="store_true", help="Download missing official files.")
    p_val.set_defaults(func=_cmd_validate_data)

    p_net = sub.add_parser("inspect-network", help="Stage 1: load CTOWN.INP and build asset graph.")
    p_net.add_argument("--config", default="configs/experiment.yaml")
    p_net.set_defaults(func=_cmd_inspect_network)

    p_tr = sub.add_parser("train-detectors", help="Stage 2: train and freeze detectors on Training 1.")
    p_tr.add_argument("--config", default="configs/experiment.yaml")
    p_tr.set_defaults(func=_cmd_train_detectors)

    p_ev = sub.add_parser("evaluate-detectors", help="Stage 2: evaluate frozen detectors on held-out split.")
    p_ev.add_argument("--config", default="configs/experiment.yaml")
    p_ev.add_argument("--split", choices=["calibration", "train2", "test"], default="test")
    p_ev.set_defaults(func=_cmd_evaluate_detectors)

    p_pol = sub.add_parser("run-policy-tests", help="Stage 4: run OPA unit tests, 32-case matrix, and A/B/C.")
    p_pol.add_argument("--config", default="configs/experiment.yaml")
    p_pol.set_defaults(func=_cmd_run_policy_tests)

    p_sc = sub.add_parser("run-scenarios", help="Run synthetic software-in-the-loop scenarios S0-S6.")
    p_sc.add_argument("--config", default="configs/experiment.yaml")
    p_sc.add_argument("--all", action="store_true", help="Run all scenarios S0-S6.")
    p_sc.add_argument("--scenario", action="append", help="Specific scenario ID (repeatable).")
    p_sc.set_defaults(func=_cmd_run_scenarios)

    p_all = sub.add_parser("run-all", help="Run the integrated five-stage pipeline.")
    p_all.add_argument("--config", default="configs/experiment.yaml")
    p_all.add_argument("--stages", default="", help="Comma-separated stage subset (marks run as partial).")
    p_all.add_argument("--download", action="store_true", help="Download official BATADAL files if missing.")
    p_all.set_defaults(func=_cmd_run_all)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
