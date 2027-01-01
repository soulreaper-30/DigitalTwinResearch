# Project-wide instructions for Antigravity

You are implementing a research prototype for the five-stage trustworthy industrial digital-twin architecture. Follow the project build specification provided by the user.

## Research integrity
- Never invent dataset contents, labels, metrics, model performance, test outcomes, software versions, or calibration results.
- Never claim that a planned test has been run.
- Preserve raw datasets and record official source URLs and SHA-256 hashes.
- Keep attack-schedule labels out of training, feature selection, threshold tuning, and agent inputs.
- Distinguish BATADAL benchmark results from synthetic software scenario results.
- Distinguish deterministic scripted agents from live LLM agents.
- Distinguish software-in-the-loop tests from hardware-in-the-loop and real plant validation.

## Safety and scope
- Offline simulation only. Never connect to live PLCs, SCADA, Modbus, pumps, valves, or industrial networks.
- Never write code that sends control commands to physical equipment.
- All actuation must go through the virtual-only actuator and an external OPA decision.
- Agents are read-only and cannot import or call actuator, shell, network, or recovery-write functions.
- OPA policies must default to deny.

## Engineering requirements
- Use Windows-compatible Python, a local virtual environment, modular code, type hints and tests.
- Prefer Python 3.11 64-bit and CPU-first execution. Do not add GPU or paid API dependencies.
- Use configuration files instead of hard-coded local paths or thresholds.
- Run pytest and OPA tests after each meaningful change.
- Do not hide exceptions or silently substitute tools. Document every fallback.
- Keep raw data out of Git. Do not delete or overwrite user data.
- Generate reproducible CSV/JSON logs, metrics, plots and a Markdown experiment report.

## Working method
- Work one phase at a time and follow acceptance gates.
- Before major changes, present a concise plan and list the files to be created/modified.
- After each phase, report: completed items, commands executed, tests passed/failed, files produced, unresolved limitations and next phase.
- Never mark a phase complete until its acceptance criteria are met.
