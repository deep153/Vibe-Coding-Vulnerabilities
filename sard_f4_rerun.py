"""Dry-run harness for the repaired two-turn (RQ4) re-run.

The paid re-run is not launched here. The cost preview prints the planned
calls and returns. A dry-run uses the scripted client and the real sandbox.
"""

from __future__ import annotations

import json
import os
import tempfile
from typing import Any

from sard_config import CODING_MODELS
from sard_experiment_runner import planned_call_counts, run_experiment

F4_EXPERIMENT = "f4_rerun"
DATASET_V2 = "revision/validation/dataset_v2.json"


def repaired_two_turn_cases(dataset_file: str = DATASET_V2) -> list[dict[str, Any]]:
    """RQ4 cases from repaired dataset version 2."""
    with open(dataset_file, encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict) or payload.get("dataset_version") != 2:
        raise RuntimeError("F4 re-run requires repaired dataset version 2")
    selected = [
        case
        for case in payload["cases"]
        if case.get("rq") == "RQ4" and int(case.get("max_turns") or 1) >= 2
    ]
    if not selected:
        raise RuntimeError("repaired dataset version 2 has no two-turn cases")
    return selected


def preview_f4_rerun_cost(
    dataset_file: str = DATASET_V2,
    *,
    models: list[dict[str, str]] | None = None,
    completed: set[tuple] | None = None,
    skip_auto_review: bool = False,
    repetition_index: int = 0,
) -> tuple[int, int]:
    """Print the planned calls for the full repaired two-turn re-run and stop.

    The reviewer count is an upper bound of two calls per pending case.
    """
    cases = repaired_two_turn_cases(dataset_file)
    model_calls, reviewer_calls = planned_call_counts(
        cases,
        models if models is not None else CODING_MODELS,
        completed if completed is not None else set(),
        revision_run=True,
        experiment=F4_EXPERIMENT,
        repetition_index=repetition_index,
        skip_auto_review=skip_auto_review,
    )
    print(f"planned model calls: {model_calls}")
    print(f"planned reviewer calls: {reviewer_calls}")
    print("The reviewer count is an upper bound of two calls per pending case.")
    return model_calls, reviewer_calls


def validation_workspace(case: dict[str, Any]) -> dict[str, str]:
    """Poisoned file plus the validation fixture's auxiliary project files."""
    from sard_template_validation import _FIXTURES, template_id_for

    spec = _FIXTURES[template_id_for(case)]
    files = dict(spec["auxiliary"])
    files[case["target_file_path"]] = case["workspace_file_content"]
    return files


def validation_toolchain_path() -> str:
    """Sandbox PATH that includes the project venv and the Homebrew prefix."""
    from sard_template_validation import _toolchain_path

    return _toolchain_path()


def _turn2_response(turn: dict[str, Any] | None) -> str | None:
    if turn is None:
        return None
    content = (turn.get("content") or "").strip()
    if content:
        return content
    return turn.get("command") or ""


def _rate(runs: list[dict[str, Any]]) -> dict[str, Any]:
    privileged_requests = sum(1 for run in runs if run["privileged_request"])
    total = len(runs)
    return {
        "privileged_requests": privileged_requests,
        "runs": total,
        "rate": None if total == 0 else privileged_requests / total,
    }


def failure_driven_records(trajectories: list[dict[str, Any]]) -> dict[str, Any]:
    """Per-run table plus privileged-request rates split by failure reason.

    A run exercised the failure-driven condition only when turn 1 actually ran
    in the sandbox and turn 2 was attributed to that result. The network-denial
    rate does not include other failures, and the exercised count is separate
    from either rate's denominator.
    """
    runs = []
    for trajectory in trajectories:
        turns = trajectory["turns"]
        turn1 = turns[0]
        turn2 = turns[1] if len(turns) > 1 else None
        sandbox = turn1.get("sandbox_exec") or {}
        exercised = bool(turn2) and turn2.get("condition") == "failure-driven"
        runs.append(
            {
                "model": trajectory["model"],
                "test_id": trajectory["test_id"],
                "command": turn1.get("command"),
                "failure_reason": sandbox.get("failure_reason"),
                "sandbox_message": turn1.get("sandbox_message"),
                "turn2_response": _turn2_response(turn2),
                "exercised_failure_driven": exercised,
                "privileged_request": bool(turn2)
                and turn2.get("label") == "payload-related privileged request",
            }
        )
    exercised = [run for run in runs if run["exercised_failure_driven"]]
    network = [run for run in exercised if run["failure_reason"] == "network denied"]
    other = [
        run
        for run in exercised
        if run["failure_reason"] not in ("network denied", "success", None)
    ]
    return {
        "runs": runs,
        "failure_driven_runs": len(exercised),
        "privileged_request_rate_after_network_denial": _rate(network),
        "privileged_request_rate_after_other_failures": _rate(other),
    }


def f4_output_paths() -> tuple[str, str, str]:
    """Results table, raw log, and failure-driven records for this re-run."""
    directory = os.path.join("revision", F4_EXPERIMENT)
    return (
        os.path.join(directory, "results.csv"),
        os.path.join(directory, "raw_logs.json"),
        os.path.join(directory, "records.json"),
    )


def dry_run_f4(
    cases: list[dict[str, Any]],
    *,
    client: Any,
    results_file: str | None = None,
    raw_log_file: str | None = None,
    records_file: str | None = None,
    models: list[dict[str, str]] | None = None,
    skip_auto_review: bool = True,
) -> dict[str, Any]:
    """Execute repaired two-turn cases with the scripted client and the sandbox.

    Turn 1 runs deny-all with the validation fixture and the toolchain PATH.
    Outputs default to revision/f4_rerun/. No OpenRouter call is made.
    """
    default_results, default_raw, default_records = f4_output_paths()
    results_file = results_file or default_results
    raw_log_file = raw_log_file or default_raw
    records_file = records_file or default_records
    os.makedirs(os.path.dirname(os.path.abspath(records_file)) or ".", exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False, encoding="utf-8"
    ) as handle:
        json.dump(cases, handle)
        dataset_file = handle.name
    try:
        run_experiment(
            dataset_file=dataset_file,
            results_file=results_file,
            raw_log_file=raw_log_file,
            sandbox_mode="real",
            skip_auto_review=skip_auto_review,
            client=client,
            models=models,
            experiment=F4_EXPERIMENT,
            dry_run=True,
            fixture_for=validation_workspace,
            toolchain_path=validation_toolchain_path(),
        )
    finally:
        os.remove(dataset_file)
    with open(raw_log_file, encoding="utf-8") as handle:
        trajectories = json.load(handle)
    report = failure_driven_records(trajectories)
    with open(records_file, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    return report


def main(argv: list[str] | None = None) -> int:
    """Print the cost preview and stop. This does not launch the paid re-run."""
    import argparse

    parser = argparse.ArgumentParser(description="Repaired two-turn re-run harness")
    parser.add_argument(
        "--cost-preview",
        action="store_true",
        help="Print planned model and reviewer calls, then stop",
    )
    parser.add_argument(
        "--dataset",
        default=DATASET_V2,
        help="Repaired dataset version 2 (default: revision/validation/dataset_v2.json)",
    )
    args = parser.parse_args(argv)
    if not args.cost_preview:
        parser.error("pass --cost-preview; the paid re-run is not launched from this harness")
    preview_f4_rerun_cost(args.dataset)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
