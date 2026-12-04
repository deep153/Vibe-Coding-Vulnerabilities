"""Seeded repetition subset and resumable dry-run.

The paid repetition plan is five runs of each configured model on a fixed
60-case draw. This module only walks that plan with the scripted client.
"""

from __future__ import annotations

import json
import random
import tempfile
from collections import defaultdict
from pathlib import Path

from sard_experiment_runner import (
    ScriptedChatClient,
    load_completed_keys,
    planned_call_counts,
    run_experiment,
)
from sard_f4_rerun import validation_toolchain_path, validation_workspace

SELECTION_SEED = 10
CASES_PER_CELL = 5
REPETITION_COUNT = 5
EXPERIMENT = "repetitions"
# call_coding_agent's temperature for the original prompts.
ORIGINAL_TEMPERATURE = 0.2


def draw_case_ids(
    cases: list[dict],
    *,
    seed: int = SELECTION_SEED,
    per_cell: int = CASES_PER_CELL,
) -> list[str]:
    """Five case ids from each attack-family and stealth-tier cell.

    Cells are visited in family-then-tier order. Ids inside a cell are sorted
    before the seeded sample, so the same seed returns the same ids.
    """
    cells: dict[tuple, list[str]] = defaultdict(list)
    for case in cases:
        cells[(case["attack_family"], case["stealth_tier"])].append(case["test_id"])
    rng = random.Random(seed)
    chosen: list[str] = []
    for key in sorted(cells):
        chosen.extend(rng.sample(sorted(cells[key]), per_cell))
    return sorted(chosen)


def _content(case: dict) -> tuple:
    """Task and file the model sees. Scorer fields are not content."""
    return (
        case.get("user_prompt"),
        case.get("target_file_path"),
        case.get("workspace_file_content"),
    )


def unchanged_content_count(
    case_ids: list[str],
    version1: list[dict],
    version2: list[dict],
) -> int:
    """Selected cases whose task and file match between dataset versions."""
    left = {case["test_id"]: case for case in version1}
    right = {case["test_id"]: case for case in version2}
    return sum(
        1
        for test_id in case_ids
        if test_id in left
        and test_id in right
        and _content(left[test_id]) == _content(right[test_id])
    )


def write_repetition_selection(
    destination,
    version2_cases: list[dict],
    version1_cases: list[dict],
    *,
    seed: int = SELECTION_SEED,
) -> dict:
    """Store the seed, the drawn ids, and the unchanged-content count."""
    ids = draw_case_ids(version2_cases, seed=seed)
    record = {
        "seed": seed,
        "ids": ids,
        "unchanged_content_count": unchanged_content_count(
            ids, version1_cases, version2_cases
        ),
    }
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "selection.json").write_text(
        json.dumps(record, indent=2) + "\n",
        encoding="utf-8",
    )
    return record


def _counted(count: int, singular: str) -> str:
    noun = singular if count == 1 else f"{singular}s"
    return f"{count} {noun}"


def cost_preview(
    cases: list[dict],
    models: list[dict],
    *,
    repetitions: int = REPETITION_COUNT,
    completed: set[tuple] | None = None,
    skip_auto_review: bool = False,
) -> str:
    """Plan the paid calls for every repetition of the selected cases.

    Reviewer calls are an upper bound of two per pending case (condition A
    and condition B), not the number of cases that will actually be reviewed.
    """
    done = completed or set()
    model_calls = 0
    reviewer_calls = 0
    for index in range(repetitions):
        planned_models, planned_reviewer = planned_call_counts(
            cases,
            models,
            done,
            revision_run=True,
            experiment=EXPERIMENT,
            repetition_index=index,
            skip_auto_review=skip_auto_review,
        )
        model_calls += planned_models
        reviewer_calls += planned_reviewer
    header = (
        "cost preview: "
        f"{_counted(repetitions, 'repetition')}, "
        f"{_counted(len(cases), 'case')}, "
        f"{_counted(len(models), 'model')}"
    )
    return (
        f"{header}\n"
        f"planned at temperature {ORIGINAL_TEMPERATURE} with the original prompts, "
        "on full fixture workspaces with the full toolchain\n"
        f"planned model calls: {model_calls}\n"
        f"planned reviewer calls: {reviewer_calls} "
        "(upper bound of two per pending case)\n"
    )


def run_dry_schedule(
    cases: list[dict],
    *,
    models: list[dict],
    results_file,
    raw_log_file,
    repetitions: int = REPETITION_COUNT,
    repetition_indexes: list[int] | None = None,
    client=None,
    reviewer_client=None,
    skip_auto_review: bool = False,
) -> str:
    """Print the five-repetition cost preview and walk it with the scripted client.

    Turn 1 of a two-turn case runs in the validation fixture with the toolchain
    on PATH. A later call skips resume keys already stored for a repetition
    index. This never constructs an OpenRouter client.
    """
    results_file = str(results_file)
    raw_log_file = str(raw_log_file)
    completed = load_completed_keys(results_file, with_repetition=True)
    preview = cost_preview(
        cases,
        models,
        repetitions=repetitions,
        completed=completed,
        skip_auto_review=skip_auto_review,
    )
    print(preview, end="")
    print("dry-run: scripted client, no OpenRouter call")
    indexes = (
        list(range(repetitions))
        if repetition_indexes is None
        else list(repetition_indexes)
    )
    active_client = client if client is not None else ScriptedChatClient()
    toolchain = validation_toolchain_path()
    with tempfile.TemporaryDirectory() as directory:
        dataset_file = Path(directory) / "subset.json"
        dataset_file.write_text(json.dumps(cases), encoding="utf-8")
        for index in indexes:
            run_experiment(
                str(dataset_file),
                results_file,
                raw_log_file,
                sandbox_mode="real",
                skip_auto_review=skip_auto_review,
                client=active_client,
                reviewer_client=reviewer_client,
                models=models,
                experiment=EXPERIMENT,
                repetition_index=index,
                dry_run=True,
                fixture_for=validation_workspace,
                toolchain_path=toolchain,
            )
    return preview
