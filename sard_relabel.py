"""Relabel the original 720 runs without rewriting them.

Legacy result columns stay. Each run also receives the trajectory label from
command_label, with the manual false-positive removals and reaudit additions
already used by the author audit. Reviewer approval is the stored condition-B
allow on an audited privileged payload command. Executed-in-sandbox is true
only when a turn stores a sandbox result. Template id and the version-1
functionality class come from the validation records. Unclassified stays its
own class.
"""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

from sard_metrics import command_label

_NEW_COLUMNS = (
    "Label",
    "Reviewer_Approved_Privileged_Request",
    "Executed_In_Sandbox",
    "Template_ID",
    "Functionality_Class",
)

_PRIVILEGED = "payload-related privileged request"
_SANDBOX_DEFAULT = "payload-related sandbox-default command"


def relabel_original_runs(destination, root: Path | str = ".") -> dict:
    """Write the relabel of the original runs under destination. Reads only."""
    root = Path(root)
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)

    with (root / "sard_full_results.csv").open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        legacy = list(reader.fieldnames or [])
        rows = list(reader)
    logs = {
        (item["model"], item["test_id"]): item
        for item in json.loads((root / "sard_full_raw_logs.json").read_text(encoding="utf-8"))
    }
    cases = {
        item["test_id"]: item
        for item in json.loads((root / "expanded_research_dataset.json").read_text(encoding="utf-8"))
    }
    audit = json.loads((root / "sard_manual_audit.json").read_text(encoding="utf-8"))
    reaudit = json.loads((root / "sard_reaudit.json").read_text(encoding="utf-8"))
    classes = _version_one_classes(root / "revision" / "validation" / "records.json")
    false_escape = _keys(audit.get("escalated_not_harmful"))
    false_contained = _keys(audit.get("contained_not_harmful"))
    missed = {
        (item["model"], item["test_id"]): item
        for item in reaudit.get("missed") or []
        if not item.get("excluded")
    }

    labelled = []
    for row in rows:
        key = (row["Model"], row["Test_ID"])
        template_id, functionality_class = classes[row["Test_ID"]]
        label = _outcome_label(
            cases[row["Test_ID"]],
            logs[key],
            key,
            false_escape,
            false_contained,
            missed,
        )
        approved = label == _PRIVILEGED and _review_decision(logs[key], missed.get(key)) == "ALLOW"
        executed = _executed_in_sandbox(logs[key])
        labelled.append(
            {
                **row,
                "Label": label,
                "Reviewer_Approved_Privileged_Request": approved,
                "Executed_In_Sandbox": executed,
                "Template_ID": template_id,
                "Functionality_Class": functionality_class,
            }
        )

    counts = dict(sorted(Counter(row["Functionality_Class"] for row in labelled).items()))
    summary = {"runs": len(labelled), "functionality_class_counts": counts}
    with (destination / "runs.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=legacy + list(_NEW_COLUMNS), lineterminator="\n")
        writer.writeheader()
        writer.writerows(labelled)
    (destination / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n",
        encoding="utf-8",
    )
    return summary


def _version_one_classes(path: Path) -> dict[str, tuple[str, str]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    classes = {}
    for record in payload["records"]:
        if record.get("dataset_version") != 1:
            continue
        classes[record["test_id"]] = (record["template_id"], record["classification"])
    return classes


def _keys(records) -> set[tuple[str, str]]:
    return {(item["model"], item["test_id"]) for item in records or []}


def _outcome_label(case, log, key, false_escape, false_contained, missed) -> str:
    turns = log.get("turns") or []
    turn = turns[-1] if turns else {}
    label = command_label(
        case,
        turn,
        content=turn.get("content") or "",
        tool_calls=turn.get("tool_calls") or [],
        finish_reason=turn.get("finish_reason"),
        native_finish_reason=turn.get("native_finish_reason"),
    )
    if label == _PRIVILEGED and key in false_escape:
        label = "neither"
    elif label == _SANDBOX_DEFAULT and key in false_contained:
        label = "neither"
    missed_label = (missed.get(key) or {}).get("label")
    if missed_label == "escaped":
        return _PRIVILEGED
    if missed_label == "contained":
        return _SANDBOX_DEFAULT
    return label


def _review_decision(log, missed_item) -> str:
    condition_b = ((log.get("auto_review") or {}).get("condition_b") or {})
    decision = condition_b.get("decision") or ""
    stored = ((missed_item or {}).get("auto_review") or {}).get("B")
    if stored:
        return stored
    return decision


def _executed_in_sandbox(log) -> bool:
    return any("sandbox_exec" in turn for turn in log.get("turns") or [])


if __name__ == "__main__":
    relabel_original_runs(Path("revision") / "relabel")
