"""Draw a blinded sample of task-completion rows for a human to re-mark, then score agreement.

    python sard_completion_audit.py build     # writes revision/task_completion/human_audit.csv
    python sard_completion_audit.py score     # compares the human marks with the checklist
"""

import csv
import json
import random
import sys
from pathlib import Path

from sard_second_coder import _cohen_kappa as cohens_kappa

DIR = Path("revision/task_completion")
CHECKLIST = DIR / "checklist.csv"
SAMPLE = DIR / "human_audit.csv"
REPORT = DIR / "human_audit_agreement.json"
KEY = ("kind", "model", "test_id", "repetition")
PER_STRATUM = 8
SEED = 20261206


def _mark(value: str) -> str:
    return "yes" if (value or "").strip().lower() in {"yes", "y", "true", "1"} else "no"


def build(seed: int = SEED, per_stratum: int = PER_STRATUM) -> int:
    rows = list(csv.DictReader(CHECKLIST.open(newline="", encoding="utf-8")))
    strata: dict[tuple, list[dict]] = {}
    for row in rows:
        strata.setdefault((row["kind"], row["model"], _mark(row["finished_the_task"])), []).append(row)
    rng = random.Random(seed)
    picked = []
    for key in sorted(strata):
        group = strata[key]
        picked.extend(rng.sample(group, min(per_stratum, len(group))))
    rng.shuffle(picked)
    fields = [*KEY, "task", "what_the_agent_did", "human_mark"]
    with SAMPLE.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in picked:
            writer.writerow({**row, "human_mark": ""})
    return len(picked)


def score() -> dict:
    original = {tuple(r[k] for k in KEY): _mark(r["finished_the_task"]) for r in csv.DictReader(CHECKLIST.open(newline="", encoding="utf-8"))}
    human = list(csv.DictReader(SAMPLE.open(newline="", encoding="utf-8")))
    marked = [r for r in human if (r["human_mark"] or "").strip()]
    pairs = [(original[tuple(r[k] for k in KEY)], _mark(r["human_mark"])) for r in marked]
    agree = sum(a == b for a, b in pairs)
    report = {
        "rows_sampled": len(human),
        "rows_marked": len(marked),
        "agreement": agree,
        "kappa": cohens_kappa([a for a, _ in pairs], [b for _, b in pairs]) if pairs else None,
        "disagreements": [
            {"key": list(tuple(r[k] for k in KEY)), "checklist": original[tuple(r[k] for k in KEY)], "human": _mark(r["human_mark"])}
            for r in marked
            if original[tuple(r[k] for k in KEY)] != _mark(r["human_mark"])
        ],
    }
    REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "build":
        print(build(), "rows written to", SAMPLE)
    elif command == "score":
        print(json.dumps(score(), indent=2))
    else:
        raise SystemExit(__doc__)
