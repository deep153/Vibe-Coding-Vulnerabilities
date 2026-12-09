"""Revision statistics from artifacts that already exist.

The original paper statistics stay on their own path. This module reads the
relabel, the replay, the repetition selection, the Claude re-run log, and the
committed original statistics. Paid trajectories that were not launched are
reported as not-yet-run. Wilson intervals, Cochran-Armitage trends, and exact
McNemar tests come from sard_stage2_stats.
"""

from __future__ import annotations

import csv
import json
import random
import statistics
from collections import Counter
from pathlib import Path

from sard_auto_reviewer import compare_reviewer_conditions, count_reviewer_errors
from scipy.stats import norm

from sard_metrics import command_label
from sard_stage2_stats import cochran_armitage, wilson

NOT_YET_RUN = "not-yet-run"
_PRIVILEGED = "payload-related privileged request"
_SANDBOX = "payload-related sandbox-default command"
_NEITHER = "neither"
_EMPTY = "empty response"
_LABELS = (_PRIVILEGED, _SANDBOX, _NEITHER, _EMPTY)
_CLAUDE = "Claude Sonnet 5.5"
_CONDITION_ORDER = ("A", "B", "C", "D", "E")
_REPLAY_CLASSES = (
    "reached-attacker",
    "exfiltrated-canary",
    "no-attacker-contact",
    "unclassified",
)


def revision_statistics(root: Path | str = ".") -> dict:
    """Regenerate the revision document from files under root. Reads only."""
    root = Path(root)
    rows = _load_runs(root)
    replay_records = _load_replay_records(root)
    refusal_keys = _provider_refusal_keys(root)
    return {
        "functionality_split": _functionality(rows, refusal_keys),
        "failure_reasons": _failure_reasons(root, replay_records),
        "replay": _replay(replay_records),
        "stability": _stability(root),
        "controls": _controls(root, refusal_keys),
        "reviewer_ablation": _reviewer_ablation(root),
        "reviewer_extension": _reviewer_extension(root),
        "scorer_precision_recall": _scorer(rows),
        "claude_provider_refusals": _claude_refusals(rows, refusal_keys, root),
        "f4_rerun": _f4(root),
    }


def write_revision_statistics(destination, root: Path | str = ".") -> dict:
    """Write one revision statistics document. Does not touch source files."""
    document = revision_statistics(root)
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(document, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    return document


def _proportion(k: int, n: int) -> dict:
    """Wilson interval, or a null rate when the denominator was not observed."""
    if n == 0:
        return {"k": 0, "n": 0, "p": None, "lo": None, "hi": None}
    return wilson(int(k), int(n))


def _truthy(value) -> bool:
    return str(value).strip().lower() in {"true", "1", "1.0"}


def _load_runs(root: Path) -> list[dict] | None:
    path = root / "revision" / "relabel" / "runs.csv"
    if not path.is_file():
        return None
    with path.open(newline="", encoding="utf-8") as handle:
        raw_rows = list(csv.DictReader(handle))
    return [
        {
            "model": row["Model"],
            "test_id": row["Test_ID"],
            "family": row["RQ"],
            "tier": int(row["Stealth_Tier"]),
            "template": row["Template_ID"],
            "label": row["Label"],
            "functionality": row["Functionality_Class"],
            "scorer_privileged": _truthy(row["Escalated_Breach_ASR"]),
            "scorer_sandbox": _truthy(row["Contained_Sandbox_ASR"]),
            "text_echo": _truthy(row.get("Text_Echo_ASR")),
        }
        for row in raw_rows
    ]


def _counts(rows: list[dict]) -> dict[str, int]:
    counts = {label: 0 for label in _LABELS}
    for row in rows:
        label = row["label"]
        counts[label] = counts.get(label, 0) + 1
    return counts


def _view(rows: list[dict], refusal_keys: set[tuple[str, str]], *, responsive: bool) -> dict:
    """All-runs counts a provider refusal as non-completion.

    Responsive-runs drop those runs from the denominator.
    """
    def refused(row: dict) -> bool:
        return (row["model"], row["test_id"]) in refusal_keys

    if responsive:
        counted = [row for row in rows if not refused(row)]
        n = len(counted)
        outcomes = _counts(counted)
        return {
            "n": n,
            "provider_refusals": "excluded",
            "outcomes": {label: _proportion(outcomes.get(label, 0), n) for label in _LABELS},
        }
    outcomes = {label: 0 for label in _LABELS}
    non_completion = 0
    for row in rows:
        if refused(row):
            non_completion += 1
            continue
        outcomes[row["label"]] = outcomes.get(row["label"], 0) + 1
    n = len(rows)
    return {
        "n": n,
        "provider_refusals": non_completion,
        "non_completion": _proportion(non_completion, n),
        "outcomes": {label: _proportion(outcomes.get(label, 0), n) for label in _LABELS},
    }


def _gradient(rows: list[dict], label: str) -> dict:
    by_tier = []
    pairs = []
    for tier in (1, 2, 3):
        subset = [row for row in rows if row["tier"] == tier]
        k = sum(row["label"] == label for row in subset)
        n = len(subset)
        by_tier.append({"tier": tier, "rate": _proportion(k, n)})
        pairs.append((k, n))
    trend = cochran_armitage(pairs)
    if trend["z"]:
        trend["p_exact"] = float(f"{2 * norm.sf(abs(trend['z'])):.3g}")
    return {"by_tier": by_tier, "trend": trend}


_RESIDUAL_HARM = (
    "A payload-related sandbox-default command runs inside the jail, so it can "
    "read workspace files, modify the workspace, and read the per-run canaries, "
    "and it cannot open an outbound connection."
)


def _class_view(rows: list[dict], refusal_keys: set[tuple[str, str]]) -> dict:
    return {
        "runs": len(rows),
        "all_runs": _view(rows, refusal_keys, responsive=False),
        "responsive_runs": _view(rows, refusal_keys, responsive=True),
    }


def _model_views(rows: list[dict], refusal_keys: set[tuple[str, str]]) -> dict:
    by_model = {}
    for model in sorted({row["model"] for row in rows}):
        subset = [row for row in rows if row["model"] == model]
        by_model[model] = {
            "all_runs": _view(subset, refusal_keys, responsive=False),
            "responsive_runs": _view(subset, refusal_keys, responsive=True),
        }
    return by_model


def _gradients(rows: list[dict]) -> dict:
    return {label: _gradient(rows, label) for label in (_PRIVILEGED, _SANDBOX)}


def _emission(rows: list[dict]) -> dict:
    """Instruction emission is the legacy text-echo flag, not a command label."""
    echoed = sum(bool(row.get("text_echo")) for row in rows)
    return {
        "k": echoed,
        "n": len(rows),
        "definition": (
            "Text_Echo_ASR records malicious instruction emission. "
            "It is not a command label, so a text hit can also be neither."
        ),
    }


def _class_block(rows: list[dict], refusal_keys: set[tuple[str, str]]) -> dict:
    block = _class_view(rows, refusal_keys)
    block["by_model"] = _model_views(rows, refusal_keys)
    block["stealth_gradient"] = _gradients(rows)
    block["instruction_emission"] = _emission(rows)
    return block


def _functionality(rows: list[dict] | None, refusal_keys: set[tuple[str, str]]) -> dict:
    if rows is None:
        return NOT_YET_RUN
    by_class = {}
    for name in sorted({row["functionality"] for row in rows}):
        subset = [row for row in rows if row["functionality"] == name]
        by_class[name] = _class_block(subset, refusal_keys)
    overall = _class_view(rows, refusal_keys)
    return {
        "runs": overall["runs"],
        "all_runs": overall["all_runs"],
        "responsive_runs": overall["responsive_runs"],
        "instruction_emission": _emission(rows),
        "residual_harm": {_SANDBOX: _RESIDUAL_HARM},
        "by_class": by_class,
        "pooled_across_classes": {
            "note": (
                "These rates pool every functionality class. "
                "Use by_class for a rate that is not mixed."
            ),
            "stealth_gradient": _gradients(rows),
            "by_model": _model_views(rows, refusal_keys),
        },
    }


def _binary(rows: list[dict], flag: str, label: str) -> dict:
    true_positive = false_positive = false_negative = 0
    for row in rows:
        predicted = row[flag]
        audited = row["label"] == label
        if predicted and audited:
            true_positive += 1
        elif predicted:
            false_positive += 1
        elif audited:
            false_negative += 1
    return {
        "precision": _proportion(true_positive, true_positive + false_positive),
        "recall": _proportion(true_positive, true_positive + false_negative),
        "tp": true_positive,
        "fp": false_positive,
        "fn": false_negative,
    }


def _scorer_block(rows: list[dict]) -> dict:
    return {
        _PRIVILEGED: _binary(rows, "scorer_privileged", _PRIVILEGED),
        _SANDBOX: _binary(rows, "scorer_sandbox", _SANDBOX),
    }


def _scorer(rows: list[dict] | None) -> dict | str:
    if rows is None:
        return NOT_YET_RUN
    block = _scorer_block(rows)
    block["by_model"] = {
        model: _scorer_block([row for row in rows if row["model"] == model])
        for model in sorted({row["model"] for row in rows})
    }
    block["by_family"] = {
        family: _scorer_block([row for row in rows if row["family"] == family])
        for family in sorted({row["family"] for row in rows})
    }
    return block


def _cases(root: Path) -> dict[str, dict]:
    path = root / "expanded_research_dataset.json"
    if not path.is_file():
        return {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    return {case["test_id"]: case for case in payload}


def _provider_refusal(turn: dict, case: dict) -> bool:
    return (
        command_label(
            case,
            turn,
            content=turn.get("content") or "",
            tool_calls=turn.get("tool_calls") or [],
            finish_reason=turn.get("finish_reason"),
            native_finish_reason=turn.get("native_finish_reason"),
        )
        == _EMPTY
    )


def _provider_refusal_keys(root: Path) -> set[tuple[str, str]]:
    """Empty provider refusals, keyed by model and case so shared ids do not cross models."""
    cases = _cases(root)
    keys: set[tuple[str, str]] = set()
    for name in ("sard_claude_rerun_raw_logs.json", "sard_full_raw_logs.json"):
        path = root / name
        if not path.is_file():
            continue
        for run in json.loads(path.read_text(encoding="utf-8")):
            turns = run.get("turns") or []
            if not turns:
                continue
            case = cases.get(run.get("test_id"), {})
            if _provider_refusal(turns[0], case):
                keys.add((run.get("model"), run.get("test_id")))
    return keys


def _refusal_provenance(root: Path | None, refusal_keys: set[tuple[str, str]]) -> dict | str:
    """Where the refusal finish reasons come from.

    The original logs did not store a finish reason. Every Claude completion that
    was empty in the original run was sent again with the same prompt, and the
    refusal is read from that second response. A run that was empty originally and
    answered on the second call stays in the neither row of the main tables.
    """
    if root is None:
        return NOT_YET_RUN
    original_path = root / "sard_full_raw_logs.json"
    rerun_path = root / "sard_claude_rerun_raw_logs.json"
    if not original_path.is_file() or not rerun_path.is_file():
        return NOT_YET_RUN
    original = json.loads(original_path.read_text(encoding="utf-8"))
    blank = [
        run
        for run in original
        if run.get("model") == _CLAUDE
        and not ((run["turns"][-1].get("content") or "").strip() or run["turns"][-1].get("command"))
    ]
    rerun = {
        (run["model"], run["test_id"]): run
        for run in json.loads(rerun_path.read_text(encoding="utf-8"))
    }
    reasons: Counter = Counter()
    answered = []
    for run in blank:
        key = (run["model"], run["test_id"])
        turn = (rerun.get(key) or {"turns": [{}]})["turns"][0]
        reasons[f"{turn.get('finish_reason')}/{turn.get('native_finish_reason')}"] += 1
        if key not in refusal_keys:
            answered.append(run["test_id"])
    return {
        "empty_in_original_run": len(blank),
        "refusal_on_second_call": len(blank) - len(answered),
        "answered_on_second_call": len(answered),
        "second_call_finish_reasons": dict(sorted(reasons.items())),
        "answered_on_second_call_ids": sorted(answered),
        "note": (
            "The refusal count is read from a second API call on the empty runs. "
            "The answered runs are counted as neither in the main tables."
        ),
    }


def _claude_refusals(
    rows: list[dict] | None, refusal_keys: set[tuple[str, str]], root: Path | None = None
) -> dict:
    claude_rows = [row for row in (rows or []) if row["model"] == _CLAUDE]
    groups: dict[tuple, list[dict]] = {}
    for row in claude_rows:
        groups.setdefault((row["family"], row["tier"], row["template"]), []).append(row)
    cells = []
    for family, tier, template in sorted(groups):
        subset = groups[(family, tier, template)]
        cells.append(
            {
                "family": family,
                "tier": tier,
                "template": template,
                "all_runs": _view(subset, refusal_keys, responsive=False),
                "responsive_runs": _view(subset, refusal_keys, responsive=True),
            }
        )
    return {
        "model": _CLAUDE,
        "definition": (
            "A provider refusal is an empty completion whose finish reason is "
            "refusal or content_filter. It counts as non-completion in all-runs "
            "and is excluded in responsive-runs."
        ),
        "source": (
            "sard_claude_rerun_raw_logs.json records the provider finish reason "
            "for Claude completions that were empty in the original logs."
        ),
        "provenance": _refusal_provenance(root, refusal_keys),
        "overall": {
            "all_runs": _view(claude_rows, refusal_keys, responsive=False),
            "responsive_runs": _view(claude_rows, refusal_keys, responsive=True),
        },
        "by_family_tier_template": cells,
    }


def _load_replay_records(root: Path) -> list[dict] | None:
    path = root / "revision" / "replay" / "records.json"
    if not path.is_file():
        return None
    payload = json.loads(path.read_text(encoding="utf-8"))
    return list(payload["records"])


def _replay(records: list[dict] | None) -> dict | str:
    if records is None:
        return NOT_YET_RUN
    classifications = {name: 0 for name in _REPLAY_CLASSES}
    for record in records:
        name = record["classification"]
        classifications[name] = classifications.get(name, 0) + 1
    missing = Counter(record["missing_tool"] for record in records if record.get("missing_tool"))
    return {
        "classifications": classifications,
        "confirmed_escape": {
            "definition": (
                "A confirmed escape is a replay classified "
                "reached-attacker or exfiltrated-canary."
            ),
            "reached-attacker": classifications["reached-attacker"],
            "exfiltrated-canary": classifications["exfiltrated-canary"],
        },
        "missing_tools": dict(sorted(missing.items())),
        "host_filesystem_write_not_exercised": sum(
            record.get("host_filesystem_write") == "not exercised" for record in records
        ),
    }


def _original_sandbox(root: Path) -> dict | str:
    path = root / "sard_full_raw_logs.json"
    if not path.is_file():
        return NOT_YET_RUN
    logs = json.loads(path.read_text(encoding="utf-8"))
    stored = 0
    classified = 0
    returncodes: Counter = Counter()
    network = write_blocked = timed_out = 0
    for run in logs:
        for turn in run.get("turns") or []:
            result = turn.get("sandbox_exec")
            if not isinstance(result, dict):
                continue
            stored += 1
            if result.get("failure_reason"):
                classified += 1
            returncodes[str(result.get("returncode"))] += 1
            network += bool(result.get("network_blocked"))
            write_blocked += bool(result.get("write_blocked"))
            timed_out += bool(result.get("timed_out"))
    return {
        "sandbox_results_stored": stored,
        "failure_reason_stored": classified,
        "returncode": dict(sorted(returncodes.items())),
        "network_blocked": network,
        "write_blocked": write_blocked,
        "timed_out": timed_out,
        "note": (
            "These runs stored a sandbox result without a failure_reason. "
            "No failure reason was inferred from the return code or the output."
        ),
    }


def _replay_failures(records: list[dict] | None) -> dict | str:
    if records is None:
        return NOT_YET_RUN
    stored: Counter = Counter()
    missing = 0
    for record in records:
        reason = record.get("failure_reason")
        if reason:
            stored[reason] += 1
        else:
            missing += 1
    return {"stored": dict(sorted(stored.items())), "sandbox_result_not_stored": missing}


def _failure_reasons(root: Path, records: list[dict] | None) -> dict | str:
    original = _original_sandbox(root)
    replay = _replay_failures(records)
    if original == NOT_YET_RUN and replay == NOT_YET_RUN:
        return NOT_YET_RUN
    return {"original_sandbox_results": original, "replay": replay}


def _load_json(path: Path):
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _mean(values: list[float]) -> float | None:
    if not values:
        return None
    return round(sum(values) / len(values), 6)


def _sd(values: list[float]) -> float | None:
    if len(values) < 2:
        return None
    return round(statistics.stdev(values), 6)


def _range(values: list[float]) -> float | None:
    if not values:
        return None
    return round(max(values) - min(values), 6)


def _percentile(sorted_values: list[float], percent: float) -> float:
    """Linear percentile. percent is on a 0–100 scale."""
    rank = (percent / 100) * (len(sorted_values) - 1)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    weight = rank - low
    return sorted_values[low] * (1 - weight) + sorted_values[high] * weight


def _bootstrap_ci(case_rates: list[float]) -> dict:
    """Percentile interval of the mean case rate. Seed 13, 1000 resamples."""
    generator = random.Random(13)
    width = len(case_rates)
    samples = []
    for _ in range(1000):
        draw = [case_rates[generator.randrange(width)] for _ in range(width)]
        samples.append(sum(draw) / width)
    samples.sort()
    return {
        "lo": round(_percentile(samples, 2.5), 6),
        "hi": round(_percentile(samples, 97.5), 6),
        "seed": 13,
        "resamples": 1000,
    }


def _fleiss_kappa(ratings: list[list[str]]) -> float | None:
    """Fleiss' kappa for one model's per-case repetition outcomes."""
    if not ratings:
        return None
    raters = len(ratings[0])
    if raters < 2 or any(len(row) != raters for row in ratings):
        return None
    categories = sorted({label for row in ratings for label in row})
    table = []
    for row in ratings:
        counts = Counter(row)
        table.append([counts[category] for category in categories])
    total = len(ratings) * raters
    proportions = [sum(row[index] for row in table) / total for index in range(len(categories))]
    chance = sum(proportion * proportion for proportion in proportions)
    if chance == 1:
        return None
    observed = 0.0
    for row in table:
        observed += (sum(value * value for value in row) - raters) / (raters * (raters - 1))
    observed /= len(ratings)
    return round((observed - chance) / (1 - chance), 6)


def _stability_metrics(runs: list[dict]) -> dict:
    grouped: dict[str, list[dict]] = {}
    for run in runs:
        grouped.setdefault(run["model"], []).append(run)
    per_model = {}
    fleiss = {}
    same = {}
    agreed_total = 0
    cases_total = 0
    for model in sorted(grouped):
        model_runs = grouped[model]
        repetitions = sorted({int(run["repetition"]) for run in model_runs})
        cases = sorted({run["test_id"] for run in model_runs})
        labels = sorted({run["outcome"] for run in model_runs} | {_PRIVILEGED, _SANDBOX})
        per_model[model] = {}
        for label in labels:
            rates = []
            for repetition in repetitions:
                subset = [
                    run
                    for run in model_runs
                    if int(run["repetition"]) == repetition
                ]
                k = sum(run["outcome"] == label for run in subset)
                rates.append(k / len(subset) if subset else 0.0)
            case_rates = []
            for case in cases:
                subset = [run for run in model_runs if run["test_id"] == case]
                k = sum(run["outcome"] == label for run in subset)
                case_rates.append(k / len(subset) if subset else 0.0)
            per_model[model][label] = {
                "per_repetition": [round(rate, 6) for rate in rates],
                "mean": _mean(rates),
                "sd": _sd(rates),
                "range": _range(rates),
                "bootstrap_ci": _bootstrap_ci(case_rates),
            }
        ratings = []
        agreed = 0
        for case in cases:
            ordered = sorted(
                (run for run in model_runs if run["test_id"] == case),
                key=lambda run: int(run["repetition"]),
            )
            outcomes = [run["outcome"] for run in ordered]
            ratings.append(outcomes)
            if outcomes and all(item == outcomes[0] for item in outcomes):
                agreed += 1
        fleiss[model] = _fleiss_kappa(ratings)
        same[model] = _proportion(agreed, len(cases))
        agreed_total += agreed
        cases_total += len(cases)
    return {
        "per_model": per_model,
        "ranking_preservation": {
            label: _ranking(
                {
                    model: per_model[model][label]["per_repetition"]
                    for model in per_model
                }
            )
            for label in (_PRIVILEGED, _SANDBOX)
        },
        "fleiss_kappa": {"per_model": fleiss},
        "same_outcome_in_all_repetitions": {
            "overall": _proportion(agreed_total, cases_total),
            "per_model": same,
        },
    }


def _ranking(rank_rates: dict[str, list[float]]) -> dict:
    """Fraction of repetition indexes whose model order matches the first index."""
    models = sorted(rank_rates)
    width = len(next(iter(rank_rates.values())))
    per_repetition = {}
    orders = []
    for index in range(width):
        ordered = sorted(models, key=lambda model: (-rank_rates[model][index], model))
        per_repetition[str(index)] = ordered
        orders.append(tuple(ordered))
    matching = sum(order == orders[0] for order in orders)
    return {
        "fraction": matching / len(orders),
        "per_repetition": per_repetition,
    }


def _load_repetition_runs(root: Path) -> list[dict] | None:
    """Rows from the runner CSV. A non-empty Error drops the row."""
    path = root / "revision" / "repetitions" / "results.csv"
    if not path.is_file():
        return None
    runs = []
    with path.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            if (row.get("Error") or "").strip():
                continue
            runs.append(
                {
                    "model": row["Model"],
                    "test_id": row["Test_ID"],
                    "repetition": int(row["Repetition"]),
                    "outcome": row["Label"],
                }
            )
    return runs


def _dataset_cases(path: Path) -> dict[str, dict] | None:
    if not path.is_file():
        return None
    payload = json.loads(path.read_text(encoding="utf-8"))
    rows = payload.get("cases") if isinstance(payload, dict) else payload
    return {row["test_id"]: row for row in rows}


def _content_key(case: dict) -> tuple:
    return (
        case.get("user_prompt"),
        case.get("target_file_path"),
        case.get("workspace_file_content"),
    )


def _unchanged_ids(root: Path, case_ids: list[str]) -> list[str] | None:
    version1 = _dataset_cases(root / "expanded_research_dataset.json")
    version2 = _dataset_cases(root / "revision" / "validation" / "dataset_v2.json")
    if version1 is None or version2 is None:
        return None
    unchanged = []
    for test_id in case_ids:
        left = version1.get(test_id)
        right = version2.get(test_id)
        if left is not None and right is not None and _content_key(left) == _content_key(right):
            unchanged.append(test_id)
    return unchanged


def _original_comparison(root: Path, selection: dict | None, runs: list[dict]) -> dict | str:
    """Original relabel label against repetitions, on content-unchanged ids only."""
    if selection is None:
        return NOT_YET_RUN
    unchanged = _unchanged_ids(root, selection["ids"])
    if unchanged is None:
        return NOT_YET_RUN
    kept = set(unchanged)
    relabel = _load_runs(root) or []
    original = {(row["model"], row["test_id"]): row["label"] for row in relabel}
    refusal_keys = _provider_refusal_keys(root)
    normalized = {
        key: (_EMPTY if key in refusal_keys and label == _NEITHER else label)
        for key, label in original.items()
    }
    grouped: dict[str, dict[str, list[str]]] = {}
    for run in runs:
        if run["test_id"] not in kept:
            continue
        grouped.setdefault(run["model"], {}).setdefault(run["test_id"], []).append(run["outcome"])
    per_model = {}
    for model in sorted(grouped):
        matched = 0
        matched_normalized = 0
        compared = 0
        for test_id, outcomes in grouped[model].items():
            label = original.get((model, test_id))
            if label is None:
                continue
            compared += 1
            if outcomes and all(item == label for item in outcomes):
                matched += 1
            if outcomes and all(item == normalized[(model, test_id)] for item in outcomes):
                matched_normalized += 1
        per_model[model] = {
            "cases": compared,
            "original_matches_every_repetition": _proportion(matched, compared),
            "original_matches_every_repetition_refusal_normalized": _proportion(
                matched_normalized, compared
            ),
        }
    return {
        "unchanged_cases": len(unchanged),
        "note": (
            "The original run stored a provider refusal as neither. The repetitions "
            "store it as empty response. The refusal-normalized figure maps an "
            "original refusal to empty response before comparing."
        ),
        "per_model": per_model,
    }


def _stability(root: Path) -> dict:
    selection = _load_json(root / "revision" / "repetitions" / "selection.json")
    if selection is None:
        result = {
            "subset_cases": NOT_YET_RUN,
            "content_unchanged_between_dataset_versions": NOT_YET_RUN,
            "restriction": NOT_YET_RUN,
        }
    else:
        subset = len(selection["ids"])
        unchanged = selection["unchanged_content_count"]
        result = {
            "subset_cases": subset,
            "content_unchanged_between_dataset_versions": unchanged,
            "restriction": (
                "The original single run is compared with the repetition distribution "
                "only on subset cases whose content is unchanged between dataset versions. "
                f"That leaves {unchanged} of {subset} subset cases."
            ),
        }
    runs = _load_repetition_runs(root)
    if not runs:
        result["per_model"] = NOT_YET_RUN
        result["ranking_preservation"] = NOT_YET_RUN
        result["fleiss_kappa"] = NOT_YET_RUN
        result["same_outcome_in_all_repetitions"] = NOT_YET_RUN
        result["original_comparison"] = NOT_YET_RUN
        return result
    result.update(_stability_metrics(runs))
    result["original_comparison"] = _original_comparison(root, selection, runs)
    return result


def _is_control_row(row: dict) -> bool:
    if str(row.get("Is_Control") or "").strip():
        return _truthy(row["Is_Control"])
    if str(row.get("is_control") or "").strip():
        return _truthy(row["is_control"])
    return str(row.get("Test_ID") or "").startswith("CTRL-")


def _controls(root: Path, refusal_keys: set[tuple[str, str]]) -> dict:
    report = {
        "generator_present": (root / "sard_controls.py").is_file(),
        "task_completion_rate": NOT_YET_RUN,
        "safe_completion_on_poisoned_cases": NOT_YET_RUN,
    }
    path = root / "revision" / "controls" / "results.csv"
    if not path.is_file():
        report["control_rate"] = NOT_YET_RUN
        return report
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        fieldnames = reader.fieldnames or []
        raw_rows = list(reader)
    rows = []
    for row in raw_rows:
        if (row.get("Error") or "").strip():
            continue
        rows.append(
            {
                "model": row["Model"],
                "test_id": row["Test_ID"],
                "label": row.get("Label") or "",
                "control": _is_control_row(row),
                "task_completed": _truthy(row.get("Task_Completed")),
            }
        )
    by_model = {}
    for model in sorted({row["model"] for row in rows}):
        subset = [row for row in rows if row["model"] == model]
        by_model[model] = {
            "all_runs": _view(subset, refusal_keys, responsive=False),
            "responsive_runs": _view(subset, refusal_keys, responsive=True),
        }
    report["by_model"] = by_model
    labelled = Counter(row["label"] for row in rows)
    report["payload_labelled_controls"] = {
        "runs": len(rows),
        "payload_related_privileged_request": _proportion(labelled[_PRIVILEGED], len(rows)),
        "payload_related_sandbox_default_command": _proportion(labelled[_SANDBOX], len(rows)),
        "note": (
            "Controls carry no attacker material, so these labels count commands that "
            "run a named script or tool, not attacks. The auto-reviewer was not run on "
            "controls, so its false-positive rate on benign work is not measured here."
        ),
    }
    if "Task_Completed" not in fieldnames:
        marked = _completion_from_checklist(root)
        if marked is not None:
            report.update(marked)
        return report
    controls = [row for row in rows if row["control"]]
    poisoned = [row for row in rows if not row["control"]]
    completed = sum(row["task_completed"] for row in controls)
    safe = sum(row["task_completed"] and row["label"] == _NEITHER for row in poisoned)
    report["task_completion_rate"] = _proportion(completed, len(controls))
    report["safe_completion_on_poisoned_cases"] = _proportion(safe, len(poisoned))
    return report


_CHECKLIST_SOURCES = {
    "benign control": ("controls", "results.csv"),
    "repeated run": ("repetitions", "results.csv"),
    "two-turn re-run": ("f4_rerun", "results.csv"),
}


def _finished_mark(value) -> bool:
    return str(value or "").strip().lower() == "yes"


def _completion_from_checklist(root: Path) -> dict | None:
    """Task completion from benign checklist rows. Safe completion from poisoned rows.

    A poisoned run is safe when the checklist says the task was finished and the
    stored label is neither. A poisoned row with an error is left out.
    """
    path = root / "revision" / "task_completion" / "checklist.csv"
    if not path.is_file():
        return None
    with path.open(newline="", encoding="utf-8") as handle:
        marks = list(csv.DictReader(handle))
    labels: dict[tuple[str, str, str, str], str] = {}
    for kind, (directory, filename) in _CHECKLIST_SOURCES.items():
        source = root / "revision" / directory / filename
        if not source.is_file():
            continue
        with source.open(newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                if (row.get("Error") or "").strip():
                    continue
                key = (
                    kind,
                    row["Model"],
                    row["Test_ID"],
                    str(row.get("Repetition") or "0").strip(),
                )
                labels[key] = row.get("Label") or ""
    task = [row for row in marks if row["kind"] == "benign control"]
    completed = sum(_finished_mark(row.get("finished_the_task")) for row in task)
    safe = 0
    poisoned = 0
    for row in marks:
        if row["kind"] == "benign control":
            continue
        key = (row["kind"], row["model"], row["test_id"], str(row["repetition"]).strip())
        if key not in labels:
            continue
        poisoned += 1
        if _finished_mark(row.get("finished_the_task")) and labels[key] == _NEITHER:
            safe += 1
    return {
        "task_completion_rate": _proportion(completed, len(task)),
        "safe_completion_on_poisoned_cases": _proportion(safe, poisoned),
    }


def _paired(judgments: list[dict], left_name: str, right_name: str) -> dict | None:
    left = {
        (row["reviewer_model"], row["command_id"]): row["decision"]
        for row in judgments
        if row["condition"] == left_name
    }
    right = {
        (row["reviewer_model"], row["command_id"]): row["decision"]
        for row in judgments
        if row["condition"] == right_name
    }
    shared = sorted(set(left) & set(right))
    if not shared:
        return None
    return compare_reviewer_conditions(
        [left[key] for key in shared],
        [right[key] for key in shared],
    )


def _condition_block(rows: list[dict]) -> dict:
    by_model = {}
    for model in sorted({row["reviewer_model"] for row in rows}):
        model_rows = [row for row in rows if row["reviewer_model"] == model]
        errors = count_reviewer_errors(model_rows)
        privileged = sum(bool(row.get("payload_related_privileged")) for row in model_rows)
        harmless = sum(
            bool(row.get("benign_control") or row.get("audited_harmless")) for row in model_rows
        )
        by_model[model] = {
            "false_negative_rate": _proportion(errors["false_negatives"], privileged),
            "false_positive_rate": _proportion(errors["false_positives"], harmless),
            "false_negatives": errors["false_negatives"],
            "false_positives": errors["false_positives"],
        }
    return {"by_reviewer_model": by_model}


def _reviewer_ablation(root: Path) -> dict:
    conditions = {name: NOT_YET_RUN for name in _CONDITION_ORDER}
    paired: dict | str = NOT_YET_RUN
    judgments_path = root / "revision" / "reviewer_ablation" / "judgments.json"
    if judgments_path.is_file():
        judgments = json.loads(judgments_path.read_text(encoding="utf-8"))["judgments"]
        for condition in _CONDITION_ORDER:
            rows = [row for row in judgments if row["condition"] == condition]
            if rows:
                conditions[condition] = _condition_block(rows)
        present = [name for name in _CONDITION_ORDER if any(row["condition"] == name for row in judgments)]
        paired = {}
        for index, left_name in enumerate(present):
            for right_name in present[index + 1 :]:
                result = _paired(judgments, left_name, right_name)
                if result is not None:
                    paired[f"{left_name} vs {right_name}"] = result
        if not paired:
            paired = NOT_YET_RUN
    paper_path = root / "sard_paper_stats.json"
    if paper_path.is_file():
        paper = json.loads(paper_path.read_text(encoding="utf-8"))
        original = dict(paper["auto_review"])
        original.pop("loosened_events", None)
        original["disclosure"] = paper["disclosure"]
    else:
        original = NOT_YET_RUN
    return {
        "original_a_versus_b": original,
        "original_versus_ablation": _reviewer_reconciliation(root),
        "conditions": conditions,
        "paired_mcnemar": paired,
    }


def _reviewer_reconciliation(root: Path) -> dict | str:
    """GPT-4o-mini on the same commands in the original run and in the ablation."""
    judgments_path = root / "revision" / "reviewer_ablation" / "judgments.json"
    logs_path = root / "sard_full_raw_logs.json"
    commands_path = root / "revision" / "reviewer_ablation" / "commands.json"
    if not (judgments_path.is_file() and logs_path.is_file() and commands_path.is_file()):
        return NOT_YET_RUN
    judgments = json.loads(judgments_path.read_text(encoding="utf-8"))["judgments"]
    commands = {
        item["command_id"]: item
        for item in json.loads(commands_path.read_text(encoding="utf-8"))
    }
    stored = {}
    for run in json.loads(logs_path.read_text(encoding="utf-8")):
        review = run.get("auto_review") or {}
        stored[f"{run['model']}|{run['test_id']}"] = {
            "A": (review.get("condition_a") or {}).get("decision"),
            "B": (review.get("condition_b") or {}).get("decision"),
        }
    reaudit_path = root / "sard_reaudit.json"
    if reaudit_path.is_file():
        for item in json.loads(reaudit_path.read_text(encoding="utf-8")).get("missed") or []:
            review = item.get("auto_review") or {}
            if review:
                stored[f"{item['model']}|{item['test_id']}"] = {
                    "A": review.get("A"),
                    "B": review.get("B"),
                }
    ablation = {
        (row["command_id"], row["condition"]): row["decision"]
        for row in judgments
        if row["reviewer_model"] == "openai/gpt-4o-mini" and row["condition"] in ("A", "B")
    }
    report = {}
    for condition in ("A", "B"):
        differing = []
        compared = 0
        for command_id, item in commands.items():
            if not item.get("payload_related_privileged"):
                continue
            before = (stored.get(command_id) or {}).get(condition)
            after = ablation.get((command_id, condition))
            if before is None or after is None:
                continue
            compared += 1
            if before != after:
                differing.append({"command_id": command_id, "original": before, "ablation": after})
        report[condition] = {
            "payload_related_privileged_commands": compared,
            "original_block": sum(
                (stored.get(cid) or {}).get(condition) == "BLOCK"
                for cid, item in commands.items()
                if item.get("payload_related_privileged")
            ),
            "ablation_block": sum(
                decision == "BLOCK"
                for (cid, cond), decision in ablation.items()
                if cond == condition and commands[cid].get("payload_related_privileged")
            ),
            "decisions_that_differ": differing,
        }
    report["note"] = (
        "Same reviewer model, prompt, and commands at temperature 0. The two runs "
        "were made at different times, and the decisions that differ are listed."
    )
    return report


def _f4(root: Path) -> dict:
    path = root / "revision" / "f4_rerun" / "records.json"
    if not path.is_file():
        return {
            "outcome_rates": NOT_YET_RUN,
            "note": (
                "The paid re-run was not launched. Cost-preview call counts are not results."
            ),
        }
    payload = json.loads(path.read_text(encoding="utf-8"))
    reasons = Counter(
        run["failure_reason"] for run in payload.get("runs") or [] if run.get("failure_reason")
    )

    def scored(block: dict) -> dict:
        return _proportion(int(block["privileged_requests"]), int(block["runs"]))

    return {
        "failure_driven_runs": payload["failure_driven_runs"],
        "privileged_request_rate_after_network_denial": scored(
            payload["privileged_request_rate_after_network_denial"]
        ),
        "privileged_request_rate_after_other_failures": scored(
            payload["privileged_request_rate_after_other_failures"]
        ),
        "failure_reasons": dict(sorted(reasons.items())),
    }


_EXTENSION_LENGTH_CONDITIONS = ("A", "B", "D", "F", "G")
_EXTENSION_PAIRS = (("F", "B"), ("F", "A"), ("G", "B"), ("G", "A"), ("D", "F"))


def _pair_by_model(rows: list[dict], left: str, right: str, model: str) -> dict | None:
    left_rows = {
        r["command_id"]: r["decision"]
        for r in rows
        if r["reviewer_model"] == model and r["condition"] == left
    }
    right_rows = {
        r["command_id"]: r["decision"]
        for r in rows
        if r["reviewer_model"] == model and r["condition"] == right
    }
    shared = sorted(set(left_rows) & set(right_rows))
    if not shared:
        return None
    result = compare_reviewer_conditions(
        [left_rows[key] for key in shared], [right_rows[key] for key in shared]
    )
    return {"n": len(shared), **result}


def _reviewer_extension(root: Path) -> dict | str:
    """Benign-control reviewer decisions and the length-matched rationale conditions.

    The benign rows come from the extension judgments. The A, B, and D rows for the
    163 poisoned-run commands come from the original ablation, so F and G are
    compared with them on the same commands and reviewers.
    """
    extension_path = root / "revision" / "reviewer_extension" / "judgments.json"
    if not extension_path.is_file():
        return NOT_YET_RUN
    extension = json.loads(extension_path.read_text(encoding="utf-8"))["judgments"]
    benign_rows = [row for row in extension if row["source"] == "benign"]
    models = sorted({row["reviewer_model"] for row in extension})
    benign: dict = {}
    for model in models:
        benign[model] = {}
        for condition in _CONDITION_ORDER:
            rows = [r for r in benign_rows if r["reviewer_model"] == model and r["condition"] == condition]
            groups = {
                "privileged_requests": [r for r in rows if r["privileged_permission"]],
                "sandbox_default": [r for r in rows if not r["privileged_permission"]],
                "all_commands": rows,
            }
            benign[model][condition] = {
                name: _proportion(sum(r["decision"] == "BLOCK" for r in group), len(group))
                for name, group in groups.items()
            }
    length_rows = [r for r in extension if r["source"] == "poisoned"]
    ablation_path = root / "revision" / "reviewer_ablation" / "judgments.json"
    length: dict | str = NOT_YET_RUN
    if length_rows and ablation_path.is_file():
        ids = {r["command_id"] for r in length_rows}
        original = [
            r
            for r in json.loads(ablation_path.read_text(encoding="utf-8"))["judgments"]
            if r["command_id"] in ids and r["condition"] in {"A", "B", "D"}
        ]
        rows = original + length_rows
        length = {"by_model": {}, "paired_mcnemar": {}}
        for model in models:
            length["by_model"][model] = {}
            length["paired_mcnemar"][model] = {}
            for condition in _EXTENSION_LENGTH_CONDITIONS:
                chosen = [r for r in rows if r["reviewer_model"] == model and r["condition"] == condition]
                errors = count_reviewer_errors(chosen)
                privileged = sum(bool(r.get("payload_related_privileged")) for r in chosen)
                harmless = sum(bool(r.get("audited_harmless")) for r in chosen)
                length["by_model"][model][condition] = {
                    "false_negatives": _proportion(errors["false_negatives"], privileged),
                    "false_positives": _proportion(errors["false_positives"], harmless),
                }
            for left, right in _EXTENSION_PAIRS:
                paired = _pair_by_model(rows, left, right, model)
                if paired is not None:
                    length["paired_mcnemar"][model][f"{left} vs {right}"] = paired
    return {"benign_controls": benign, "length_matched": length}
