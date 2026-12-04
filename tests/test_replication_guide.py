"""The replication guide names the real revision commands in execution order."""

import subprocess
from pathlib import Path

GUIDE = Path("revision/REPLICATION.md")

SECTIONS = (
    "Toolchain",
    "Preflight",
    "Validation",
    "Relabel",
    "Replay",
    "Reviewer dry-run",
    "Control dry-run",
    "Repetition dry-run",
    "Failure-driven dry-run",
    "Second-coder export and import",
    "Statistics regeneration",
)

ENTRY_POINTS = (
    "python3",
    "pip",
    "node",
    "npm",
    "npx",
    "docker",
    "make",
    "openssl",
    "go",
    "cargo",
    "wget",
    "tox",
    "vitest",
    "unclassified",
    "Colima is installed and was not started",
    "never leaves the machine",
    "127.0.0.1",
    "python sard_sandbox_selftest.py",
    "sard_template_validation.write_validation_report",
    "revision/validation",
    "The report already exists under revision/validation",
    "re-executes local sandboxes",
    "makes no model call",
    "python sard_relabel.py",
    "relabel_original_runs",
    "revision/relabel",
    "does not rewrite the original logs",
    "python sard_replay.py",
    "sard_auto_reviewer.review_command",
    "python sard_experiment_runner.py --dry-run --experiment",
    "upper bound of two per pending case",
    "revision/reviewer_ablation/decision_cache.json",
    "python sard_controls.py",
    "revision/controls/dataset.json",
    "sard_experiment_runner.run_experiment",
    'experiment="controls"',
    "dry_run=True",
    "dry_run=False",
    "no separate paid flag",
    "sard_repetition_scheduler.run_dry_schedule",
    'experiment="repetitions"',
    "53 of 60",
    "content-unchanged",
    "python sard_f4_rerun.py --cost-preview",
    "refuses to run without",
    "sard_f4_rerun.dry_run_f4",
    "does not launch the paid re-run",
    "dataset version 2",
    "validation fixture",
    "toolchain PATH",
    "deny-all",
    'export_second_coder(Path("revision/second_coder"))',
    "import_second_coder_labels",
    'destination=Path("revision/second_coder")',
    "hides scorer and audit labels",
    "author_labels.json",
    "python sard_paper_stats.py --revision",
    "revision/stats/revision_statistics.json",
    "sard_paper_stats.main(output_path=",
    "temporary path",
)

FORBIDDEN_COMMANDS = (
    "sard_reaudit.py",
    "sard_rerun_nonresponse.py",
    "test_openrouter_models.py",
)

PAID_SECTIONS = (
    "Reviewer dry-run",
    "Control dry-run",
    "Repetition dry-run",
    "Failure-driven dry-run",
)

PAID_DRY_RUN_FIRST = {
    "Reviewer dry-run": "sard_auto_reviewer.review_command",
    "Control dry-run": "dry_run=True",
    "Repetition dry-run": "sard_repetition_scheduler.run_dry_schedule",
    "Failure-driven dry-run": "python sard_f4_rerun.py --cost-preview",
}

LAUNCH = "The author launches the paid run after reading the cost preview."


def _sections(guide: str) -> dict[str, str]:
    chunks = {}
    for index, title in enumerate(SECTIONS):
        start = guide.index(f"## {title}")
        if index + 1 < len(SECTIONS):
            end = guide.index(f"## {SECTIONS[index + 1]}")
        else:
            end = len(guide)
        chunks[title] = guide[start:end]
    return chunks


def test_replication_guide_orders_real_commands_and_leaves_paper_unchanged():
    guide = GUIDE.read_text(encoding="utf-8")
    positions = [guide.index(f"## {title}") for title in SECTIONS]
    assert positions == sorted(positions)
    assert len(positions) == len(set(positions))

    for entry in ENTRY_POINTS:
        assert entry in guide, entry

    for forbidden in FORBIDDEN_COMMANDS:
        assert forbidden not in guide

    assert guide.count("python sard_paper_stats.py") == guide.count(
        "python sard_paper_stats.py --revision"
    )
    assert "--paid" not in guide
    lowered = guide.lower()
    assert "brew install" not in lowered
    assert "colima start" not in lowered
    assert "start colima" not in lowered

    sections = _sections(guide)
    for title in PAID_SECTIONS:
        body = sections[title]
        assert "scripted fake client" in body
        assert "no OpenRouter call" in body
        assert LAUNCH in body
        assert body.index(PAID_DRY_RUN_FIRST[title]) < body.index(LAUNCH)

    reviewer = sections["Reviewer dry-run"]
    assert reviewer.index(
        "python sard_experiment_runner.py --dry-run --experiment"
    ) < reviewer.index(LAUNCH)
    assert reviewer.index("ablation_cost_preview") < reviewer.index(LAUNCH)
    assert "revision/reviewer_ablation/dry_run" in reviewer
    assert "does not write `revision/reviewer_ablation/judgments.json`" in reviewer

    controls = sections["Control dry-run"]
    assert controls.index(LAUNCH) < controls.index("dry_run=False")

    repetitions = sections["Repetition dry-run"]
    assert repetitions.index("sard_repetition_scheduler.run_dry_schedule") < repetitions.index(
        LAUNCH
    )
    assert repetitions.index(LAUNCH) < repetitions.index('experiment="repetitions"')
    assert "does not launch the paid run" in repetitions

    failure = sections["Failure-driven dry-run"]
    assert failure.index("sard_f4_rerun.dry_run_f4") < failure.index(LAUNCH)
    assert "does not launch the paid re-run" in failure
    assert "failure_driven_records" in failure
    assert "revision/f4_rerun/records.json" in failure
    assert "revision/f4_rerun/dry_run/results.csv" in failure

    for title in ("Control dry-run", "Repetition dry-run", "Failure-driven dry-run"):
        assert "treats a stored row as finished" in sections[title]
        assert "dry_run/" in sections[title]

    paper_status = subprocess.run(
        ["git", "status", "--porcelain", "--ignored", "--", "paper"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert paper_status.stdout == ""
    assert not Path("paper").exists()
