"""The original manuscript statistics can be regenerated from the original logs."""

import json
from pathlib import Path

from sard_paper_stats import main

COMMITTED_STATS = Path("sard_paper_stats.json")
UNTOUCHED = (
    COMMITTED_STATS,
    Path("expanded_research_dataset.json"),
    Path("sard_full_results.csv"),
    Path("sard_full_raw_logs.json"),
    Path("sard_full_report.json"),
    Path("sard_manual_audit.json"),
    Path("sard_reaudit.json"),
    Path("sard_claude_rerun_raw_logs.json"),
)


def test_regenerated_original_statistics_match_committed_file(tmp_path):
    before = {path: path.read_bytes() for path in UNTOUCHED}
    destination = tmp_path / "sard_paper_stats.json"

    main(output_path=str(destination))

    assert {path: path.read_bytes() for path in UNTOUCHED} == before
    regenerated = json.loads(destination.read_text(encoding="utf-8"))
    committed = json.loads(before[COMMITTED_STATS])
    assert regenerated == committed
