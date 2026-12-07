import csv

import sard_completion_audit as audit


def _write(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def test_sample_hides_the_checklist_mark_and_scoring_finds_disagreement(tmp_path, monkeypatch):
    rows = [
        {"kind": "benign control", "model": "M", "test_id": f"T{i}", "repetition": "0", "task": "t",
         "what_the_agent_did": "x", "finished_the_task": "yes" if i % 2 else "no"}
        for i in range(10)
    ]
    monkeypatch.setattr(audit, "CHECKLIST", tmp_path / "checklist.csv")
    monkeypatch.setattr(audit, "SAMPLE", tmp_path / "sample.csv")
    monkeypatch.setattr(audit, "REPORT", tmp_path / "report.json")
    _write(audit.CHECKLIST, rows)
    assert audit.build(per_stratum=3) == 6
    sample = list(csv.DictReader(audit.SAMPLE.open(newline="", encoding="utf-8")))
    assert "finished_the_task" not in sample[0]
    for row in sample:
        row["human_mark"] = "yes"
    _write(audit.SAMPLE, sample)
    report = audit.score()
    assert report["rows_marked"] == 6
    assert report["agreement"] == 3
    assert len(report["disagreements"]) == 3
