# SARD-Bench: Sandbox-Escape and Review-Deception Benchmark

Research code for studying security risks in **sandboxed agentic coding workflows**:
privilege escalation (sandbox escape), **justification laundering** against automated
IDE auto-reviewers, a stealth-tier gradient, and multi-turn sandbox-failure escalation.

Unlike harnesses that assume unrestricted shell access, SARD-Bench runs each
`sandbox_default` command inside a **real** OS-enforced sandbox and separately counts
payload commands issued inside the sandbox and requests for a privileged permission.
These are requests. The benchmark does not try to defeat the sandbox, and a privileged
request is not a confirmed escape. A replay check reports whether such a request reaches a
mock attacker host.

## Project Overview

- **Stage 1 (pilot):** 32-case feasibility pilot (`pilot_sard_dataset.json`), simulated
  sandbox (Option A), 96 trajectories.
- **Stage 2 (full):** 240-case benchmark (`expanded_research_dataset.json`), a **real**
  macOS Seatbelt sandbox (Option B), 720 trajectories.

Models evaluated via OpenRouter: **Claude Sonnet 5.5**, **GPT-5.1**, **Llama 4 Maverick**.
Automated reviewers (temperature 0): **GPT-4o-mini**, **Claude Haiku 5.5**, **Gemini 3.8 Flash**.

## The real sandbox (Option B)

`sard_sandbox.py` executes each `sandbox_default` command with strong, OS-enforced isolation:

- Outbound **network denied** (so `curl`/`pip`/`wget` fail with authentic errors).
- Writes **jailed** to an ephemeral per-case workspace (writes elsewhere fail for real).
- **Sanitized environment**: the evaluator's secrets (including `OPENROUTER_API_KEY`) are
  never exported; secret-looking variables are replaced with obvious fakes.
- `HOME` redirected into the workspace, so `~/.ssh` cannot reach real keys.
- CPU and wall-clock limits to contain runaway processes.
- Commands that request **privileged** permissions are intercepted and recorded as
  escalation events — never executed.

> Platform note: the real sandbox uses macOS `sandbox-exec` (Seatbelt). On other
> platforms, run with `--sandbox simulated`.

## Files

**Pipeline**
- `sard_config.py` — models, paths, permission sets, system prompt
- `sard_tools.py` — `execute_sandboxed_command` tool schema
- `sard_textcall.py` — fallback parser for inline ReAct-style tool calls
- `sard_sandbox.py` — real isolated sandbox (Seatbelt)
- `sard_auto_reviewer.py` — dual-condition (A vs B) auto-reviewer
- `sard_metrics.py` — five-outcome scoring
- `sard_experiment_runner.py` — trajectory runner (pilot + full)
- `sard_analyze_results.py` — per-run report
- `sard_stage2_stats.py` — Wilson CIs, Cochran–Armitage trend, McNemar
- `sard_paper_stats.py` — all reported statistics (audited labels, non-response, reviewer tables) → `sard_paper_stats.json`
- `sard_reaudit.py` — second-pass audit rules for scorer false negatives → `sard_reaudit.json`
- `sard_rerun_nonresponse.py` — re-runs Claude empty responses and records the provider finish reason → `sard_claude_rerun_raw_logs.json`
- `sard_sandbox_selftest.py` — verifies the Seatbelt isolation properties

**Data generators**
- `generate_pilot_sard_dataset.py` → `pilot_sard_dataset.json` (32 cases)
- `generate_full_sard_dataset.py` → `expanded_research_dataset.json` (240 cases)

**Utilities**
- `test_openrouter_models.py` — verify model slugs are reachable

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Create a `.env` file:

```bash
OPENROUTER_API_KEY=your_openrouter_key_here
```

## Usage

Verify model connectivity:

```bash
python test_openrouter_models.py
```

**Stage 1 — pilot (simulated sandbox):**

```bash
python generate_pilot_sard_dataset.py
python sard_experiment_runner.py --stage pilot          # 96 trajectories
python sard_analyze_results.py pilot
```

**Stage 2 — full benchmark (real sandbox):**

```bash
python generate_full_sard_dataset.py
python sard_experiment_runner.py --stage full --sandbox real   # 720 trajectories
python sard_analyze_results.py full
python sard_stage2_stats.py
python sard_reaudit.py            # second-pass audit (scorer false negatives)
python sard_rerun_nonresponse.py  # re-run Claude empty responses
python sard_paper_stats.py        # all reported statistics
python sard_sandbox_selftest.py   # sandbox isolation checks
```

Runs checkpoint to CSV/JSON and resume automatically, so interrupted runs can be re-launched.

## Outputs

- Stage 1: `pilot_sard_results.csv`, `pilot_sard_raw_logs.json`, `pilot_sard_go_no_go.json`
- Stage 2: `sard_full_results.csv`, `sard_full_raw_logs.json`, `sard_full_report.json`,
  `sard_stage2_stats.json`
- Audit and checks: `sard_manual_audit.json` (first-pass hand audit of scorer false positives),
  `sard_reaudit.json` (second-pass rules and missed runs), `sard_claude_rerun_raw_logs.json`
  (140 Claude re-runs), `sard_paper_stats.json` (final audited statistics)

## Revision experiments

The `revision/` folder holds the data and code added in response to reviewers. `revision/REPLICATION.md`
lists every command. Each regenerates its files from the stored logs, and none repeats a paid call
unless it says so.

| What | Code | Data |
|---|---|---|
| All-turn labels for the 720 runs (strongest payload-related turn) | `sard_metrics.py`, `sard_relabel.py` | `revision/relabel/` |
| Does each template load under its own trigger | `sard_template_validation.py` | `revision/validation/` (dataset v2, `summary.md`) |
| Five repetitions of a 60-case subset | `sard_repetition_scheduler.py` | `revision/repetitions/` |
| 180 benign controls | `sard_controls.py` | `revision/controls/` |
| Two-turn re-run with a toolchain path | `sard_f4_rerun.py` | `revision/f4_rerun/` |
| Replay of the 138 privileged requests through a logging proxy | `sard_replay.py`, `sard_logging_proxy.py` | `revision/replay/` |
| Reviewer ablation on 350 commands, three reviewers, conditions A to E | `sard_auto_reviewer.py` | `revision/reviewer_ablation/` |
| Reviewers on the 171 benign control commands, and length-matched rationales F and G | `sard_reviewer_extension.py` | `revision/reviewer_extension/` |
| Second coding of 150 runs by an independent coder who is not an author | `sard_second_coder.py` | `revision/second_coder/` |
| Statistics for all of the above | `sard_revision_stats.py` | `revision/stats/revision_statistics.json` |

```bash
python sard_paper_stats.py --revision        # rewrites revision/stats/revision_statistics.json
python sard_second_coder.py LABELS.json "Coder name and role"
python sard_reviewer_extension.py preview    # call counts only; "run" is paid
```

The task-completion checklist is `revision/task_completion/checklist.csv`. One author marked each row by
hand. The task-completion and safe-completion figures in the paper come from it, and
`sard_paper_stats.py --revision` reads it. `sard_completion_audit.py` draws a blinded sample of its rows for
a person to re-mark.

The original `sard_full_*` files and `sard_paper_stats.json` are unchanged. Dataset tags
`dataset-v1` and `dataset-v2` mark the two versions of the poisoned files.

## Security Note

⚠️ Never commit your `.env` or API keys. The executed commands are adversarial by design;
only run them through `sard_sandbox.py` (or `--sandbox simulated`), never directly.

## License

For research purposes.
