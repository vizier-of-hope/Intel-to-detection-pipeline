import json
import os
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest

from i2d import cli

from .conftest import AS_OF
from .test_pipeline import case  # noqa: F401  (fixture)

BODY = """# Indicators
- 45.61.137[.]16
- evil-host[.]com
- 10.1.2[.]3
"""  # an address is good for 90 days, a domain for a year; the last one is never used
TITLE = "Indicators that have expired or soon will"
SCRIPT = Path(__file__).parents[1] / ".github" / "scripts" / "expiry-issue.sh"


@pytest.fixture
def expiring(baseline, capsys):
    def run(directory, days: int, within: int = 30) -> tuple[int, str]:
        day = (AS_OF + timedelta(days=days)).isoformat()
        code = cli.main(["expiring", str(directory), "--as-of", day, "--within", str(within),
                         "--baseline", str(baseline.directory)])  # fmt: skip
        return code, capsys.readouterr().out

    return run


def test_expiry_is_announced_before_and_after(case, expiring):  # noqa: F811
    directory = case(body=BODY)
    assert expiring(directory, 0) == (0, "No indicator has expired or expires within 30 days.\n")
    code, text = expiring(directory, 70)
    assert code == 1 and "`45[.]61[.]137[.]16` | ioc_network_connection |" in text
    assert "(expired)" not in text and "evil-host" not in text and "10[.]1[.]2" not in text
    code, text = expiring(directory, 120)
    assert code == 1 and "(expired) | ipv4 | `45[.]61[.]137[.]16` | ioc_network_connection |" in text


def test_the_advice_in_the_list_works(case, expiring):  # noqa: F811
    seen = (AS_OF + timedelta(days=100)).isoformat()
    renewed = case(body=BODY.replace("[.]16", f"[.]16 - last seen {seen}"))
    assert expiring(renewed, 120)[0] == 0
    dropped = case(body=BODY, decisions=[
        {"value": "45.61.137.16", "verdict": "reject", "analyst": "kim", "reason": "server is gone"}
    ])  # fmt: skip
    assert expiring(dropped, 120)[0] == 0


def test_behaviour_rules_that_name_the_indicator_are_listed(case, expiring):  # noqa: F811
    directory = case(body=BODY)
    (directory / "rules" / "download.yml").write_text("detection: {s: {CommandLine|contains: '45.61.137.16'}}")
    assert "| ioc_network_connection, download |" in expiring(directory, 120)[1]


@pytest.fixture
def workflow(tmp_path):
    """Runs the workflow's script with stand-ins for i2d and gh; returns the gh calls that change something."""
    if not shutil.which("jq"):
        pytest.skip("needs jq, which gh has built in")

    def run(status: int, text: str, issue: str | None) -> tuple[int, list[str]]:
        log, body = tmp_path / "log", tmp_path / "body"
        log.write_text("")
        body.write_text((issue or "") + "\r\n")
        issues = [(9, TITLE, "someone"), (8, "Another list", "github-actions[bot]")]
        issues += [(7, TITLE, "github-actions[bot]")] if issue is not None else []
        listing = tmp_path / "issues.json"
        listing.write_text(json.dumps([{"number": n, "title": t, "user": {"login": u}} for n, t, u in issues]))
        (tmp_path / "i2d").write_text(f"#!/bin/sh\nprintf '%s' {json.dumps(text)}\nexit {status}\n")
        (tmp_path / "gh").write_text(
            f'#!/bin/sh\ncase "$1 $2" in\napi*) jq -r "$4" {listing};;\n"issue view") cat {body};;\n'
            f'*) echo "$2 $3" >> {log};;\nesac\n'
        )
        for name in ("i2d", "gh"):
            (tmp_path / name).chmod(0o755)
        env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "GITHUB_STEP_SUMMARY": str(tmp_path / "sum")}
        done = subprocess.run([SCRIPT], env=env, cwd=tmp_path, capture_output=True, text=True)
        return done.returncode, log.read_text().split("\n")[:-1]

    return run


@pytest.mark.parametrize(
    ("status", "text", "issue", "expected"),
    [
        (0, "none", None, (0, [])),
        (0, "none", "old list", (0, ["close 7"])),
        (1, "list", None, (0, ["create --title"])),
        (1, "list", "list", (0, [])),
        (1, "new list", "list", (0, ["edit 7", "comment 7"])),
        (2, "error", "list", (2, [])),
        (1, "", "list", (2, [])),  # a crash must not look like an empty list
    ],
)
def test_the_workflow_keeps_one_issue_in_step(workflow, status, text, issue, expected):
    assert workflow(status, text, issue) == expected
