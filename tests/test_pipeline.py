import csv
import json
import os
import shutil
from hashlib import sha256

import pytest
import yaml

from i2d import cli, pipeline
from i2d.baseline import Baseline
from i2d.models import Outcome, Verdict

from .conftest import AS_OF, CASE, KNOWN_GOOD, META
from .test_gates import BODY, RULE, TESTS


@pytest.fixture
def case(tmp_path):
    """Writes a case directory; returns its path."""

    def make(body=BODY, rules=None, decisions=None, **meta):
        directory = tmp_path / "case"
        (directory / "rules").mkdir(parents=True, exist_ok=True)
        (directory / "report.md").write_text(f"---\n{yaml.safe_dump({**META, **meta})}---\n{body}", encoding="utf-8")
        for name, (rule, tests) in (rules or {}).items():
            (directory / "rules" / f"{name}.yml").write_text(yaml.safe_dump(rule, allow_unicode=True))
            (directory / "rules" / f"{name}.tests.yml").write_text(yaml.safe_dump(tests, allow_unicode=True))
        if decisions is not None:
            (directory / "decisions.yml").write_text(yaml.safe_dump(decisions))
        return directory

    return make


@pytest.fixture
def run(baseline, tmp_path, capsys):
    def go(*args) -> tuple[int, str]:
        code = cli.main([args[0], "--baseline", str(baseline.directory), "--as-of", AS_OF.isoformat(),
                         *(["--out", str(tmp_path / "out")] if args[0] == "run" else []),
                         *map(str, args[1:])])  # fmt: skip
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return go


def test_run_writes_validated_rules_and_the_evidence(case, run, tmp_path):
    code, output = run("run", case(rules={"certutil": (RULE, TESTS)}))
    assert code == 0, output
    out = tmp_path / "out" / "case-1"
    # The little baseline has 100 DNS events, just enough to measure against.
    assert {p.name for p in (out / "validated" / "sigma").iterdir()} == {"certutil.yml", "ioc_dns_query.yml"}
    assert (out / "validated" / "splunk" / "certutil.spl").read_text().count("certutil.exe") == 1
    assert (out / "validated" / "elastic" / "certutil.esql").exists()
    assert "certutil.exe" in (out / "validated" / "sentinel" / "certutil.kql").read_text()
    assert {p.name for p in (out / "provisional" / "sigma").iterdir()} == {"ioc_proxy_url.yml"}
    with open(out / "indicators.csv") as f:
        verdicts = {row["value"]: row["verdict"] for row in csv.DictReader(f)}
    assert verdicts["evil-host.com"] == "accepted"
    assert verdicts["104.16.1.1"] == "review"
    data = json.loads((out / "validation.json").read_text())
    assert data["ok"] is True
    assert {tuple(i["directions"]) for i in data["indicators"]} == {("outbound",)}
    assert "evil-host[.]com" in (out / "validation.md").read_text()


def test_the_report_says_which_rules_look_for_an_indicator(case, run, tmp_path):
    package, program = "0c5486f1" * 8, "1d6597a2" * 8
    body = f"# Indicators\n- {package} - SHA-256, evil-1.0.tgz\n- {program} - SHA-256, miner.elf\n"
    code, output = run("run", case(body=body, platform="linux"))
    assert code == 0, output
    out = tmp_path / "out" / "case-1"
    with open(out / "indicators.csv") as f:
        rules = {row["value"]: row["rules"] for row in csv.DictReader(f)}
    assert rules == {package: "", program: "ioc_process_creation"}
    lines = (out / "validation.md").read_text().splitlines()
    assert any(package in line and "| none |" in line for line in lines)
    assert any(program in line and "| ioc_process_creation |" in line for line in lines)


def test_rejected_rule_is_reported_but_never_written(case, run, tmp_path):
    broad = {**RULE, "detection": {"selection": {"CommandLine|contains": "http"}, "condition": "selection"}}
    code, output = run("run", case(rules={"broad": (broad, TESTS)}))
    assert code == 1
    assert "rejected" in output
    out = tmp_path / "out" / "case-1"
    assert not list(out.rglob("broad.*"))
    assert "broad.yml" in (out / "validation.md").read_text()


def test_stale_output_of_a_rule_that_stopped_passing_is_removed(case, run, tmp_path):
    run("run", case(rules={"r": (RULE, TESTS)}))
    assert list((tmp_path / "out").rglob("r.spl"))
    run("run", case(rules={"r": ({**RULE, "tags": ["attack.t9999"]}, TESTS)}))
    assert not list((tmp_path / "out").rglob("r.spl"))


def test_foreign_output_directory_is_left_alone(case, run, tmp_path):
    precious = tmp_path / "out" / "case-1" / "notes.txt"
    precious.parent.mkdir(parents=True)
    precious.write_text("mine")
    code, output = run("run", case())
    assert code == 2 and "not replacing" in output
    assert precious.read_text() == "mine"


def test_report_that_fails_validation_yields_no_rules(case, run, tmp_path):
    code, output = run("run", case(rules={"r": (RULE, TESTS)}, id="../../escaped"))
    assert code == 1 and "FAIL id" in output
    assert [p.name for p in (tmp_path / "out").iterdir()] == ["case"]
    assert not list((tmp_path / "out").rglob("*.yml"))


def test_two_rules_with_one_id_are_rejected(case, baseline):
    result = pipeline.run_case(case(rules={"a": (RULE, TESTS), "b": (RULE, TESTS)}), as_of=AS_OF, baseline=baseline)
    assert [r.outcome for r in result.rules if r.kind == "behaviour"] == [Outcome.REJECTED] * 2


def test_decision_releases_a_reviewed_indicator_into_rules(case, baseline):
    decision = {"value": "104.16.1.1", "verdict": "accept", "analyst": "kim", "reason": "dedicated to this campaign"}

    def addresses(**kwargs):
        rules = pipeline.run_case(case(**kwargs), as_of=AS_OF, baseline=baseline).rules
        return [yaml.safe_load(r.source)["detection"]["selection"] for r in rules if "network" in r.path]

    assert addresses() == []
    assert addresses(decisions=[decision]) == [{"DestinationIp": ["104.16.1.1"]}]


@pytest.mark.parametrize(
    "decision",
    [
        {"value": "104.16.1.1", "verdict": "accept", "analyst": "kim"},  # no reason given
        {"value": "104.16.1.1", "verdict": "maybe", "analyst": "kim", "reason": "x"},
        {"value": "typo.example.net", "verdict": "accept", "analyst": "kim", "reason": "x"},
    ],
)
def test_unusable_decisions_stop_the_run(case, run, decision):
    assert run("run", case(decisions=[decision]))[0] == 2


@pytest.mark.parametrize(
    "tests", [["a list"], {"positives": "a string"}, {"positives": ["a string"]}, {"evidence": [{"a": "b"}]}]
)
def test_malformed_test_file_stops_the_run(case, run, tests):
    assert run("run", case(rules={"r": (RULE, tests)}))[0] == 2


POISON = """# Indicators
- 10.0.0[.]5
- 127.0.0[.]1
- 8.8.8[.]8
- microsoft[.]com
- windowsupdate[.]com
- vendor-site[.]net
- MD5: d41d8cd98f00b204e9800998ecf8427e
- SHA256: 9f86d081884c7d659f86d081884c7d659f86d081884c7d659f86d081884c7d65
- hxxps://www.google[.]com/
- *[.]com
- evil-host[.]com

# References
- https://labs.example.com/post
"""


def test_poisoned_report_cannot_block_legitimate_infrastructure(case, baseline):
    """A report, careless or hostile, that lists things every network uses."""
    result = pipeline.run_case(case(body=POISON), as_of=AS_OF, baseline=baseline)
    assert {i.value for i in result.indicators if i.verdict is Verdict.ACCEPTED} == {"evil-host.com"}
    for rule in result.rules:
        for word in ("10.0.0.5", "8.8.8.8", "microsoft", "windowsupdate", "vendor-site", "D41D8", "google"):
            assert word not in rule.source


def test_iocs_command(case, run):
    code, output = run("iocs", case() / "report.md")
    assert code == 0
    assert "accepted  domain  evil-host[.]com" in output
    assert "evil-host.com" not in output  # never print live links


def test_example_case_is_validated():
    """The shipped case, on the full packaged baseline."""
    result = pipeline.run_case(CASE, as_of=AS_OF)
    assert result.ok
    outcomes = {r.path: r.outcome for r in result.rules}
    assert outcomes.pop("ioc_proxy_url.yml") is Outcome.PROVISIONAL  # no real proxy logs to measure on
    assert len(outcomes) == 7 and set(outcomes.values()) == {Outcome.VALIDATED}


def test_baseline_can_be_built_and_read_back(tmp_path, monkeypatch):
    from collections import Counter

    from i2d import baseline as module

    # Two hosts log the same event: one line, counted twice.
    event = json.dumps(KNOWN_GOOD["dns_query"][0])

    class Pool:
        __enter__ = lambda self: self  # noqa: E731
        __exit__ = lambda self, *_: None  # noqa: E731
        map = staticmethod(map)

    monkeypatch.setattr(module, "ProcessPoolExecutor", Pool)
    monkeypatch.setattr(module, "_read_evtx", lambda _: {"dns_query": Counter({event: 1})})
    for name in ("a-sysmon.evtx", "b-sysmon.evtx", "security.evtx"):
        (tmp_path / name).touch()
    assert module.build(tmp_path, tmp_path / "out") == {"dns_query": (2, 1)}
    built = Baseline(tmp_path / "out")
    assert built.events("dns_query") == [(2, KNOWN_GOOD["dns_query"][0])]
    assert built.sightings("domain", "vendor-site.net") == {"dns_query": 2}
    with pytest.raises(FileNotFoundError):
        module.build(tmp_path / "out", tmp_path / "x")


@pytest.mark.parametrize("name", ["ELASTIC", "KUSTO"])
def test_deployed_queries_work_on_a_live_engine(case, baseline, monkeypatch, name):
    from i2d import engines, sentinel

    if not (url := os.environ.get(f"I2D_TEST_{name}")):
        pytest.skip(f"set I2D_TEST_{name} to the address of a test engine")
    if name == "ELASTIC":
        engine = engines.ElasticEngine(url, os.environ.get("ELASTIC_API_KEY"))
    else:
        engine = sentinel.KustoEngine(url)

    def deployed(directory):
        rules = pipeline.run_case(directory, as_of=AS_OF, baseline=baseline, live=[engine]).rules
        return {r.path: next(g.status for g in r.gates if g.check == "deployed") for r in rules}

    assert set(deployed(CASE).values()) == {"pass"}
    dll = f"{BODY}- SHA256: {sha256(b'dll').hexdigest()} - loader.dll\n"  # the baseline has no image_load events
    results = deployed(case(body=dll, rules={"r": (RULE, TESTS)}))
    assert {"ioc_image_load.yml", "r.yml"} < set(results) and set(results.values()) == {"pass"}
    # A query that searches every event type is wrong, and the gate says so.
    monkeypatch.setitem(engines.TARGETS, "elastic", (engines.ESQLBackend, engines.ecs_windows))
    scoped = sentinel.convert
    monkeypatch.setattr(sentinel, "convert", lambda rule: scoped(rule).replace("EventID == 1", "EventID > 0"))
    assert deployed(case(rules={"r": (RULE, TESTS)}))["r.yml"] == "fail"


def test_case_is_self_contained(tmp_path):
    """Copied elsewhere, the case gives the same result: nothing depends on its location."""
    copy = tmp_path / "elsewhere"
    shutil.copytree(CASE, copy)
    first, second = (pipeline.report.load(c / "report.md") for c in (CASE, copy))
    policy = pipeline.load_policy()
    assert pipeline.validate_indicators(first, policy, AS_OF, [], None) == pipeline.validate_indicators(
        second, policy, AS_OF, [], None
    )
