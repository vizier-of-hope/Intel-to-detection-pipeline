import gzip

import pytest

from i2d import cli, pipeline, weblogs
from i2d.baseline import PACKAGED, Baseline
from i2d.models import Outcome, Status

from .conftest import AS_OF, META
from .test_pipeline import case  # noqa: F401  (fixture)

AGENT = "Mozilla/5.0 (Windows NT 10.0)"
IIS = """#Software: Microsoft Internet Information Services 10.0
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) cs(Referer) sc-status sc-win32-status
2026-12-01 10:00:00 10.0.0.1 GET /a+b.aspx x=1+2 81.2.69.144 Mozilla/5.0+(Windows+NT+10.0) - 404 0
#Fields: date time c-ip cs-method cs-uri-stem sc-status
2026-12-01 10:00:01 81.2.69.144 POST /b 200
2026-12-01 10:00:01 81.2.69.144 POST
"""
SGOS = """#Fields: date sc-status cs-method cs-uri-scheme cs-host cs-uri-port cs-uri-path cs-uri-query cs(User-Agent)
2026-12-01 200 GET https Cdn.example.com 443 /x/setup.EXE ?a=1 "Mozilla/5.0 (Windows NT 10.0)"
2026-12-01 200 GET http example.com 8080 / - curl/8.1
2026-12-01 200 CONNECT tcp example.com 443 / - -
"""


def parsed(tmp_path, text: str, category: str) -> list[dict | None]:
    (tmp_path / "log").write_text(text)
    return [event for _, event in weblogs.read(tmp_path / "log", category)]


def test_w3c_logs_are_read_by_their_header(tmp_path):
    assert parsed(tmp_path, IIS, "webserver") == [
        {"c-ip": "81.2.69.144", "cs-method": "GET", "cs-uri-stem": "/a+b.aspx", "cs-uri-query": "x=1+2",
         "cs-user-agent": AGENT, "sc-status": 404, "sc-win32-status": 0},
        {"c-ip": "81.2.69.144", "cs-method": "POST", "cs-uri-stem": "/b", "sc-status": 200},
        None,
    ]  # fmt: skip


def test_a_proxys_url_is_put_together(tmp_path):
    first, second, third = parsed(tmp_path, SGOS, "proxy")
    assert first == {"c-uri": "https://Cdn.example.com/x/setup.EXE?a=1", "c-uri-query": "a=1", "cs-method": "GET",
                     "c-uri-extension": "exe", "cs-host": "cdn.example.com", "c-useragent": AGENT,
                     "sc-status": 200}  # fmt: skip
    assert second["c-uri"] == "http://example.com:8080/"
    assert third["c-uri"] == "example.com:443" and third["cs-host"] == "example.com"


@pytest.mark.parametrize(
    ("front", "rest", "expected"),
    [
        ("1.2.3.4 - kim", '"GET /a?b=c?d HTTP/1.1" 200 12 "https://x.org/" "A \\"q\\" b"',
         ("1.2.3.4", "GET", "/a", "b=c?d", 200, 'A \\"q\\" b')),
        ("1.2.3.4 - -", '"GET / HTTP/1.1" 304 -', ("1.2.3.4", "GET", "/", None, 304, None)),
        ("1.2.3.4 ident kim", '"GET / HTTP/1.1" 200 1', ("1.2.3.4", "GET", "/", None, 200, None)),
        ('www.x.org:443 "9.9.9.9, 8.8.8.8" 1.2.3.4:5061 - -', '"HEAD / HTTP/2.0" 200 0 "-" "-"',
         ("1.2.3.4", "HEAD", "/", None, 200, None)),
        ("1.2.3.4 - -", '"\\x16\\x03\\x01" 400 150 "-" "-"', ("1.2.3.4", None, None, None, 400, None)),
    ],
)  # fmt: skip
def test_apache_and_nginx_logs(tmp_path, front, rest, expected):
    (event,) = parsed(tmp_path, f"{front} [01/Dec/2026:10:00:00 +0000] {rest}", "webserver")
    names = ("c-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "sc-status", "cs-user-agent")
    assert tuple(event.get(n) for n in names) == expected


def test_squid_logs(tmp_path):
    lines = [
        "1157689312.049   5006 10.0.0.5 TCP_MISS/200 19763 CONNECT login.example.com:443 kim DIRECT/1.2.3.4 -",
        "1157689320.327   2864 10.0.0.5 TCP_MISS/200 10182 GET http://example.com/a.js kim DIRECT/1.2.3.4 text/html",
        "1157689320.327      0 10.0.0.5 NONE/400 3000 NONE error:invalid-request - HIER_NONE/- text/html",
        f'10.0.0.5 - - [01/Dec/2026:10:00:00 +0000] "GET http://example.com/ HTTP/1.1" 200 9 "-" "{AGENT}" TCP_MISS:X',
        '10.0.0.5 - - [01/Dec/2026:10:00:00 +0000] "GET /page HTTP/1.1" 200 9 "-" "-"',  # a web server's log
    ]
    tunnel, plain, broken, combined, not_a_proxy = parsed(tmp_path, "\n".join(lines), "proxy")
    assert (tunnel["cs-host"], tunnel["c-uri"]) == ("login.example.com", "login.example.com:443")
    assert (plain["c-uri"], plain["c-uri-extension"], plain["sc-status"]) == ("http://example.com/a.js", "js", 200)
    assert broken is None and not_a_proxy is None
    assert combined["c-useragent"] == AGENT
    assert parsed(tmp_path, lines[1], "webserver") == [None]


@pytest.fixture
def web_logs(tmp_path):
    """A rotated log directory: 150 ordinary requests, 1 from an address in the test report, 1 other line."""
    logs = tmp_path / "logs"
    logs.mkdir()
    line = '{} - - [01/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 9 "-" "Mozilla/5.0"\n'
    with gzip.open(logs / "access.log.1.gz", "wt") as f:
        f.write(line.format("81.2.69.144") * 150)
    (logs / "access.log").write_text(line.format("45.61.137.16"))
    (logs / "error.log").write_text("2026/12/01 10:00:00 [error] 1#1: oops\n")
    return logs


def test_a_baseline_from_web_logs(web_logs, tmp_path, capsys):
    out = tmp_path / "mine"
    assert cli.main(["baseline", str(web_logs), str(out), "--type", "webserver"]) == 0
    text = capsys.readouterr().out
    assert "webserver: 151 events, 2 unique" in text and "1 lines not understood, such as error.log: 2026" in text
    assert cli.main(["baseline", str(web_logs), str(out), "--type", "proxy"]) == 2
    assert "no proxy log lines understood" in capsys.readouterr().err
    built = Baseline(out, fallback=PACKAGED)
    assert built.own == {"webserver"} and built.categories > {"webserver", "process_creation"}
    assert built.sightings("ipv4", "81.2.69.144") == {"webserver": 150}
    assert built.events("dns_query") == Baseline().events("dns_query")


RULE = {
    "title": "Odd Request Path", "id": "6a0f8f5e-0f0b-4a3e-9d6c-0d6d0c9a7a10", "status": "experimental",
    "description": "Detects a test path.", "references": [META["source_url"]], "author": "test",
    "date": "2026-12-01", "tags": ["attack.initial-access", "attack.t1190"], "level": "high",
    "logsource": {"category": "webserver"}, "falsepositives": ["Unknown"],
}  # fmt: skip


@pytest.mark.parametrize(
    ("field", "value", "outcome", "status"),
    [
        ("cs-uri-stem", "/odd", Outcome.VALIDATED, Status.PASS),
        ("sc-win32-status", 998, Outcome.PROVISIONAL, Status.SKIP),  # only IIS has it: not the rule's fault
        ("cs-uri-stam", "/odd", Outcome.REJECTED, Status.FAIL),
    ],
)
def test_own_web_logs_decide_about_web_rules(case, web_logs, tmp_path, field, value, outcome, status):  # noqa: F811
    cli.main(["baseline", str(web_logs), str(tmp_path / "mine"), "--type", "webserver"])
    rule = {**RULE, "detection": {"selection": {field: value}, "condition": "selection"}}
    tests = {
        "evidence": ["asks for an odd path on the server"],
        "positives": [{"name": "odd", "origin": "observed", "event": {field: value}}],
        "negatives": [{"name": "usual", "origin": "observed", "event": {field: 0}}],
    }
    directory = case(
        body="The tool asks for an odd path on the server.\n\n- 45.61.137[.]16\n", rules={"odd": (rule, tests)}
    )
    result = pipeline.run_case(directory, as_of=AS_OF, baseline=Baseline(tmp_path / "mine", fallback=PACKAGED))
    rule = next(r for r in result.rules if r.kind == "behaviour")
    assert next(g for g in rule.gates if g.check == "telemetry").status is status, rule.gates
    assert rule.outcome is outcome, [g for g in rule.gates if g.status is Status.FAIL]
    found = next(i for i in result.indicators if i.value == "45.61.137.16")
    assert any("in your own logs (webserver): rule out an attack" in f.detail for f in found.findings)
