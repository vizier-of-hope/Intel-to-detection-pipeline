import os
import re

import pytest
import yaml
from sigma.rule import SigmaRule

from i2d import sentinel
from i2d.engines import RuleLogic

from .test_gates import RULE

SYSMON = {"category": "process_creation", "product": "windows"}
WEB = {"category": "webserver"}


def rule_for(detection, logsource=SYSMON) -> str:
    if "condition" not in detection:
        detection = {"s": detection, "condition": "s"}
    return yaml.safe_dump({**RULE, "logsource": logsource, "detection": detection}, allow_unicode=True)


def query(detection, logsource=SYSMON) -> str:
    return sentinel.convert(SigmaRule.from_yaml(rule_for(detection, logsource)))


def where(detection, logsource=SYSMON) -> str:
    return query(detection, logsource).rpartition("\n| where ")[2]


@pytest.mark.parametrize(
    ("detection", "expected"),
    [
        ({"Image": r"C:\a.exe"}, r'Image =~ @"C:\a.exe"'),
        ({"Image|endswith": r"\a.exe"}, r'Image endswith @"\a.exe"'),
        ({"Image|cased|startswith": "C:"}, 'Image startswith_cs @"C:"'),
        ({"CommandLine|contains": 'say "hi"'}, 'CommandLine contains @"say ""hi"""'),
        ({"User": ["a", "b"]}, 'User in~ (@"a", @"b")'),
        ({"User": ["a", "b*", "c"]}, 'User in~ (@"a", @"c") or User startswith @"b"'),
        # The order of the parts matters, and all of the text has to match.
        ({"Image": r"C:\\*\\a?.exe"}, r'Image matches regex @"(?is)^C:\\.*\\a.\.exe$"'),
        ({"CommandLine|contains|all": ["a", "b"]}, 'CommandLine contains @"a" and CommandLine contains @"b"'),
        ({"User": None}, "isempty(User)"),
        ({"User": "*"}, "isnotempty(User)"),
        ({"User|re": "^a.b"}, 'User matches regex @"^a.b"'),
        ({"User|re|i": "^a"}, 'User matches regex @"(?i)^a"'),
        ({"ProcessId|gte": 5}, "todouble(ProcessId) >= 5"),
        (
            {"a": {"User": "x"}, "b": {"User": "y"}, "c": {"Image": "z"}, "condition": "(a or c) and not b"},
            '(User =~ @"x" or Image =~ @"z") and not(User =~ @"y")',
        ),
    ],
)
def test_conditions_keep_their_meaning(detection, expected):
    assert where(detection) == expected


def test_queries_read_only_the_event_type_the_rule_is_about():
    text = query({"Image": "a"})
    assert text.count("EventID == 1\n") == 2 and "WindowsEvent" in text and "(Event\n" in text


def test_columns_are_renamed_to_those_of_the_table():
    assert where({"eventName": "x"}, {"product": "aws", "service": "cloudtrail"}) == 'EventName =~ @"x"'
    assert where({"head_branch": "x"}, {"product": "github", "service": "audit"}) == 'HeadBranch =~ @"x"'
    assert where({"EventID": 4720}, {"product": "windows", "service": "security"}) == "EventID == 4720"
    assert where({"sc-status": 404}, WEB) == 'scStatus =~ @"404"'


@pytest.mark.parametrize(
    ("detection", "logsource", "reason"),
    [
        ({"a": "b"}, {"product": "zeek", "service": "http"}, "no standard table for zeek/http"),
        ({"cs-nonsense": "b"}, WEB, "no known column for cs-nonsense"),
        ({"TargetObject": "b"}, {"category": "registry_delete", "product": "windows"}, "no standard table"),
    ],
)
def test_what_sentinel_cannot_answer_gets_no_query(detection, logsource, reason):
    with pytest.raises(sentinel.Unsupported, match=reason):
        query(detection, logsource)


EVENTS = [
    {"Image": r"C:\Windows\System32\cmd.exe", "CommandLine": 'cmd /c "a && b" > out.txt', "User": "kim"},
    {"Image": r"C:\WINDOWS\system32\CMD.EXE", "CommandLine": "cmd /c a &amp;&amp; b", "User": "ÉVA"},
    {"Image": r"C:\Temp\cmd.exe\x.exe", "CommandLine": "first\nsecond {third}", "User": "éva"},
    {"CommandLine": "b then a", "User": "10.1.2.3"},
    {"Image": r"C:\a+b (1)[x]^$.exe", "CommandLine": "a then b", "User": "fe80::1"},
    {"CommandLine": "it's <b>", "User": "*"},
]  # No empty values: unlike the matcher, Sentinel cannot tell them from missing ones.


@pytest.mark.skipif("I2D_TEST_KUSTO" not in os.environ, reason="set I2D_TEST_KUSTO to a Kusto engine")
@pytest.mark.parametrize(
    "detection",
    [
        {"CommandLine|contains": "a && b"},
        {"CommandLine|contains": "&amp;"},
        {"CommandLine|contains": '"a'},
        {"CommandLine|endswith": "{third}"},
        {"CommandLine|contains": "first\nsecond"},
        {"CommandLine|contains": ["<b>", "it's", "> out"]},
        {"CommandLine": "*a*b*"},
        {"CommandLine": "? then ?"},
        {"CommandLine|re": "^a.*b$"},
        {"Image": r"c:\windows\\*\cmd.exe"},
        {"Image": r"C:\a+b (1)[x]^$.exe"},
        {"Image|cased|endswith": "CMD.EXE"},
        {"Image": None},
        {"Image": "*"},
        {"User": "éva"},
        {"User": r"\*"},
        {"User|cidr": "10.0.0.0/8"},
        {"User|cidr": "fe80::/10"},
        {"a": {"CommandLine": "*"}, "f": {"User|cidr": "10.0.0.0/8"}, "condition": "a and not f"},
        {"a": {"CommandLine": "*"}, "f": {"Image|endswith": ".exe"}, "condition": "a and not f"},
    ],
)
def test_kusto_agrees_with_the_native_matcher(detection):
    source = rule_for(detection)
    logic = RuleLogic(SigmaRule.from_yaml(source))
    expected = {i for i, e in enumerate(EVENTS) if logic.matches(e)}
    assert 0 < len(expected) < len(EVENTS)
    assert sentinel.KustoEngine(os.environ["I2D_TEST_KUSTO"]).run(source, EVENTS) == expected


@pytest.mark.skipif("I2D_TEST_KUSTO" not in os.environ, reason="set I2D_TEST_KUSTO to a Kusto engine")
def test_every_table_can_be_read():
    """Each source's query finds an event stored in the layout of each of its tables."""
    engine = sentinel.KustoEngine(os.environ["I2D_TEST_KUSTO"])
    sources = [dict(zip(("product", "category", "service"), key)) for key in sentinel.SOURCES]
    sources += [{"product": p, "category": "network_connection"} for p in ("windows", "linux")]
    for source in sources:
        logsource = {k: v for k, v in source.items() if v}
        log = SigmaRule.from_yaml(rule_for({"a": "b"}, logsource))
        for name in sentinel._source(log).columns or ["DestinationIp"]:
            events = [{name: "4720"}, {name: "1"}, {}]
            # Not 'equals': the address of a website is read with 'http://' in front.
            test = name if name in ("EventID", "LogonType") else f"{name}|endswith"
            assert engine.run(rule_for({test: "4720"}, logsource), events) == {0}, (logsource, name)


def test_spaces_that_iis_writes_as_plus_signs_still_match():
    text = query({"cs-user-agent|contains": "a b"}, WEB)
    assert re.search(r'replace_string\(csUserAgent, "\+", " "\)', text) and 'contains @"a b"' in text
