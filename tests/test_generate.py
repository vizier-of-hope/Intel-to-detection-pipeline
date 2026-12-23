from hashlib import sha256

import pytest
import yaml

from i2d import gates, generate, indicators, pipeline
from i2d.extract import extract
from i2d.models import Outcome

from .conftest import AS_OF, KNOWN_GOOD

DLL, EXE, JS, UNKNOWN = (sha256(name).hexdigest() for name in (b"i2d 1", b"i2d 2", b"i2d 3", b"i2d 4"))
BODY = f"""# Indicators
- evil-host[.]com
- 96.62.217[.]74
- hxxps://evil-host[.]com/a?b=*c
- {DLL} loader.dll
- {EXE} dropper.exe
- {JS} stage.js
- {UNKNOWN}
"""


@pytest.fixture
def built(make_report, baseline):
    report = make_report(BODY)
    found = extract(report)
    indicators.validate(found, report, pipeline.load_policy(), AS_OF, [], None, baseline)
    return {stem: (yaml.safe_load(rule), tests) for stem, rule, tests in generate.build(found, report, baseline)}


def test_a_rule_per_log_source(built):
    assert set(built) == {
        "ioc_dns_query", "ioc_network_connection", "ioc_proxy_url",
        "ioc_process_creation", "ioc_image_load", "ioc_create_stream_hash",
    }  # fmt: skip


def test_hashes_go_where_that_kind_of_file_is_logged(built):
    def digests(stem):
        (values,) = built[stem][0]["detection"]["selection"].values()
        return {v.removeprefix("SHA256=").lower() for v in values}

    assert digests("ioc_image_load") == {DLL, UNKNOWN}
    assert digests("ioc_process_creation") == {EXE, UNKNOWN}
    assert digests("ioc_create_stream_hash") == {JS, UNKNOWN}


def test_events_are_real_ones_with_only_the_indicator_replaced(built):
    _, tests = built["ioc_dns_query"]
    original = KNOWN_GOOD["dns_query"][0]
    event = tests["positives"][0]["event"]
    assert tests["positives"][0]["origin"] == "transplant"
    assert {k for k in event if event[k] != original.get(k)} == {"QueryName"}


def test_subdomains_are_covered_by_their_parent(make_report, baseline):
    report = make_report("# Indicators\n- evil-host[.]com\n- cdn.evil-host[.]com\n- cdn.other-host[.]net")
    found = extract(report)
    indicators.validate(found, report, pipeline.load_policy(), AS_OF, [], None, baseline)
    ((_, rule, tests),) = generate.build(found, report, baseline)
    assert yaml.safe_load(rule)["detection"]["selection_exact"]["QueryName"] == ["evil-host.com", "cdn.other-host.net"]
    context = gates.Context(report, found, baseline, pipeline.load_policy())
    assert gates.check(rule, tests, "r.yml", "indicator", context).outcome is Outcome.VALIDATED


def test_url_wildcards_are_literal(built):
    (value,) = built["ioc_proxy_url"][0]["detection"]["selection"]["c-uri|contains"]
    assert value == r"://evil-host.com/a\?b=\*c"


def test_rules_expire_with_their_infrastructure(built):
    assert built["ioc_network_connection"][0]["expires"] == "2027-03-10"
    assert "expires" not in built["ioc_process_creation"][0]


def test_ids_are_stable(make_report, baseline, built):
    report = make_report(BODY)
    found = extract(report)
    indicators.validate(found, report, pipeline.load_policy(), AS_OF, [], None, baseline)
    again = {stem: yaml.safe_load(rule)["id"] for stem, rule, _ in generate.build(found, report, baseline)}
    assert again == {stem: rule["id"] for stem, (rule, _) in built.items()}
    assert len(set(again.values())) == len(again)


def _built(make_report, baseline, body, **meta):
    report = make_report(body, **meta)
    found = extract(report)
    indicators.validate(found, report, pipeline.load_policy(), AS_OF, [], None, baseline)
    context = gates.Context(report, found, baseline, pipeline.load_policy())
    built = generate.build(found, report, baseline)
    return {
        stem: (yaml.safe_load(rule), gates.check(rule, tests, "r.yml", "indicator", context))
        for stem, rule, tests in built
    }


def test_attackers_addresses_are_looked_for_where_they_appear(make_report, baseline):
    body = """# Malicious IP addresses
- 185.93.89[.]43 - payload server
- 45.61.137[.]16 - source of exploit attempts

# Source addresses
- 58.213.79[.]138
- 185.93.89[.]43"""
    rules = _built(make_report, baseline, body)
    assert set(rules) == {"ioc_network_connection", "ioc_web_client"}
    assert rules["ioc_network_connection"][0]["detection"]["selection"] == {"DestinationIp": ["185.93.89.43"]}
    client = rules["ioc_web_client"][0]
    assert client["logsource"] == {"category": "webserver"}
    assert client["detection"]["selection"] == {"c-ip": ["185.93.89.43", "45.61.137.16", "58.213.79.138"]}
    assert rules["ioc_web_client"][1].outcome is Outcome.PROVISIONAL  # there is no web server baseline


def test_addresses_that_sign_in_are_looked_for_in_the_sign_in_log(make_report, baseline):
    body = """# Indicators
- 185.93.89[.]43
# Sign-in addresses
- 45.61.137[.]16"""
    rules = _built(make_report, baseline, body)
    assert set(rules) == {"ioc_network_connection", "ioc_sign_in"}
    sign_in = rules["ioc_sign_in"][0]
    assert sign_in["logsource"] == {"product": "azure", "service": "signinlogs"}
    assert sign_in["detection"]["selection"] == {"IPAddress": ["45.61.137.16"]}


def test_hashes_of_files_that_never_run_get_no_linux_rule(make_report, baseline):
    body = f"# Indicators\n- {'0c5486f1' * 8} - package.whl\n- {'1d5486f1' * 8} - workflow.yml"
    assert _built(make_report, baseline, body, platform="linux") == {}


def test_delphi_libraries_are_looked_for_among_loaded_modules(make_report, baseline):
    assert set(_built(make_report, baseline, f"# Indicators\n- {'0c5486f1' * 8} - evil.bpl")) == {"ioc_image_load"}


def test_linux_attacks_get_linux_rules(make_report, baseline):
    body = f"""# Indicators
- evil-host[.]com
- 185.93.89[.]43
- {"0c5486f1" * 8} - bot"""
    rules = _built(make_report, baseline, body, platform="linux")
    assert {stem: r["logsource"] for stem, (r, _) in rules.items()} == {
        "ioc_dns_query": {"category": "dns"},
        "ioc_network_connection": {"category": "network_connection", "product": "linux"},
        "ioc_process_creation": {"category": "process_creation", "product": "linux"},
    }
    # Windows logs say nothing about Linux, so nothing here may count as measured.
    assert {result.outcome for _, result in rules.values()} == {Outcome.PROVISIONAL}


@pytest.mark.parametrize(
    ("heading", "expected"),
    [
        ("# Sign-in addresses\n## Hong Kong", {"ioc_sign_in"}),
        ("# Sign in addresses", {"ioc_sign_in"}),
        ("# Sign-in IPs", {"ioc_sign_in"}),
        ("# Sign-in source addresses", {"ioc_sign_in"}),
        ("# Suspicious login IP addresses", {"ioc_sign_in"}),
        ("# Source addresses\n## Hong Kong", {"ioc_web_client"}),
        # Victims connect to these.
        ("# Fake login addresses", {"ioc_network_connection"}),
        ("# Login page addresses", {"ioc_network_connection"}),
        ("# Sign-in addresses\n## C2 servers", {"ioc_network_connection"}),
        ("# Sign-in addresses\n# Servers", {"ioc_network_connection"}),
    ],
)
def test_headings_say_which_log_shows_an_address(make_report, baseline, heading, expected):
    assert set(_built(make_report, baseline, f"{heading}\n- 45.61.137[.]16")) == expected


def test_an_address_can_work_in_several_ways(make_report, baseline):
    body = "# Sign-in addresses\n- 45.61.137[.]16 - also a scanner that attacks web servers"
    assert set(_built(make_report, baseline, body)) == {"ioc_sign_in", "ioc_web_client"}


def test_sign_in_result_codes_are_text_as_in_the_real_log(make_report, baseline):
    report = make_report("# Sign-in addresses\n- 45.61.137[.]16")
    found = extract(report)
    indicators.validate(found, report, pipeline.load_policy(), AS_OF, [], None, baseline)
    ((_, _, tests),) = generate.build(found, report, baseline)
    assert {type(c["event"]["ResultType"]) for c in tests["positives"] + tests["negatives"]} == {str}


@pytest.mark.parametrize(
    ("note", "expected"),
    [
        ("miner unpacked from update.tar.gz", {"ioc_process_creation"}),
        ("ELF backdoor started by docker-compose.yml", {"ioc_process_creation"}),
        ("evil-1.0.tgz", set()),
        ("config.json", set()),
        ("notes.pdf", set()),
    ],
)
def test_only_the_files_own_name_says_that_it_never_runs(make_report, baseline, note, expected):
    body = f"# Indicators\n- {'0c5486f1' * 8} - SHA-256, {note}"
    assert set(_built(make_report, baseline, body, platform="linux")) == expected
