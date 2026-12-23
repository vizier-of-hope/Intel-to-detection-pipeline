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
