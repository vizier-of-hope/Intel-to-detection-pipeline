"""The shipped cases' indicators. `i2d run cases/*` validates their rules as well."""

import pytest

from i2d import pipeline, report
from i2d.models import Status, Verdict

from .conftest import AS_OF, CASE

CASES = sorted(p.parent for p in CASE.parent.glob("*/report.md"))

# What each report mentions that must not be blocked without a person's decision, or at all.
NOT_ACCEPTED = {
    "2026-10-php2shell-potassium": set(),
    "2026-12-artex-agents": {  # Unit 42 advises against blocking these
        "31.40.205.155", "173.254.220.78", "103.100.158.103", "152.233.51.12",
    },
    "2026-12-clickfix-nodejs": {"threathunter.ai"},
    "2026-12-iso-valleyrat": {
        "a150614db8802e3700db945c42f7e9c2fb03cfdcbea7854b0b072a2e35a11b77",  # a legitimate signed program
        "polygon-bor-rpc.publicnode.com", "polygon.gateway.tenderly.co", "polygon.api.onfinality.io",
        "cloudflare-dns.com", "dns.google", "doh.pub", "dns.alidns.com",
    },
    "2026-12-jscript-screenconnect": set(),
    "2026-12-mirth-cve-2026-128050": {"mirth.properties", "deploy.sh"},
    "2026-12-mssql-writepage": set(),
    "2026-12-nemesiis": {
        "asp.net", "www.supportxmr.com",  # a product name, and a legitimate mining pool
        "179.43.175.22.nip.io", "exoticamart.oss-ap-southeast-1.aliyuncs.com",  # on shared services
    },
    "2026-12-remus-issue-replies": set(),
    "2026-12-teams-mister-shell": {
        "https://nodejs.org/dist/v18.19.0/node-v18.19.0-win-x64.zip", "node-v18.19.0-win-x64.zip",
        "fpsrc-namezone.centralus.cloudapp.azure.com", "172.169.234.136",  # shared hosting
        "46.149.73.84", "2.26.53.194", "45.61.130.32",  # not seen for over 90 days
    },
    "2026-12-tonrat-hospitality": {
        "images_20261125_161455.zip", "images_20261202_095540.zip", "images_20261124_170837.zip",
    },
}  # fmt: skip


@pytest.mark.parametrize("case", CASES, ids=lambda p: p.name)
def test_case_indicators(case):
    source = report.load(case / "report.md")
    assert source.meta["id"] == case.name
    assert [f for f in report.validate(source, AS_OF) if f.status is Status.FAIL] == []
    found = pipeline.validate_indicators(source, pipeline.load_policy(), AS_OF, [], None, case)
    assert {i.value for i in found if i.verdict is not Verdict.ACCEPTED} == NOT_ACCEPTED[case.name]
    assert any(i.verdict is Verdict.ACCEPTED for i in found)


def test_other_publishers_confirm_nemesiis_indicators():
    case = CASE.parent / "2026-12-nemesiis"
    found = pipeline.validate_indicators(report.load(case / "report.md"), pipeline.load_policy(), AS_OF, [], None, case)
    state = {i.value: i.corroboration for i in found}
    assert state["45.39.198.18"] == "corroborated"
    assert state["212.83.162.37"] == "single-source"


def test_rule_ids_are_unique_across_cases():
    import yaml

    rules = [p for p in CASE.parent.glob("*/rules/*.yml") if not p.name.endswith(".tests.yml")]
    ids = [yaml.safe_load(p.read_text(encoding="utf-8"))["id"] for p in rules]
    assert len(ids) == len(set(ids)) > 15
