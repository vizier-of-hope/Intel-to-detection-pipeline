"""The shipped cases' indicators. `i2d run cases/*` validates their rules as well."""

import pytest

from i2d import pipeline, report
from i2d.models import Status, Verdict

from .conftest import AS_OF, CASE

CASES = sorted(p.parent for p in CASE.parent.glob("*/report.md"))

# What each report mentions that must not be blocked without a person's decision, or at all.
NOT_ACCEPTED = {
    "2026-10-php2shell-potassium": set(),
    "2026-11-softwareok-devicesync": {"py_client_dsv2.py"},
    "2026-12-ahk-specterpoll": {
        "168.119.5.122",  # not seen for over 90 days
        "1a7be566e022c46f6601306ce696ecc5e66692268d2f041820a12899b4ef7503",  # AutoHotkey itself
    },
    "2026-12-artex-agents": {  # Unit 42 advises against blocking these
        "31.40.205.155", "173.254.220.78", "103.100.158.103", "152.233.51.12",
    },
    "2026-12-asyncrat-wav": set(),
    "2026-12-clickfix-nodejs": {"threathunter.ai"},
    "2026-12-cracked-software-loader": {"https://rebrand.ly/rebwtek"},
    "2026-12-deutz-serdia": {"deutz-diagnose.de"},  # the vendor's own server, breached
    "2026-12-domino-java-shell": {"slf4j_g.zip", "std_logger.zip", "logdep.zip"},
    "2026-12-farfli-rat": {
        "zip.zip", "payment_obligation_summary_20261123.zip",
        "xxkren.hkg.bcebos.com", "qdxz4578.hkg.bcebos.com",  # cloud storage
    },
    "2026-12-gitcopies-prompt-injection": {"index.md"},
    "2026-12-golden-gh0st": {
        "image2026112567441.com",  # a program, despite its name
        "35.77.228.201",  # an address of Amazon's cloud
        "1f5909d4419c75892bcac6285c76e14342d5f97b3c4ab00fe02ca4a8ac897105",  # legitimate programs
        "33a5f646d871624b12833b34a92631788400ba42588abc4835f7f96a705a7089",
    },
    "2026-12-hashicorp-ci-secrets": {"32.197.127.15"},  # on Amazon's cloud
    "2026-12-iis2bleed": {"asp.net"},
    "2026-12-israel-tax-rmm": {"israel_tax_authority.zip", "document.zip"},
    "2026-12-iso-valleyrat": {
        "a150614db8802e3700db945c42f7e9c2fb03cfdcbea7854b0b072a2e35a11b77",  # a legitimate signed program
        "polygon-bor-rpc.publicnode.com", "polygon.gateway.tenderly.co", "polygon.api.onfinality.io",
        "cloudflare-dns.com", "dns.google", "doh.pub", "dns.alidns.com",
    },
    "2026-12-ivanti-itsm": {"20.190.144.170", "40.126.35.153"},  # Microsoft's own sign-in servers
    "2026-12-jsceal": set(),
    "2026-12-jscript-screenconnect": set(),
    "2026-12-mirth-cve-2026-128050": {"mirth.properties", "deploy.sh"},
    "2026-12-mssql-writepage": set(),
    "2026-12-nemesiis": {
        "asp.net", "www.supportxmr.com",  # a product name, and a legitimate mining pool
        "179.43.175.22.nip.io", "exoticamart.oss-ap-southeast-1.aliyuncs.com",  # on shared services
    },
    "2026-12-nemesiis-worm": {"asp.net"},
    "2026-12-olympic-rat": set(),
    "2026-12-pendlock": {"13.250.45.121"},  # an address of Amazon's cloud
    "2026-12-pymilvus": set(),
    "2026-12-redis-ci-secrets": set(),
    "2026-12-remus-issue-replies": set(),
    "2026-12-rust-llm-stealer": {"api.groq.com", "api.telegram.org"},
    "2026-12-spectral-llm-agent": {"api.groq.com"},
    "2026-12-suomirat": set(),
    "2026-12-teams-mister-shell": {
        "https://nodejs.org/dist/v18.19.0/node-v18.19.0-win-x64.zip", "node-v18.19.0-win-x64.zip",
        "fpsrc-namezone.centralus.cloudapp.azure.com", "172.169.234.136",  # shared hosting
        "46.149.73.84", "2.26.53.194", "45.61.130.32",  # not seen for over 90 days
    },
    "2026-12-tonrat-hospitality": {
        "images_20261125_161455.zip", "images_20261202_095540.zip", "images_20261124_170837.zip",
    },
    "2026-12-vite-havoc": set(),
    "2026-12-wallet-fix-phishing": set(),
    "2026-12-xise-rat": {"33bbf5a.cat"},  # an image file
}  # fmt: skip

# Their sources describe what happens in the logs and name no attacker infrastructure.
BEHAVIOUR_ONLY = {"2026-12-iis2bleed", "2026-12-redis-ci-secrets"}


@pytest.mark.parametrize("case", CASES, ids=lambda p: p.name)
def test_case_indicators(case):
    source = report.load(case / "report.md")
    assert source.meta["id"] == case.name
    assert [f for f in report.validate(source, AS_OF) if f.status is Status.FAIL] == []
    found = pipeline.validate_indicators(source, pipeline.load_policy(), AS_OF, [], None, case)
    assert {i.value for i in found if i.verdict is not Verdict.ACCEPTED} == NOT_ACCEPTED[case.name]
    assert any(i.verdict is Verdict.ACCEPTED for i in found) == (case.name not in BEHAVIOUR_ONLY)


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
