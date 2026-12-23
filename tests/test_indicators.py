from datetime import date

import pytest

from i2d.baseline import Baseline
from i2d.corroborate import FeedFile
from i2d.models import Verdict

SHA = "02b2d470e1bd063d57603501d393c77ea8c5a4d3d68c974a13181d84798e3d1c"


def why(ind) -> str:
    return "; ".join(f"{f.check}: {f.detail}" for f in ind.findings if f.status in ("fail", "warn"))


def test_clean_indicators_are_accepted(judge):
    found = judge(f"""# Indicators
- evil-host[.]com
- hxxps://evil-host[.]com/a
- 96.62.217[.]74
- {SHA} - dropper.exe""")
    assert len(found) == 4
    assert {i.verdict for i in found.values()} == {Verdict.ACCEPTED}


@pytest.mark.parametrize(
    ("line", "check", "reason"),
    [
        # An IP that cannot belong to an attacker on the internet.
        ("10.1.2[.]3", "form", "not a public address"),
        ("127.0.0[.]1", "form", "not a public address"),
        ("192.0.2[.]10", "form", "not a public address"),
        ("300.1.2[.]3", "form", "not a valid IP"),
        ("hxxp://192.168.1[.]5/a.exe", "form", "not a public address"),
        # Hashes that identify nothing.
        (f"SHA256: {SHA[:-1]}", "form", "63 hex digits, but sha256 has 64"),
        ("SHA256: " + "0" * 64, "form", "placeholder"),
        ("MD5: d41d8cd98f00b204e9800998ecf8427e", "warninglist", "empty-hashes"),
        ("MD5: 44d88612fea8a8f36de82e1278abb02f", "warninglist", "eicar.com"),
        # Hex strings that are not file hashes at all.
        ("JA3: 2800f914a7a4ba98aa9df62d316a460c", "assertion", "JA3"),
        ("XOR key 997d18207366377598cbccb1392b2574", "assertion", "XOR key"),
        ("commit 4a4ef493e3a1488c6e321570238084b38948f6db", "assertion", "commit"),
        # Domains.
        ("example[.]com", "warninglist", "rfc6761"),
        ("payload.zip", "assertion", "file name"),
    ],
)
def test_impossible_indicators_are_rejected(judge, line, check, reason):
    (ind,) = judge(f"# Indicators\n- {line}").values()
    assert ind.verdict is Verdict.REJECTED
    assert any(f.check == check and f.status == "fail" and reason in f.detail for f in ind.findings), why(ind)


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("104.16.1[.]1", "cloudflare"),
        ("8.8.8[.]8", "public-dns"),
        ("raw.githubusercontent[.]com", "popular or shared"),
        ("www.linkedin[.]com", "popular or shared"),
        ("45.9.148[.]0/24", "256 addresses"),
        ("MD5: 32b38c8471b1debc3702b01d48e67bc45a1b2c3d", "labelled md5 but has the length of sha1"),
        ("evil-host.com", "not defanged"),
    ],
)
def test_doubtful_indicators_need_an_analyst(judge, line, reason):
    (ind,) = judge(f"# Indicators\n- {line}").values()
    assert ind.verdict is Verdict.REVIEW
    assert reason in why(ind)


def test_url_on_a_trusted_host_is_usable_but_the_host_is_not(judge):
    found = judge("# Indicators\n- hxxps://raw.githubusercontent[.]com/x/y/main/a.ps1\n- raw.githubusercontent[.]com")
    assert found["https://raw.githubusercontent.com/x/y/main/a.ps1"].verdict is Verdict.ACCEPTED
    assert found["raw.githubusercontent.com"].verdict is Verdict.REVIEW


def test_platform_tenant_is_not_judged_by_its_platform(judge):
    assert judge("# Indicators\n- evil-tenant-x1.github[.]io")["evil-tenant-x1.github.io"].verdict is Verdict.ACCEPTED


def test_mentions_and_citations_are_not_indicators(judge):
    found = judge("""# Overview
First described by ThreatHunter.ai. The C2 is evil-host[.]com.

# References
- https://labs.example.com/other""")
    assert found["evil-host.com"].verdict is Verdict.ACCEPTED
    assert found["threathunter.ai"].verdict is Verdict.REJECTED
    assert found["https://labs.example.com/other"].verdict is Verdict.REJECTED


def test_defanged_or_hashed_values_below_a_references_heading_are_not_lost(judge):
    found = judge(f"# References\n- https://labs.example.com/other\n\n- evil-host[.]com {SHA}")
    assert found["evil-host.com"].verdict is Verdict.REVIEW  # odd enough to look at
    assert found[SHA].verdict is Verdict.ACCEPTED


@pytest.mark.parametrize(
    "text",
    [
        f"# Indicators\n- {SHA} - Abused legitimate profiling binary (renamed)",
        f"# Legitimate signed executable, not malicious on its own\n- {SHA} - host.exe",
        "# Indicators\nThe script downloads a legitimate runtime (hxxps[:]//tool-host[.]net/a.zip) with curl.",
        "# Indicators\n- tool-host[.]net (benign service; do not block)",
        "# Indicators\n- tool-host[.]net - HTTPS traffic, not inherently malicious",
    ],
)
def test_what_attackers_abuse_is_not_what_they_own(judge, text):
    (ind,) = judge(text).values()
    assert ind.verdict is Verdict.REVIEW
    assert "not theirs" in why(ind)


@pytest.mark.parametrize(
    "text",
    [
        f"# Malicious DLL side-loaded by a legitimate program\n- {SHA} - evil.dll",
        "# Indicators\n- evil-host[.]com (payload server; swaps to benign decoy)",
    ],
)
def test_mentioning_something_harmless_does_not_clear_an_indicator(judge, text):
    (ind,) = judge(text).values()
    assert ind.verdict is Verdict.ACCEPTED, why(ind)


def test_source_addresses_are_indicators_not_references(judge):
    found = judge(
        "# Source addresses\n- 45.61.137[.]16\n- 58.213.79[.]138 - should not be blocked\n# Sources\n- evil-host[.]com"
    )
    assert found["45.61.137.16"].verdict is Verdict.ACCEPTED
    assert found["45.61.137.16"].directions == {"inbound"}
    assert found["58.213.79.138"].verdict is Verdict.REVIEW
    assert "'should not be blocked': the report advises against" in " ".join(
        f.detail for f in found["58.213.79.138"].findings
    )


def test_an_indicators_own_last_seen_date_beats_the_reports(judge):
    found = judge("""# C2 servers
- 96.62.217[.]74 (C2 panel; last seen 2026-05-20)
- 96.62.217[.]75 (C2 panel; last seen 2026-10-25)
- 96.62.217[.]76 (C2 panel; last seen 2026-99-99)""")
    assert "last seen 217 days ago" in why(found["96.62.217.74"])
    assert found["96.62.217.75"].valid_until == date(2027, 1, 23)
    assert found["96.62.217.76"].valid_until == date(2027, 3, 10)  # falls back to the report's date


def test_infrastructure_goes_stale_but_hashes_do_not(judge):
    body = f"# Indicators\n- 96.62.217[.]74\n- evil-host[.]com\n- {SHA} a.exe"
    seen = date(2026, 12, 10)
    found = judge(body, as_of=date(2027, 3, 10))  # exactly 90 days later
    assert found["96.62.217.74"].valid_until == date(2027, 3, 10)
    assert found["96.62.217.74"].verdict is Verdict.ACCEPTED
    found = judge(body, as_of=date(2027, 3, 11))
    assert found["96.62.217.74"].verdict is Verdict.REVIEW
    assert found["evil-host.com"].verdict is Verdict.ACCEPTED
    found = judge(body, as_of=date(2036, 1, 1), observed=seen)
    assert found["evil-host.com"].verdict is Verdict.REVIEW
    assert found[SHA].verdict is Verdict.ACCEPTED


def test_indicator_in_known_good_telemetry_needs_an_analyst(judge, baseline):
    found = judge("# Indicators\n- vendor-site[.]net\n- 23.203.78[.]112\n- evil-host[.]com", baseline=baseline)
    assert "100 time(s) in your own logs (dns_query)" in why(found["vendor-site.net"])
    assert "in your own logs (network_connection)" in why(found["23.203.78.112"])
    assert found["evil-host.com"].verdict is Verdict.ACCEPTED


def test_the_packaged_logs_are_not_called_your_own(judge, baseline):
    packaged = Baseline(baseline.directory)
    packaged.own = set()
    found = judge("# Indicators\n- vendor-site[.]net", baseline=packaged)
    assert "100 time(s) in known-good telemetry" in why(found["vendor-site.net"])


def feed(tmp_path, *rows) -> FeedFile:
    path = tmp_path / "feed.csv"
    path.write_text("indicator,source,reference,verdict\n" + "\n".join(rows) + "\n")
    return FeedFile(path)


def test_weak_source_needs_a_second_one(judge, tmp_path):
    body = "# Indicators\n- evil-host[.]com"
    assert judge(body, reliability="D")["evil-host.com"].verdict is Verdict.REVIEW
    other = feed(tmp_path, "evil-host.com,OtherVendor,https://other.example.org/x,malicious")
    ind = judge(body, reliability="D", sources=[other])["evil-host.com"]
    assert (ind.verdict, ind.corroboration) == (Verdict.ACCEPTED, "corroborated")


@pytest.mark.parametrize(
    "row",
    [
        "evil-host.com,SomeFeed,https://www.labs.example.com/post/,malicious",  # cites the report under test
        "evil-host.com,Example Labs,,malicious",  # is its publisher
    ],
)
def test_a_report_cannot_corroborate_itself(judge, tmp_path, row):
    ind = judge("# Indicators\n- evil-host[.]com", reliability="D", sources=[feed(tmp_path, row)])["evil-host.com"]
    assert (ind.verdict, ind.corroboration) == (Verdict.REVIEW, "single-source")
    assert "repeats of this report" in why(ind)


def test_conflicting_source_sends_it_to_review(judge, tmp_path):
    ind = judge("# Indicators\n- evil-host[.]com", sources=[feed(tmp_path, "evil-host.com,CDN list,,benign")])
    assert (ind["evil-host.com"].verdict, ind["evil-host.com"].corroboration) == (Verdict.REVIEW, "disputed")


def test_analyst_decides_doubtful_cases_but_not_impossible_ones(judge):
    def decide(value, verdict="accept"):
        return {value: {"value": value, "verdict": verdict, "analyst": "kim", "reason": "dedicated host"}}

    body = "# Indicators\n- 104.16.1[.]1\n- 10.1.2[.]3\n- evil-host[.]com"
    assert judge(body, decisions=decide("104.16.1.1"))["104.16.1.1"].verdict is Verdict.ACCEPTED
    assert judge(body, decisions=decide("evil-host.com", "reject"))["evil-host.com"].verdict is Verdict.REJECTED
    private = judge(body, decisions=decide("10.1.2.3"))["10.1.2.3"]
    assert private.verdict is Verdict.REJECTED
    assert "cannot overrule" in why(private)


def test_addresses_under_a_sign_in_heading_count_as_listed(judge):
    found = judge("# Sign-in addresses\n## Hong Kong\n- 43.129.162.44\n# Indicators\n- evil-host[.]com")
    assert found["43.129.162.44"].verdict is Verdict.REVIEW  # not defanged, but not mere prose either
