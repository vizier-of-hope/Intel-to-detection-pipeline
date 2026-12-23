import pytest

from i2d.extract import extract, refang, scan_line


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        # Defanging styles seen in published reports.
        ("evil-host[.]com", [("domain", "evil-host.com")]),
        ("evil-host(.)com and evil-two[dot]com", [("domain", "evil-host.com"), ("domain", "evil-two.com")]),
        ("hxxps[:]//evil-host[.]com/a?b=c", [("url", "https://evil-host.com/a?b=c")]),
        ("hzzp://evil-host[.]com/a", [("url", "http://evil-host.com/a")]),
        ("hXXp://EVIL-host[.]com/CaseKept", [("url", "http://evil-host.com/CaseKept")]),
        ("evil-host[.]com/gate.php", [("url", "evil-host.com/gate.php")]),
        ("212[.]192.241.72/bins/dark.arm5", [("url", "212.192.241.72/bins/dark.arm5")]),
        ("hxxps[:]//evil-host[.]com\u2014the same server", [("url", "https://evil-host.com")]),
        ("*.evil-host[.]com", [("domain", "evil-host.com")]),
        ("ops[@]evil-host[.]com", [("email", "ops@evil-host.com")]),
        ("45.9.148[.]93:8080", [("ipv4", "45.9.148.93")]),
        ("45.9.148[.]0/24", [("cidr", "45.9.148.0/24")]),
        ("2a03:b0c0:1:e0::6134[:]e001", [("ipv6", "2a03:b0c0:1:e0::6134:e001")]),
        (r"\\evil-host[.]com@80\share\a.msi", [("domain", "evil-host.com")]),
        ("file://5.181.159[.]76@80/Downloads/", [("ipv4", "5.181.159.76")]),
        ("[text](https://evil-host.com/a](b)", [("url", "https://evil-host.com/a")]),
        ("(see hxxp://evil-host[.]com/a_(b)).", [("url", "http://evil-host.com/a_(b)")]),
        # Things that merely look like indicators.
        ("Chrome/120.0.6099.71 and version 10.0.19041.1", []),
        ("at 18:58:17 UTC, std::cout", []),
        (r"C:\Users\kim\AppData\node.exe and HostRuntime89.vbs", []),
        ("System.Net.WebClient", []),
        ("cmd[.]exe", []),
        ("co.uk", []),
    ],
)
def test_scan_line(line, expected):
    assert scan_line(refang(line)) == expected


def test_url_parts_are_not_reported_separately():
    digest = "a1b2c3d4" * 8
    assert scan_line(f"https://bazaar.example.org/sample/{digest}/") == [
        ("url", f"https://bazaar.example.org/sample/{digest}/")
    ]


def test_malformed_url_does_not_crash():
    assert scan_line("http://[url") == [("url", "http://[url")]


def test_occurrences_record_where_and_how(make_report):
    report = make_report("# Notes\nSeen at evil-host[.]com.\n\n# References\n- https://labs.example.com/post")
    domain, url = extract(report)
    assert (domain.occurrences[0].defanged, domain.occurrences[0].context) == (True, "prose")
    assert (url.occurrences[0].defanged, url.occurrences[0].context) == (False, "reference")
    # Line numbers must point into the file, front matter included.
    line = report.path.read_text().splitlines()[domain.occurrences[0].line - 1]
    assert line == "Seen at evil-host[.]com."


def test_hash_is_tied_to_the_file_its_entry_names(make_report):
    first, second = "1f" * 32, "2e" * 32
    body = f"""# Files
- {first} - Node.js unpacker, TanSlate.js

- SHA256 hash: {second}
- File size: 12 bytes
- File location: C:\\Users\\Public\\payload.dll
"""
    assert [i.file_name for i in extract(make_report(body))] == ["TanSlate.js", "payload.dll"]
