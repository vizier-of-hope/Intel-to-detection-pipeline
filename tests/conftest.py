import json
import lzma
from datetime import date
from pathlib import Path

import pytest
import yaml

from i2d import pipeline, report
from i2d.baseline import Baseline

AS_OF = date(2026, 12, 23)
META = {
    "id": "case-1",
    "title": "Test report",
    "source": "Example Labs",
    "source_url": "https://labs.example.com/post",
    "reliability": "B",
    "published": date(2026, 12, 18),
    "observed": date(2026, 12, 10),
    "tlp": "CLEAR",
}

# Small stand-in for the packaged baseline, so most tests run in milliseconds.
KNOWN_GOOD = {
    "process_creation": [
        {"Image": r"C:\Windows\System32\svchost.exe", "ParentImage": r"C:\Windows\System32\services.exe",
         "CommandLine": "svchost.exe -k netsvcs", "User": "SYSTEM",
         "Hashes": "SHA1=" + "A1" * 20 + ",MD5=" + "0F1E2D3C" * 4 + ",SHA256=" + "9F86D081884C7D65" * 4},
        {"Image": r"C:\Windows\System32\curl.exe", "ParentImage": r"C:\Windows\System32\cmd.exe",
         "CommandLine": "curl.exe https://updates.vendor-site.net/version", "User": "kim", "Hashes": ""},
    ],
    "dns_query": [{"QueryName": "updates.vendor-site.net", "Image": r"C:\Windows\System32\svchost.exe"}],
    "network_connection": [{"DestinationIp": "23.203.78.112", "DestinationPort": 443, "Image": r"C:\app.exe"}],
}  # fmt: skip


@pytest.fixture(scope="session")
def baseline(tmp_path_factory) -> Baseline:
    directory = tmp_path_factory.mktemp("baseline")
    for category, events in KNOWN_GOOD.items():
        with lzma.open(directory / f"{category}.jsonl.xz", "wt", encoding="utf-8") as f:
            f.writelines(json.dumps({"n": 100, "e": e}) + "\n" for e in events)
    return Baseline(directory)


@pytest.fixture
def make_report(tmp_path):
    def make(body: str, **meta) -> report.Report:
        path = tmp_path / "report.md"
        merged = {k: v for k, v in {**META, **meta}.items() if v is not None}
        path.write_text(f"---\n{yaml.safe_dump(merged)}---\n{body}\n", encoding="utf-8")
        return report.load(path)

    return make


@pytest.fixture
def judge(make_report):
    """Validate a report body; returns {value: indicator}."""

    def run(body: str, sources=(), baseline=None, decisions=None, as_of=AS_OF, **meta) -> dict:
        from i2d import indicators
        from i2d.extract import extract

        source = make_report(body, **meta)
        found = extract(source)
        indicators.validate(found, source, pipeline.load_policy(), as_of, list(sources), decisions, baseline)
        return {i.value: i for i in found}

    return run


CASE = Path(__file__).parent.parent / "cases" / "2026-12-clickfix-nodejs"
