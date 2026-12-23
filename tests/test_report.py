from datetime import date

import pytest

from i2d import attack, report
from i2d.models import Status

from .conftest import AS_OF


def failures(source, as_of=AS_OF) -> dict[str, str]:
    return {f.check: f.detail for f in report.validate(source, as_of) if f.status is Status.FAIL}


def test_sound_report_passes(make_report):
    attack_claims = [{"id": "T1059.005", "name": "Visual Basic"}]
    assert failures(make_report("Uses T1105 and CVE-2026-1234.", attack=attack_claims)) == {}


@pytest.mark.parametrize(
    ("meta", "check"),
    [
        ({"source_url": None}, "metadata"),
        ({"reliability": "AB"}, "reliability"),
        ({"tlp": "WHITE"}, "tlp"),
        ({"published": date(2027, 1, 1)}, "dates"),  # not yet
        ({"observed": date(2026, 12, 19)}, "dates"),  # seen after it was published
        ({"published": "last week"}, "dates"),
        ({"id": "../../etc"}, "id"),
        ({"id": "a/b"}, "id"),
        ({"attack": ["T1105"]}, "attack"),
    ],
)
def test_report_metadata_is_checked(make_report, meta, check):
    assert check in failures(make_report("x", **meta))


@pytest.mark.parametrize(
    ("body", "claims", "reason"),
    [
        ("Uses T9999.", None, "T9999"),
        ("Uses T1105.999.", None, "T1105.999"),
        ("x", [{"id": "T1105", "name": "Process Injection"}], "T1105"),  # exists under another name
        ("x", [{"id": "T1086", "name": "PowerShell"}], "T1086"),  # revoked in favour of T1059.001
        ("Exploits CVE-2031-1234.", None, "CVE-2031-1234"),
    ],
)
def test_claims_are_checked(make_report, body, claims, reason):
    found = failures(make_report(body, **({"attack": claims} if claims else {})))
    assert any(reason in k or reason in v for k, v in found.items()), found


def test_front_matter_is_required(tmp_path):
    (tmp_path / "r.md").write_text("no front matter")
    with pytest.raises(ValueError, match="front matter"):
        report.load(tmp_path / "r.md")


def test_attack_index_is_complete():
    index = attack.load()
    assert float(index["version"]) >= 20
    assert len(index["techniques"]) > 800
