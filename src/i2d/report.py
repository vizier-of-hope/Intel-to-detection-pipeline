"""Intel report: YAML front matter plus free text."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml

from .attack import TECHNIQUE, check_technique
from .models import Finding, Status

REQUIRED = ("id", "title", "source", "source_url", "reliability", "published", "tlp")
PLATFORMS = ("windows", "linux")
TLP = ("CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED")
ID = re.compile(r"[A-Za-z0-9][\w.-]*", re.ASCII)
CVE = re.compile(r"\bCVE-(\d{4})-(\d{4,})\b", re.I)


@dataclass
class Report:
    path: Path
    meta: dict
    lines: list[str]  # the body; line numbers are offset by first_line
    first_line: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def body(self) -> str:
        return "\n".join(self.lines)

    @property
    def last_seen(self) -> date | None:
        """When the activity was last observed; publication is the fallback."""
        value = self.meta.get("observed") or self.meta.get("published")
        return value if isinstance(value, date) else None

    @property
    def platform(self) -> str:
        """What the attacked computers run. It decides which logs a rule reads."""
        return self.meta.get("platform") or "windows"

    @property
    def references(self) -> list[str]:
        return [u for u in [self.meta.get("source_url"), *(self.meta.get("references") or [])] if u]


def load(path: Path | str) -> Report:
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    match = re.match(r"---\r?\n(.*?)\r?\n---\r?\n", text, re.S)
    if not match:
        raise ValueError(f"{path}: no YAML front matter (needs {', '.join(REQUIRED)})")
    meta = yaml.safe_load(match[1]) or {}
    if not isinstance(meta, dict):
        raise ValueError(f"{path}: front matter must be a mapping")
    return Report(path, meta, text[match.end() :].splitlines(), text[: match.end()].count("\n") + 1)


def validate(report: Report, as_of: date) -> list[Finding]:
    """Check the claims a report makes about itself, ATT&CK and CVEs."""
    out, meta = report.findings, report.meta
    out.clear()

    def check(name: str, ok: bool, detail: str) -> None:
        out.append(Finding(name, Status.PASS if ok else Status.FAIL, detail))

    missing = [k for k in REQUIRED if not meta.get(k)]
    check("metadata", not missing, f"missing: {', '.join(missing)}" if missing else "complete")
    # The id names the output directory, so it must not be able to point elsewhere.
    check("id", bool(ID.fullmatch(str(meta.get("id")))), f"{meta.get('id')!r} (letters, digits, '.', '_' and '-')")
    check(
        "reliability",
        str(meta.get("reliability")) in tuple("ABCDEF"),
        f"Admiralty source grade {meta.get('reliability')}",
    )
    check("tlp", meta.get("tlp") in TLP, f"TLP:{meta.get('tlp')}")
    check("platform", report.platform in PLATFORMS, f"{report.platform} (one of {', '.join(PLATFORMS)})")

    published, observed = meta.get("published"), meta.get("observed")
    for name, value in (("published", published), ("observed", observed)):
        if value is not None and type(value) is not date:
            check("dates", False, f"{name} is not a YYYY-MM-DD date: {value!r}")
    if type(published) is date:
        check("dates", published <= as_of, f"published {published}, evaluated as of {as_of}")
        if type(observed) is date:
            check("dates", observed <= published, f"observed {observed}, published {published}")

    techniques = meta.get("attack") or []
    if not all(isinstance(t, dict) and t.get("id") for t in techniques):
        check("attack", False, "each entry needs an id, and should have a name")
        techniques = []
    claimed = {t["id"]: t.get("name") for t in techniques}
    for technique in TECHNIQUE.findall(report.body):
        claimed.setdefault(technique, None)
    out.extend(check_technique(t, n) for t, n in claimed.items())

    for year, number in sorted(set(CVE.findall(report.body))):
        plausible = 1999 <= int(year) <= as_of.year
        check(f"cve:CVE-{year}-{number}", plausible, "well-formed" if plausible else f"no CVE year {year} exists yet")
    return out
