"""Run one case: report -> validated indicators -> rules -> gates.

A case is a directory:

    report.md              the intel, with YAML front matter
    decisions.yml          optional: analyst verdicts on indicators sent to review
    sightings.csv          optional: what other publishers say about the same indicators
    rules/<name>.yml       behaviour rules, written by a person or an agent
    rules/<name>.tests.yml their evidence quotes and test events
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import yaml

from . import corroborate, gates, generate, indicators, report
from .baseline import Baseline
from .extract import extract
from .models import Finding, Indicator, Outcome, RuleResult, Status

DEFAULT_POLICY = Path(__file__).parent / "data" / "policy.yaml"


@dataclass
class CaseResult:
    report: report.Report
    as_of: date
    claims: list[Finding]
    indicators: list[Indicator]
    rules: list[RuleResult]
    engines: list[str]

    @property
    def report_ok(self) -> bool:
        return all(f.status is not Status.FAIL for f in self.claims)

    @property
    def ok(self) -> bool:
        return self.report_ok and all(r.outcome is not Outcome.REJECTED for r in self.rules)


def load_policy(path: Path | str | None = None) -> dict:
    return yaml.safe_load(Path(path or DEFAULT_POLICY).read_text(encoding="utf-8"))


def _load_decisions(case: Path, found: list[Indicator]) -> dict[str, dict]:
    path = case / "decisions.yml"
    if not path.exists():
        return {}
    decisions, known = {}, {i.value for i in found}
    for entry in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
        missing = [k for k in ("value", "verdict", "analyst", "reason") if not entry.get(k)]
        if missing or entry["verdict"] not in ("accept", "reject"):
            raise ValueError(f"{path}: each decision needs value, verdict (accept|reject), analyst and reason: {entry}")
        if entry["value"] not in known:
            raise ValueError(f"{path}: {entry['value']} is not an indicator in the report")
        decisions[entry["value"]] = entry
    return decisions


def validate_indicators(
    source: report.Report, policy: dict, as_of: date, sources: list, baseline: Baseline, case: Path | None = None
) -> list[Indicator]:
    found = extract(source)
    decisions = _load_decisions(case, found) if case else {}
    if case and (case / "sightings.csv").exists():
        sources = [*sources, corroborate.FeedFile(case / "sightings.csv")]
    return indicators.validate(found, source, policy, as_of, sources, decisions, baseline)


def _load_tests(rule: Path) -> dict:
    path = rule.with_name(f"{rule.stem}.tests.yml")
    tests = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}
    keys = ("evidence", "positives", "negatives")
    if not isinstance(tests, dict) or not all(isinstance(tests.get(k) or [], list) for k in keys):
        raise ValueError(f"{path}: expected the lists {', '.join(keys)}")
    if not all(isinstance(c, dict) for k in keys[1:] for c in tests.get(k) or []):
        raise ValueError(f"{path}: every test needs a name, an origin and an event")
    if not all(isinstance(q, str) for q in tests.get("evidence") or []):
        raise ValueError(f"{path}: every evidence quote must be text; put it in quotation marks if it contains ': '")
    return tests


def run_case(
    case: Path,
    *,
    as_of: date | None = None,
    policy: dict | None = None,
    baseline: Baseline | None = None,
    feeds: list[Path] = (),
    online: bool = False,
    elastic: gates.ElasticEngine | None = None,
) -> CaseResult:
    case, policy = Path(case), policy or load_policy()
    as_of, baseline = as_of or date.today(), baseline or Baseline()
    source = report.load(case / "report.md")
    claims = report.validate(source, as_of)
    engines = ["pySigma native matcher", "SQLite"] + ([f"Elasticsearch {elastic.version}"] if elastic else [])
    if any(
        f.status is Status.FAIL and f.check in ("metadata", "id", "dates", "tlp", "reliability", "platform")
        for f in claims
    ):
        # Age, grading and sharing limits all derive from these; nothing downstream would be sound.
        return CaseResult(source, as_of, claims, [], [], engines)

    sources = [corroborate.FeedFile(f) for f in feeds]
    if online:
        sources += corroborate.online_sources(source, policy["indicators"]["max_tlp_for_online_lookup"])
    found = validate_indicators(source, policy, as_of, sources, baseline, case)

    context = gates.Context(source, found, baseline, policy, elastic)
    rules = [
        gates.check(text, tests, f"{stem}.yml", "indicator", context)
        for stem, text, tests in generate.build(found, source, baseline)
    ]
    for path in sorted((case / "rules").glob("*.yml")):
        if path.name.endswith(".tests.yml"):
            continue
        rules.append(gates.check(path.read_text(encoding="utf-8"), _load_tests(path), path.name, "behaviour", context))

    ids = Counter((yaml.safe_load(r.source) or {}).get("id") for r in rules if r.gates[0].status is Status.PASS)
    for rule in rules:
        if rule.gates[0].status is Status.PASS and ids[yaml.safe_load(rule.source)["id"]] > 1:
            rule.add("identity", Status.FAIL, "another rule in this case has the same id")
    return CaseResult(source, as_of, claims, found, rules, engines)
