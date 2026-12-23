"""The gates a rule must pass. Each one exists to catch a specific way rules go wrong.

parse       it is valid Sigma with complete metadata
lint        no known logic smells (unused selections, redundant wildcards, ...)
attack      its ATT&CK tags exist, are current, and fit together
compile     it converts to every SIEM query language we deploy to
grounding   it cites the report verbatim and uses only accepted indicators
telemetry   the fields it reads actually exist in real logs of that type
tests       it fires on every malicious event and on no benign one
engines     the converted query gives the same answers as the rule
faults      breaking any single condition is noticed by a test
baseline    it stays quiet on real known-good activity
deployed    (optional) the deployed query works on a live Elasticsearch or Kusto engine
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import yaml
from sigma.collection import SigmaCollection
from sigma.plugins import InstalledSigmaPlugins
from sigma.rule import SigmaRule
from sigma.validation import SigmaValidator

from . import attack, weblogs
from .baseline import VOLATILE, Baseline
from .engines import LANGUAGES, ElasticEngine, RuleLogic, SqliteEngine, convert
from .extract import refang, scan_line, url_host
from .indicators import _FILE_TLDS
from .models import Indicator, RuleResult, Status, Verdict
from .report import Report
from .sentinel import KustoEngine, Unsupported

PASS, WARN, FAIL, SKIP = Status.PASS, Status.WARN, Status.FAIL, Status.SKIP

METADATA = ("title", "id", "status", "description", "references", "author", "date", "level", "falsepositives")

# pySigma's validators, minus those about house style or needing the network.
LINTERS = {
    "dangling_condition", "dangling_detection", "them_condition_with_single_detection", "all_of_them_condition",
    "double_wildcard", "number_as_string", "escaped_wildcard", "control_character", "wildcards_instead_of_modifiers",
    "invalid_modifier_combinations", "specific_instead_of_generic_logsource", "fieldname_logsource", "duplicate_tag",
    "duplicate_references", "tag_format", "identifier_existence", "tlptag", "cvetag", "detection_tag",
}  # fmt: skip

# A shorter quote is found in any report and shows nothing.
MIN_QUOTE_WORDS = 3

ORIGINS = ("observed", "reconstructed", "transplant", "synthetic")


@dataclass
class Context:
    """Everything the gates compare a rule against."""

    report: Report
    indicators: list[Indicator]
    baseline: Baseline
    policy: dict
    live: tuple[ElasticEngine | KustoEngine, ...] = ()  # engines to execute deployed queries on

    def baseline_sqlite(self, category: str) -> SqliteEngine:
        tables = self.baseline.tables  # kept there so that cases run together share them
        if category not in tables:
            tables[category] = SqliteEngine([e for _, e in self.baseline.events(category)])
        return tables[category]


def _some(items: list, limit: int = 3) -> str:
    shown = "; ".join(str(i) for i in items[:limit])
    return shown + (f"; and {len(items) - limit} more" if len(items) > limit else "")


def check(source: str, tests: dict, path: str, kind: str, ctx: Context) -> RuleResult:
    result = RuleResult(path=path, title=Path(path).stem, kind=kind, source=source)
    rule = _gate_parse(result, source)
    if rule is None:
        return result
    result.title = rule.title
    _gate_lint(result, rule)
    _gate_attack(result, rule, kind)
    _gate_compile(result, rule, source)
    try:
        logic = RuleLogic(rule)
    except Exception as error:  # pySigma raises many types for unsupported constructs
        result.add("tests", FAIL, f"cannot be executed: {error}")
        return result
    _gate_grounding(result, source, logic, tests, ctx)
    category = rule.logsource.category if rule.logsource.product in ("windows", None) else None
    _gate_telemetry(result, logic, category, ctx)
    known_good = [(n, e, logic.truth(e)) for n, e in ctx.baseline.events(category)]
    if (cases := _gate_tests(result, logic, tests)) is not None:
        _gate_engines(result, logic, source, cases, known_good, category, ctx)
        _gate_faults(result, logic, cases)
        for engine in ctx.live:
            _gate_deployed(result, source, cases, category, engine)
    _gate_baseline(result, logic, rule, known_good, category, ctx)
    return result


def _gate_parse(result: RuleResult, source: str) -> SigmaRule | None:
    try:
        raw = yaml.safe_load(source)
        rules = SigmaCollection.from_yaml(source).rules
        for rule in rules:
            # pySigma reads conditions lazily; a broken one must surface here.
            _ = [c.parsed for c in rule.detection.parsed_condition] if isinstance(rule, SigmaRule) else None
    except Exception as error:
        result.add("parse", FAIL, f"not valid Sigma: {error}")
        return None
    if len(rules) != 1 or not isinstance(rules[0], SigmaRule):
        result.add("parse", FAIL, "expected exactly one detection rule per file (correlations are not supported)")
        return None
    missing = [k for k in METADATA if not raw.get(k)]
    if missing:
        result.add("parse", FAIL, f"missing metadata: {', '.join(missing)}")
        return None
    for key in ("references", "falsepositives"):
        if not isinstance(raw[key], list) or not all(isinstance(v, str) and v for v in raw[key]):
            result.add("parse", FAIL, f"{key} must be a list of texts")
            return None
    result.add("parse", PASS, "valid Sigma, complete metadata")
    return rules[0]


def _gate_lint(result: RuleResult, rule: SigmaRule) -> None:
    available = InstalledSigmaPlugins.autodiscover().validators
    issues = SigmaValidator([available[name] for name in sorted(LINTERS)]).validate_rule(rule)
    found = [f"{type(i).__name__.removesuffix('Issue')} ({i.severity.name.lower()}): {i.description}" for i in issues]
    serious = any(i.severity.name in ("HIGH", "MEDIUM") for i in issues)
    result.add("lint", FAIL if serious else WARN if found else PASS, _some(found) or "no issues")


def _gate_attack(result: RuleResult, rule: SigmaRule, kind: str) -> None:
    findings = attack.check_tags([str(t) for t in rule.tags])
    if kind == "indicator":  # knowing an address is bad does not say how it is used
        findings = [f for f in findings if f.check != "attack"]
    bad = [f"{f.check} {f.detail}" for f in findings if f.status is FAIL]
    good = [f.check.removeprefix("attack:") + f" {f.detail}" for f in findings if f.status is PASS]
    result.add("attack", FAIL if bad else PASS, _some(bad or good) or "not applicable to indicator matches")


def _squash(text: str) -> str:
    return " ".join(refang(text).split()).casefold()


def _covered(type_: str, value: str, accepted: set[tuple[str, str]]) -> bool:
    """Is a value in a rule no broader than the indicators that were accepted?"""
    if (type_, value) in accepted:
        return True
    host = url_host(value) if type_ == "url" else value
    bare = value.partition("://")[2] or value
    for known_type, known in accepted:
        if known_type in ("domain", "ipv4", "ipv6") and (host == known or host.endswith(f".{known}")):
            return True
        if known_type == "url":
            target = known.partition("://")[2] or known
            # An accepted URL on a shared host says nothing about the rest of that host.
            if bare.startswith(target) if target.partition("/")[2] else host == url_host(known):
                return True
    return False


def _gate_grounding(result: RuleResult, source: str, logic: RuleLogic, tests: dict, ctx: Context) -> None:
    raw, problems = yaml.safe_load(source), []
    if ctx.report.meta["source_url"] not in raw["references"]:
        problems.append("references do not include the report")

    quotes = tests.get("evidence") or []
    body = _squash(ctx.report.body)
    if result.kind == "behaviour":
        if not quotes:
            problems.append("no evidence quoted from the report")
        problems += [f"too short to be evidence: '{q}'" for q in quotes if len(_squash(q).split()) < MIN_QUOTE_WORDS]
        problems += [f"not in the report: '{q}'" for q in quotes if _squash(q) not in body]

    accepted = {i.key for i in ctx.indicators if i.verdict is Verdict.ACCEPTED}
    verdicts = {i.key: i.verdict for i in ctx.indicators}
    used = 0
    for index, atom in enumerate(logic.atoms):
        if logic.is_filter(index):  # exclusions name good things, such as 10.0.0.0/8
            continue
        text = re.sub(r"\\([*?.])", r"\1", atom.value)
        text = re.sub(r"(?<!\w)://", "http://", text)  # '://host/path' is how rules anchor a URL
        for type_, value in scan_line(text.strip("*.")):
            if type_ == "domain" and value.rpartition(".")[2] in _FILE_TLDS:
                continue
            used += 1
            if not _covered(type_, value, accepted):
                problems.append(f"uses {type_} {value}, which is {verdicts.get((type_, value), 'not in the report')}")
    detail = f"{len(quotes)} quote(s) found in the report" if quotes else "built from the report's indicators"
    result.add("grounding", FAIL if problems else PASS, _some(problems) or f"{detail}; {used} indicator value(s) used")


def _gate_compile(result: RuleResult, rule: SigmaRule, source: str) -> None:
    errors, missing = [], ""
    for target in LANGUAGES:
        try:
            result.queries[target] = "\n\n".join(convert(source, target))
        except Unsupported as reason:
            missing = f"; no query for {target}: {reason}"
        except Exception as error:
            errors.append(f"{target}: {error}")
    if errors:
        result.add("compile", FAIL, _some(errors))
    elif rule.logsource.product != "windows":
        mapped = "" if missing else " except for sentinel"
        result.add("compile", WARN, f"converts to {', '.join(result.queries)}, but field names are not mapped "
                                    f"for this log source{mapped}: adapt them to your schema{missing}")  # fmt: skip
    else:
        result.add("compile", WARN if missing else PASS, f"converts to {', '.join(result.queries)}{missing}")


def _gate_telemetry(result: RuleResult, logic: RuleLogic, category: str | None, ctx: Context) -> None:
    present = ctx.baseline.populated_fields(category)
    if not present:
        result.add(
            "telemetry",
            SKIP,
            f"no real {category or 'logs of this type'}{' logs' if category else ''} to check fields against",
        )
        return
    unknown = sorted(logic.fields - present - VOLATILE - weblogs.FIELDS.get(category, set()))
    if unknown:
        result.add("telemetry", FAIL, f"never populated in real {category} logs: {', '.join(unknown)}")
    elif absent := sorted(logic.fields & weblogs.FIELDS.get(category, set()) - present):
        result.add("telemetry", SKIP, f"your {category} logs do not have {', '.join(absent)}, or the baseline does "
                                      "not keep it: check that this rule can fire on them")  # fmt: skip
    elif unchecked := sorted(logic.fields & VOLATILE):
        result.add("telemetry", SKIP, f"the baseline does not keep {', '.join(unchecked)}")
    else:
        result.add(
            "telemetry", PASS, f"{', '.join(sorted(logic.fields)) or 'keywords'} present in real {category} logs"
        )


def _gate_tests(result: RuleResult, logic: RuleLogic, tests: dict) -> list[tuple[bool, dict]] | None:
    """Returns [(should match, event)], or None if there is nothing to run."""
    groups = [(True, tests.get("positives") or []), (False, tests.get("negatives") or [])]
    if not all(cases for _, cases in groups):
        result.add("tests", FAIL, "needs at least one malicious and one benign test event")
        return None
    wrong, origins = [], Counter()
    for expected, cases in groups:
        for case in cases:
            if case.get("origin") not in ORIGINS or not isinstance(case.get("event"), dict):
                needs = f"an event and an origin ({', '.join(ORIGINS)})"
                result.add("tests", FAIL, f"test '{case.get('name')}' needs {needs}")
                return None
            origins[expected, case["origin"]] += 1
            if logic.matches(case["event"]) != expected:
                wrong.append(f"{'missed' if expected else 'false alarm on'} '{case.get('name')}'")
    counts = " and ".join(
        f"{sum(n for (e, _), n in origins.items() if e == expected)} {label} "
        f"({', '.join(f'{n} {o}' for (e, o), n in sorted(origins.items()) if e == expected)})"
        for expected, label in ((True, "malicious"), (False, "benign"))
    )
    if wrong:
        result.add("tests", FAIL, _some(wrong))
    elif result.kind == "behaviour" and not origins[True, "observed"]:
        result.add("tests", WARN, f"correct on {counts}; no malicious event comes from real telemetry")
    else:
        result.add("tests", PASS, f"correct on {counts}")
    return [(expected, case["event"]) for expected, cases in groups for case in cases]


def _gate_engines(
    result: RuleResult, logic: RuleLogic, source: str, cases: list, known_good: list, category: str | None, ctx: Context
) -> None:
    events = [e for _, e in cases]
    try:
        differ = SqliteEngine(events).run(source, logic.fields) ^ {i for i, e in enumerate(events) if logic.matches(e)}
        compared = len(events) + len(known_good)
        if known_good:
            hits = {i for i, (_, _, truth) in enumerate(known_good) if logic.decide(truth)}
            differ |= {-1 - i for i in ctx.baseline_sqlite(category).run(source, logic.fields) ^ hits}
    except Exception as error:
        result.add("engines", FAIL, f"SQL conversion failed: {error}")
        return
    if differ:
        result.add("engines", FAIL, f"native matcher and SQL conversion disagree on {len(differ)} of {compared} events")
    else:
        result.add("engines", PASS, f"native matcher and SQL conversion agree on {compared} events")


def _gate_faults(result: RuleResult, logic: RuleLogic, cases: list) -> None:
    """Force each atom to true, then to false. If no test outcome changes, the tests
    say nothing about that atom: it could be wrong, or pointless, and nobody would know."""
    truths = [logic.truth(e) for _, e in cases]
    outcomes = [logic.decide(t) for t in truths]
    unnoticed = []
    for index, atom in enumerate(logic.atoms):
        for value in (True, False):
            if all(logic.decide(t, (index, value)) == o for t, o in zip(truths, outcomes)):
                need = "benign" if value != logic.is_filter(index) else "malicious"
                unnoticed.append(f"'{atom}' stuck {str(value).lower()} (add a {need} event that depends on it)")
    total = 2 * len(logic.atoms)
    if unnoticed:
        result.add("faults", FAIL, f"{len(unnoticed)} of {total} injected faults go unnoticed: {_some(unnoticed)}")
    else:
        result.add("faults", PASS, f"tests notice all {total} injected faults across {len(logic.atoms)} conditions")


def _gate_baseline(
    result: RuleResult, logic: RuleLogic, rule: SigmaRule, known_good: list, category: str | None, ctx: Context
) -> None:
    rules = ctx.policy["rules"]
    volume = sum(n for n, _, _ in known_good)
    if volume < rules["min_baseline_events"]:
        what = f"{category} events" if category else "events of this type"
        result.add("baseline", SKIP, f"only {volume} known-good {what}: false positives are unmeasured")
        return
    # Many events look the same to the rule, so count distinct truth vectors.
    seen: Counter = Counter()
    examples: dict[tuple, dict] = {}
    for n, event, truth in known_good:
        seen[truth] += n
        examples.setdefault(truth, event)
    hits = sum(n for t, n in seen.items() if logic.decide(t))
    # How close did real activity come? A condition that fires the rule all by itself does
    # not count: with that one forced, every event would seem close.
    nothing = (False,) * len(logic.atoms)
    faults = [(i, v) for i in range(len(logic.atoms)) for v in (True, False) if not logic.decide(nothing, (i, v))]
    near = sum(n for t, n in seen.items() if not logic.decide(t) and any(logic.decide(t, f) for f in faults))
    limit = rules["max_baseline_hits"][rule.level.name.lower()]
    detail = f"{hits} alerts on {volume} known-good events (limit {limit})"
    if result.kind == "behaviour":
        detail += f"; {near} came within one condition" if near else "; none came close, so this is weak evidence"
    if hits > limit:
        example = next(e for t, e in examples.items() if logic.decide(t))
        shown = {k: v for k, v in example.items() if k in logic.fields}
        result.add("baseline", FAIL, f"{detail}. Example: {str(shown)[:300]}")
    else:
        result.add("baseline", PASS, detail)


def _gate_deployed(result: RuleResult, source: str, cases: list, category: str | None, engine) -> None:
    from .baseline import SYSMON

    # The same events logged under another event ID must not match: that would mean
    # the deployed query is not restricted to the rule's log source.
    decoy_of = {"process_creation": "file_event"}.get(category, "process_creation")
    try:
        hits = engine.run(source, [e for _, e in cases])
        wrong = hits ^ {i for i, (expected, _) in enumerate(cases) if expected}
        leaked = (
            engine.run(source, [e for _, e in cases], event_id=next(k for k, v in SYSMON.items() if v == decoy_of))
            if category in SYSMON.values()
            else set()
        )
    except Unsupported as reason:
        result.add("deployed", SKIP, f"{engine.name}: {reason}")
        return
    except Exception as error:
        result.add("deployed", FAIL, f"{engine.name}: {error}")
        return
    if wrong or leaked:
        result.add("deployed", FAIL, f"{engine.name}: wrong on {len(wrong)} test events, "
                                     f"matches {len(leaked)} events of another type")  # fmt: skip
    else:
        result.add("deployed", PASS, f"{engine.name} returns exactly the malicious test events")
