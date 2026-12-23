"""Write a case's results: rules to deploy, and the evidence for and against them."""

from __future__ import annotations

import csv
import json
import shutil
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from .models import Indicator, Outcome, Status, Verdict
from .pipeline import CaseResult
from .report import ID

SUFFIX = {"splunk": "spl", "elastic": "esql", "sentinel": "kql"}


def defang(ind: Indicator) -> str:
    if ind.type in ("md5", "sha1", "sha256"):
        return ind.value
    return ind.value.replace("http", "hxxp", 1).replace(".", "[.]").replace("@", "[@]")


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _reasons(ind: Indicator) -> str:
    """Why this verdict: the findings that caused it, or what an accepted one passed."""
    if ind.decision:
        return ind.decision
    bad = [f for f in ind.findings if f.status in (Status.FAIL, Status.WARN)]
    worst = [f for f in bad if f.status is Status.FAIL] or bad
    return "; ".join(f.detail for f in worst or [f for f in ind.findings if f.check in ("assertion", "corroboration")])


def summary(result: CaseResult) -> str:
    verdicts = Counter(str(i.verdict) for i in result.indicators)
    outcomes = Counter(str(r.outcome) for r in result.rules)
    return (
        f"indicators: {', '.join(f'{verdicts[v]} {v}' for v in Verdict)}\n"
        f"rules:      {', '.join(f'{outcomes[o]} {o}' for o in Outcome)}"
    )


def markdown(result: CaseResult) -> str:
    meta, out = result.report.meta, []
    out += [
        f"# Validation report: {meta.get('title')}",
        "",
        f"- **Report:** {meta.get('id')}, {meta.get('source')}, published {meta.get('published')}, "
        f"graded {meta.get('reliability')}, TLP:{meta.get('tlp')}",
        f"- **Evaluated as of:** {result.as_of}",
        f"- **Rules executed on:** {', '.join(result.engines)}",
        "",
        "```",
        summary(result),
        "```",
        "",
        "## Claims in the report",
        "",
        "| Check | Result | Detail |",
        "| --- | --- | --- |",
        *(f"| {f.check} | {f.status} | {_cell(f.detail)} |" for f in result.claims),
        "",
        "## Rules",
        "",
    ]
    if not result.rules:
        out += ["None: the report failed validation." if not result.report_ok else "None.", ""]
    for rule in sorted(result.rules, key=lambda r: list(Outcome).index(r.outcome)):
        out += [
            f"### {rule.title} ({rule.outcome})",
            "",
            f"`{rule.path}`, {rule.kind} rule",
            "",
            "| Gate | Result | Detail |",
            "| --- | --- | --- |",
            *(f"| {g.check} | {'**FAIL**' if g.status is Status.FAIL else g.status} | {_cell(g.detail)} |"
              for g in rule.gates),
            "",
        ]  # fmt: skip
    out += ["## Indicators", ""]
    for verdict, note in (
        (Verdict.REVIEW, "Not used in any rule until an analyst records a decision in `decisions.yml`."),
        (Verdict.ACCEPTED, "Used in the rules named. 'none' means that no supported log would show it."),
        (Verdict.REJECTED, "Not used."),
    ):
        group = [i for i in result.indicators if i.verdict is verdict]
        if group:
            used = verdict is Verdict.ACCEPTED
            out += [f"### {verdict.capitalize()} ({len(group)})", "", note, "",
                    f"| Type | Indicator | Valid until |{' Rules |' if used else ''} Why |",
                    f"| --- | --- | --- |{' --- |' if used else ''} --- |",
                    *(f"| {i.type} | `{defang(i)}` | {i.valid_until or ''} |"
                      f"{f' {_rules(i, result)} |' if used else ''} {_cell(_reasons(i))} |" for i in group),
                    ""]  # fmt: skip
    return "\n".join(out)


def _rules(ind: Indicator, result: CaseResult) -> str:
    """The rules that really look for it: a rejected rule is never written."""
    written = {Path(r.path).stem for r in result.rules if r.outcome is not Outcome.REJECTED}
    return ", ".join(r for r in ind.rules if r in written) or "none"


def write(result: CaseResult, out: Path) -> Path:
    """Replace the case's output directory. Rejected rules are reported, never written."""
    case_id = str(result.report.meta.get("id"))
    target = Path(out) / (case_id if ID.fullmatch(case_id) else result.report.path.parent.resolve().name)
    if target.exists():
        if not (target / "validation.json").exists():
            raise FileExistsError(f"{target} exists and was not written by i2d; not replacing it")
        shutil.rmtree(target)
    target.mkdir(parents=True)

    for rule in result.rules:
        if rule.outcome is Outcome.REJECTED:
            continue
        directory = target / rule.outcome
        (directory / "sigma").mkdir(parents=True, exist_ok=True)
        (directory / "sigma" / rule.path).write_text(rule.source, encoding="utf-8")
        for name, query in rule.queries.items():
            (directory / name).mkdir(exist_ok=True)
            (directory / name / f"{Path(rule.path).stem}.{SUFFIX[name]}").write_text(query + "\n", encoding="utf-8")

    with open(target / "indicators.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            ["type", "value", "verdict", "corroboration", "valid_until", "file_name", "lines", "rules", "why"]
        )
        for i in result.indicators:
            lines = " ".join(str(o.line) for o in i.occurrences)
            writer.writerow([i.type, i.value, i.verdict, i.corroboration, i.valid_until or "", i.file_name or "",
                             lines, "" if (rules := _rules(i, result)) == "none" else rules, _reasons(i)])  # fmt: skip

    data = {
        "report": result.report.meta,
        "as_of": result.as_of,
        "engines": result.engines,
        "ok": result.ok,
        "claims": [asdict(c) for c in result.claims],
        "indicators": [asdict(i) for i in result.indicators],
        "rules": [
            {"outcome": r.outcome, **{k: v for k, v in asdict(r).items() if k != "source"}} for r in result.rules
        ],
    }
    text = json.dumps(data, indent=2, default=lambda v: sorted(v) if isinstance(v, set) else str(v), ensure_ascii=False)
    (target / "validation.json").write_text(text + "\n", encoding="utf-8")
    (target / "validation.md").write_text(markdown(result), encoding="utf-8")
    return target
