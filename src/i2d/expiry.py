"""Find the indicators that a new run would drop because they are too old, before it does."""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path

from . import generate, pipeline, render, report
from .baseline import Baseline
from .models import Indicator, Status, Verdict

ADVICE = """\
An expired indicator goes to review, and the rules stop looking for it at the next run. For each one,
check whether the attacker still uses it:

- **Still in use:** write `last seen YYYY-MM-DD` next to it in the case's `report.md`, with your source.
- **Not any more, or not known:** reject it in the case's `decisions.yml`, and it leaves this list."""


def due(case: Path, as_of: date, within: int, policy: dict, baseline: Baseline) -> list[Indicator]:
    """The indicators in use whose time is up within so many days, soonest first."""
    source = report.load(Path(case) / "report.md")
    found = pipeline.validate_indicators(source, policy, as_of, [], baseline, Path(case))
    for ind in found:
        # Judge each one as if it had not aged, to know which rules use it.
        others = {f.status for f in ind.findings if f.check != "age"}
        if ind.decision is None and not others & {Status.WARN, Status.FAIL}:
            ind.verdict = Verdict.ACCEPTED
    generate.build(found, source, baseline)
    for path in sorted((Path(case) / "rules").glob("*.yml")):
        if not path.name.endswith(".tests.yml"):
            text = path.read_text(encoding="utf-8").lower()
            for ind in found:
                if ind.value.lower() in text:
                    ind.rules.append(path.stem)
    limit = as_of + timedelta(days=within)
    return sorted(
        (i for i in found if i.verdict is Verdict.ACCEPTED and i.valid_until and i.valid_until < limit),
        key=lambda i: (i.valid_until, i.type, i.value),
    )


def markdown(cases: dict[Path, list[Indicator]], as_of: date, within: int) -> str:
    """One table per case. It says nothing about today, so it only changes when the list does."""
    if not cases:
        return f"No indicator has expired or expires within {within} days."
    everything = [i for due in cases.values() for i in due]
    expired = sum(i.valid_until < as_of for i in everything)
    out = [
        f"Expired: {expired}. Expiring within {within} days: {len(everything) - expired}.",
        "",
        ADVICE,
    ]
    for case, found in cases.items():
        out += ["", f"## {Path(case).resolve().name}", "", "| Valid until | Type | Indicator | Rules |",
                "| --- | --- | --- | --- |"]  # fmt: skip
        out += [
            f"| {i.valid_until}{' (expired)' if i.valid_until < as_of else ''} | {i.type} | `{render.defang(i)}` "
            f"| {', '.join(dict.fromkeys(i.rules)) or 'none'} |"
            for i in found
        ]
    return "\n".join(out)
