"""Command line interface. Exit status: 0 everything validated, 1 something was
rejected, 2 the harness could not run."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date
from pathlib import Path

import yaml

from . import attack, baseline, corroborate, expiry, pipeline, render, report, weblogs
from .engines import ElasticEngine
from .models import Status
from .sentinel import KustoEngine

MARK = {Status.PASS: "pass", Status.WARN: "WARN", Status.FAIL: "FAIL", Status.SKIP: "skip"}


def _known_good(args) -> baseline.Baseline:
    if not args.baseline:
        return baseline.Baseline()
    if not baseline.Baseline(args.baseline).categories:
        raise FileNotFoundError(f"no baseline (*.jsonl.xz) in {args.baseline}")
    return baseline.Baseline(args.baseline, fallback=baseline.PACKAGED)


def _run(args) -> int:
    policy, known_good = pipeline.load_policy(args.policy), _known_good(args)
    live = [ElasticEngine(args.elastic, os.environ.get("ELASTIC_API_KEY"))] if args.elastic else []
    live += [KustoEngine(args.kusto)] if args.kusto else []
    ok = True
    for case in args.case:
        result = pipeline.run_case(
            case,
            as_of=args.as_of,
            policy=policy,
            baseline=known_good,
            feeds=args.feed,
            online=args.online,
            live=live,
        )
        target = render.write(result, args.out)
        ok &= result.ok
        print(f"{result.report.meta.get('id')}  {result.report.meta.get('title')}")
        for claim in result.claims:
            if claim.status is Status.FAIL:
                print(f"  report FAIL {claim.check}: {claim.detail}")
        for rule in result.rules:
            print(f"\n  {rule.outcome:<11} {rule.title}")
            for gate in rule.gates:
                if args.verbose or gate.status is not Status.PASS:
                    print(f"    {MARK[gate.status]}  {gate.check}: {gate.detail}")
        print("\n  " + render.summary(result).replace("\n", "\n  "))
        print(f"  written to {target}\n")
    return 0 if ok else 1


def _iocs(args) -> int:
    source = report.load(args.report)
    claims = report.validate(source, args.as_of or date.today())
    policy = pipeline.load_policy(args.policy)
    sources = [corroborate.FeedFile(f) for f in args.feed]
    if args.online:
        sources += corroborate.online_sources(source, policy["indicators"]["max_tlp_for_online_lookup"])
    found = pipeline.validate_indicators(source, policy, args.as_of or date.today(), sources, _known_good(args))
    for claim in claims:
        if claim.status is Status.FAIL:
            print(f"report FAIL {claim.check}: {claim.detail}")
    for ind in found:
        print(f"{ind.verdict:<9} {ind.type:<7} {render.defang(ind)}\n          {render._reasons(ind)}")
    return 0 if all(c.status is not Status.FAIL for c in claims) else 1


def _expiring(args) -> int:
    policy, known_good, today = pipeline.load_policy(args.policy), _known_good(args), args.as_of or date.today()
    found = {case: expiry.due(case, today, args.within, policy, known_good) for case in args.case}
    print(expiry.markdown({case: due for case, due in found.items() if due}, today, args.within))
    return 1 if any(found.values()) else 0


def _attack(args) -> int:
    index = attack.build_index(args.stix)
    attack.INDEX.write_text(json.dumps(index, indent=0, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"ATT&CK v{index['version']}: {len(index['techniques'])} techniques -> {attack.INDEX}")
    return 0


def _baseline(args) -> int:
    if args.type != "sysmon":
        events, unique, unread, example = baseline.build_web(args.logs, args.out, args.type)
        print(f"{args.type}: {events} events, {unique} unique")
        if unread:
            print(f"{unread} lines not understood, such as {example}")
        return 0
    for category, (events, unique) in baseline.build(args.logs, args.out, set(args.category) or None).items():
        print(f"{category}: {events} events, {unique} unique")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="i2d", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(required=True, metavar="command")

    def common(p) -> None:
        p.add_argument("--as-of", type=date.fromisoformat, metavar="DATE", help="judge indicator age as of this day")
        p.add_argument("--policy", type=Path, help="policy file (default: the packaged one)")
        p.add_argument(
            "--baseline", type=Path, help="your own known-good logs; the packaged ones fill in what is missing"
        )
        p.add_argument("--feed", type=Path, action="append", default=[], help="CSV feed to corroborate against")
        p.add_argument("--online", action="store_true", help="also ask ThreatFox / VirusTotal (needs API keys)")

    p = commands.add_parser("run", help="validate a case's indicators and rules, and write what passes")
    p.add_argument("case", type=Path, nargs="+")
    p.add_argument("--out", type=Path, default=Path("build"))
    p.add_argument("--elastic", metavar="URL", help="also execute deployed queries on this Elasticsearch")
    p.add_argument("--kusto", metavar="URL", help="also execute Sentinel's queries on this Kusto engine")
    p.add_argument("-v", "--verbose", action="store_true", help="show passing gates too")
    common(p)
    p.set_defaults(run=_run)

    p = commands.add_parser("iocs", help="only extract and validate a report's indicators")
    p.add_argument("report", type=Path)
    common(p)
    p.set_defaults(run=_iocs)

    p = commands.add_parser(
        "expiring", help="list the indicators that have expired or soon will (exit status 1 if any)"
    )
    p.add_argument("case", type=Path, nargs="+")
    p.add_argument("--within", type=int, default=30, metavar="DAYS", help="how far to look ahead (default: 30)")
    p.add_argument("--as-of", type=date.fromisoformat, metavar="DATE", help="check as of this day (default: today)")
    p.add_argument("--policy", type=Path, help="policy file (default: the packaged one)")
    p.add_argument("--baseline", type=Path, help="your own known-good logs; the packaged ones fill in what is missing")
    p.set_defaults(run=_expiring)

    p = commands.add_parser("attack", help="rebuild the ATT&CK index from MITRE's enterprise-attack.json")
    p.add_argument("stix", type=Path)
    p.set_defaults(run=_attack)

    p = commands.add_parser("baseline", help="build a known-good baseline from your own logs")
    p.add_argument("logs", type=Path, help="a directory; for web server and proxy logs also a single file")
    p.add_argument("out", type=Path)
    p.add_argument("--type", choices=("sysmon", *weblogs.FIELDS), default="sysmon",
                   help="what the logs are (default: sysmon, as EVTX files)")  # fmt: skip
    p.add_argument("--category", action="append", default=[], help="Sysmon: only this Sigma category (repeatable)")
    p.set_defaults(run=_baseline)

    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (OSError, ValueError, LookupError, RuntimeError, yaml.YAMLError) as error:
        print(f"i2d: {error}", file=sys.stderr)
        return 2
