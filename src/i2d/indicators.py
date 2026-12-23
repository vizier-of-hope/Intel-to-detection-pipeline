"""Decide which extracted indicators may be used in a detection.

Every indicator goes through every applicable check, and the verdict is simply the
worst finding: FAIL -> rejected, WARN -> review, otherwise accepted. There is no
score to tune, so each verdict can be explained by pointing at its findings.
"""

from __future__ import annotations

import re
from datetime import date, timedelta

from .baseline import Baseline
from .corroborate import is_independent
from .extract import HASHES, parse_ip, refang, url_host
from .models import Indicator, Occurrence, Status, Verdict
from .reference import split_domain, warninglist_hits
from .report import Report

FAIL, WARN, PASS = Status.FAIL, Status.WARN, Status.PASS

# TLDs that double as file extensions. Undefanged, 'setup.zip' is a file.
_FILE_TLDS = {"zip", "mov", "sh", "py", "pl", "rs", "md", "so", "ps", "one", "app", "shell", "cab", "foo"}
_HASH_WORDS = re.compile(r"\b(hash(es)?|md5|sha-?1|sha-?256|samples?)\b", re.I)
# Hex strings and addresses that identify something other than a file or a sender.
_NOT_AN_IOC = re.compile(r"\b(commit|thumbprint|serial( number)?|imphash|ja3s?|jarm|ssdeep|message-id|boundary"
                         r"|(xor|aes|decryption|encryption|api) key|with key|token|guid|bot ?id"
                         r"|identifiers?)\b", re.I)  # fmt: skip
# The author vouching for a value: attackers abuse real tools and services too.
_VOUCHED = re.compile(r"\b(legitimate|benign(?! (?:signed|decoy))|not (?:inherently )?malicious"
                      r"|(?:do|should) not (?:be )?block(?:ed)?)\b", re.I)  # fmt: skip
_DO_NOT_BLOCK = re.compile(r"\bnot (?:be )?block", re.I)
# The address attacks from outside, so it shows up as a client in server logs.
_INBOUND = re.compile(r"\b(source (?:ip )?address(?:es)?|scanners?|attacks? from|connect(?:s|ed) from"
                      r"|source of (?:\S+ ){0,4}(?:exploit\w*|attacks?|scans?|scanning|requests?|probing|activity))\b",
                      re.I)  # fmt: skip
_LAST_SEEN = re.compile(r"\b(?:last (?:seen|active|observed)|live as of)\D{0,4}(\d{4}-\d\d-\d\d)", re.I)


def _check_form(ind: Indicator) -> None:
    """Is it a well-formed value of its type?"""
    if ind.type in ("ipv4", "ipv6", "cidr"):
        address = parse_ip(ind.value)
        if address is None:
            ind.add("form", FAIL, "not a valid IP address or network")
        elif not address.is_global or address.is_multicast:
            ind.add("form", FAIL, "not a public address (private, reserved, loopback or documentation range)")
        elif ind.type == "cidr":
            ind.add("form", WARN, f"covers {address.num_addresses} addresses; ranges need an analyst's decision")
        else:
            ind.add("form", PASS, "valid public address")
    elif ind.type in HASHES.values():
        expected = next(n for n, name in HASHES.items() if name == ind.type)
        line = ind.occurrences[0].text if ind.occurrences else ""
        labels = {m.lower().replace("-", "") for m in re.findall(r"\b(?:md5|sha-?1|sha-?256)\b", line, re.I)}
        if len(ind.value) != expected:
            ind.add("form", FAIL, f"{len(ind.value)} hex digits, but {ind.type} has {expected}: truncated or mistyped")
        elif len(set(ind.value)) < 8:
            ind.add("form", FAIL, "placeholder, not a real digest")
        elif labels and ind.type not in labels:
            ind.add("form", WARN, f"labelled {'/'.join(sorted(labels))} but has the length of {ind.type}")
        else:
            ind.add("form", PASS, f"valid {ind.type}")
    else:
        host = ind.value.rpartition("@")[2] if ind.type == "email" else ind.value
        host = url_host(host) if ind.type == "url" else host
        registrable, suffix = split_domain(host)
        if ind.type == "url" and (address := parse_ip(host)) is not None:
            ok = address.is_global
            ind.add("form", PASS if ok else FAIL, "public IP host" if ok else "host is not a public address")
        elif not registrable:
            ind.add("form", FAIL, f"'{suffix or host}' is not a registrable domain")
        else:
            ind.add("form", PASS, f"registrable domain {registrable}")


def _near(ind: Indicator, occurrence: Occurrence) -> str:
    """What the report says right around a value. A long line may discuss several."""
    text = refang(occurrence.text)
    at = max(text.lower().find(ind.value.lower()), 0)
    return text[max(at - 60, 0) : at] + " " + text[at + len(ind.value) : at + len(ind.value) + 120]


def _check_assertion(ind: Indicator, defangs: bool) -> None:
    """Does the report actually claim this is malicious, or merely mention it?"""
    is_hash = ind.type in HASHES.values()
    contexts = {o.context for o in ind.occurrences}
    # Nobody defangs a citation, so anything defanged is asserted wherever it appears.
    asserting = [o for o in ind.occurrences if o.context != "reference" or o.defanged or is_hash]
    where = f"line {', '.join(str(o.line) for o in ind.occurrences[:4])}"
    if not asserting:
        ind.add("assertion", FAIL, f"only cited as a reference ({where})")
        return
    text = " ".join(f"{o.section} {o.text}" for o in asserting)
    if (is_hash or ind.type == "email") and (match := _NOT_AN_IOC.search(text)):
        ind.add("assertion", FAIL, f"described as '{match[0]}' ({where})")
        return
    vouched = next((m[0] for o in asserting if (m := _VOUCHED.search(_near(ind, o)))), None)
    if vouched or (is_hash and contexts == {"benign"}):
        reason = f"described as '{vouched}'" if vouched else f"listed under '{asserting[0].section}'"
        meaning = "the report advises against blocking it"
        if not (vouched and _DO_NOT_BLOCK.search(vouched)):
            meaning = "abused by the attacker, but not theirs"
        ind.add("assertion", WARN, f"{reason}: {meaning} ({where})")
        return
    if is_hash:
        labelled = _HASH_WORDS.search(text)
        if not labelled and re.search(rf"{ind.value}\.\w{{2,4}}\b", text, re.I):
            ind.add("assertion", WARN, f"used as a file name, which need not be the file's hash ({where})")
        elif ind.type != "sha256" and not (labelled or ind.file_name):
            ind.add("assertion", WARN, f"nothing in the report says this is a file hash ({where})")
        else:
            ind.add("assertion", PASS, f"stated as a file hash ({where})")
        return
    defanged = any(o.defanged for o in asserting)
    if defanged and contexts <= {"benign", "reference"}:
        ind.add("assertion", WARN, f"listed under '{asserting[0].section}' ({where})")
    elif defanged:
        ind.add("assertion", PASS, f"defanged by the author ({where})")
    elif ind.type == "domain" and ind.value.rpartition(".")[2] in _FILE_TLDS:
        ind.add("assertion", FAIL, f"a file name, not a domain ({where})")
    elif "indicator" in contexts or ind.type == "email":
        ind.add("assertion", WARN, f"listed but not defanged, so possibly not meant as malicious ({where})")
    elif defangs:
        ind.add("assertion", FAIL, f"mentioned in prose and left clickable, unlike this report's indicators ({where})")
    else:
        ind.add("assertion", WARN, f"mentioned in prose; the report defangs nothing ({where})")


def _directions(ind: Indicator) -> set[str]:
    """Which way traffic with this address flows. A rule that looks the wrong way never fires."""
    if ind.type not in ("ipv4", "ipv6"):
        return {"outbound"}
    found = set()
    for o in ind.occurrences:
        ways = {o.listing} if o.listing else set()
        if _INBOUND.search(_near(ind, o)) or (not o.listing and _INBOUND.search(o.section)):
            ways.add("inbound")
        found |= ways or {"outbound"}
    return found


def _check_warninglists(ind: Indicator, policy: dict) -> None:
    """Is it on a list of known-benign or shared infrastructure?"""
    value = ind.value
    if ind.type == "url":
        host = url_host(value)
        if parse_ip(host) is not None:
            return _record_hits(ind, warninglist_hits(f"ipv{parse_ip(host).version}", host), policy)
        path = value.partition("://")[2].partition("/")[2]
        hits = [h for h in warninglist_hits("url", host) if h[0] not in policy["ignore"]]
        if hits and len(path) > 1:
            # Abusing a trusted site is common. The full URL is specific; the host is not.
            ind.add("warninglist", PASS, f"host is on {_names(hits)}; only ever match the full URL")
            return
    elif ind.type == "email":
        hits = warninglist_hits("email", value)
    else:
        hits = warninglist_hits(ind.type, value)
    _record_hits(ind, hits, policy)


def _names(hits: list[tuple[str, str]]) -> str:
    ids = [h[0] for h in hits]
    return ", ".join(ids[:3]) + (f" and {len(ids) - 3} more" if len(ids) > 3 else "")


def _record_hits(ind: Indicator, hits: list[tuple[str, str]], policy: dict) -> None:
    fatal = [h for h in hits if h[0] in policy["reject"]]
    doubtful = [h for h in hits if h[0] not in policy["reject"] and h[0] not in policy["ignore"]]
    if fatal:
        ind.add("warninglist", FAIL, f"known benign or meaningless: {_names(fatal)}")
    elif doubtful:
        ind.add("warninglist", WARN, f"popular or shared infrastructure: {_names(doubtful)}")
    else:
        ind.add("warninglist", PASS, "on no known-benign list")


def _check_known_good(ind: Indicator, baseline: Baseline | None) -> None:
    """Does ordinary, clean activity already involve it?"""
    if baseline and (seen := baseline.sightings(ind.type, ind.value)):
        detail = f"occurs {sum(seen.values())} time(s) in known-good telemetry"
        if own := sorted(baseline.own & seen.keys()):
            detail = (
                f"occurs {sum(seen[c] for c in own)} time(s) in your own logs ({', '.join(own)}): rule out an attack"
            )
        ind.add("known-good", WARN, detail)


def _own_last_seen(ind: Indicator, as_of: date) -> date | None:
    """The date the report gives for this very indicator, such as 'last seen 2026-05-20'."""
    dates = []
    for text in (_near(ind, o) for o in ind.occurrences):
        for match in _LAST_SEEN.finditer(text):
            try:
                dates.append(date.fromisoformat(match[1]))
            except ValueError:
                continue
    return max((d for d in dates if d <= as_of), default=None)


def _check_age(ind: Indicator, last_seen: date | None, as_of: date, max_age: dict) -> None:
    limit = max_age.get(ind.type)
    if limit is None:
        return
    last_seen = _own_last_seen(ind, as_of) or last_seen
    if last_seen is None:
        ind.add("age", WARN, "the report does not say when this was seen")
        return
    ind.valid_until = last_seen + timedelta(days=limit)
    age = (as_of - last_seen).days
    if as_of > ind.valid_until:
        ind.add("age", WARN, f"last seen {age} days ago, over the {limit}-day limit for {ind.type}")
    else:
        ind.add("age", PASS, f"last seen {age} days ago (limit {limit})")


def _check_corroboration(ind: Indicator, report: Report, sources: list, min_grade: str) -> None:
    sightings = [s for source in sources for s in source.lookup(ind)]
    independent = [s for s in sightings if is_independent(s, report)]
    circular = len(sightings) - len(independent)
    malicious = [s for s in independent if s.malicious]
    benign = [s for s in independent if not s.malicious]
    note = f"; {circular} sighting(s) ignored as repeats of this report" if circular else ""

    def cite(items: list) -> str:
        return ", ".join(dict.fromkeys(f"{s.source}{f' ({s.detail})' if s.detail else ''}" for s in items))

    grade = str(report.meta.get("reliability"))
    if benign:
        ind.corroboration = "disputed"
        ind.add("corroboration", WARN, f"called benign by {cite(benign)}{note}")
    elif malicious:
        ind.corroboration = "corroborated"
        ind.add("corroboration", PASS, f"also reported by {cite(malicious)}{note}")
    elif grade <= min_grade:
        ind.add("corroboration", PASS, f"single source, graded {grade}{note}")
    else:
        ind.add("corroboration", WARN, f"single source graded {grade}; needs {min_grade} or a second source{note}")


def validate(
    indicators: list[Indicator],
    report: Report,
    policy: dict,
    as_of: date,
    sources: list | None = None,
    decisions: dict[str, dict] | None = None,
    baseline: Baseline | None = None,
) -> list[Indicator]:
    rules, lists = policy["indicators"], policy["warninglists"]
    defangs = any(o.defanged for i in indicators for o in i.occurrences)
    for ind in indicators:
        ind.findings.clear()
        ind.directions = _directions(ind)
        _check_form(ind)
        _check_assertion(ind, defangs)
        if ind.findings[0].status is not FAIL:
            _check_warninglists(ind, lists)
        _check_known_good(ind, baseline)
        _check_age(ind, report.last_seen, as_of, rules["max_age_days"])
        # Do not spend lookups on (or leak) values that are already out.
        if not any(f.status is FAIL for f in ind.findings):
            _check_corroboration(ind, report, sources or [], rules["single_source_min_reliability"])
        states = {f.status for f in ind.findings}
        ind.verdict = Verdict.REJECTED if FAIL in states else Verdict.REVIEW if WARN in states else Verdict.ACCEPTED
        _apply_decision(ind, (decisions or {}).get(ind.value))
    return indicators


def _apply_decision(ind: Indicator, decision: dict | None) -> None:
    if decision is None:
        return
    # What a report meant is a judgement call. What an address *is* is not.
    fixed = [f.check for f in ind.findings if f.status is FAIL and f.check in ("form", "warninglist")]
    if fixed and decision["verdict"] == "accept":
        ind.add("decision", FAIL, f"an analyst cannot overrule a failed {fixed[0]} check")
        return
    ind.verdict = Verdict.ACCEPTED if decision["verdict"] == "accept" else Verdict.REJECTED
    ind.decision = f"{decision['verdict']}ed by {decision['analyst']}: {decision['reason']}"
