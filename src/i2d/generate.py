"""Turn accepted indicators into Sigma rules, each with its own test events.

Test events are transplants: a real benign event from the baseline with only the
indicator's field replaced. That keeps field names and formats honest (Sysmon logs
'SHA1=..,MD5=..,SHA256=..' in upper case, whatever the report printed).
"""

from __future__ import annotations

import re
import uuid
from datetime import date

import yaml

from .baseline import Baseline
from .extract import HASHES, parse_ip
from .models import Indicator, Verdict
from .report import Report

NAMESPACE = uuid.UUID("5b0f3c1e-8f0e-4d55-9a3c-6f1c1f5a2d10")

# Sysmon records a hash where a file is *used*: processes, loaded modules, drivers.
# Anything that is opened by another program only shows up, if at all, when it is
# written with an alternate data stream (event 15), as browsers do for downloads.
_HASH_SOURCE = {
    "exe": "process_creation", "scr": "process_creation", "com": "process_creation",
    "dll": "image_load", "cpl": "image_load", "ocx": "image_load", "bpl": "image_load", "sys": "driver_load",
}  # fmt: skip
# Sysmon for Linux only hashes programs that run, which these never do.
_NEVER_RUN = {
    "whl", "gz", "tgz", "tar", "zip", "rar", "7z", "cab", "iso", "img", "yml", "yaml", "json", "txt",
    "html", "htm", "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm",
}  # fmt: skip

# The shape of Sysmon's hash field, for log sources the baseline has no example of.
_HASHES = f"SHA1={'1' * 40},MD5={'1' * 32},SHA256={'1' * 64},IMPHASH={'1' * 32}"


def escape(value: str) -> str:
    """Quote Sigma's wildcards. An unescaped '?' in a URL would match any character."""
    return re.sub(r"\\+(?=[*?\\]|$)", lambda m: m[0] * 2, value).replace("*", r"\*").replace("?", r"\?")


def _host_event(baseline: Baseline | None, category: str, field: str) -> dict | None:
    events = baseline.events(category) if baseline else []
    return next((e for _, e in events if e.get(field) not in (None, "", "-")), None)


def _case(name: str, origin: str, event: dict) -> dict:
    return {"name": name, "origin": origin, "event": event}


def build(indicators: list[Indicator], report: Report, baseline: Baseline, author: str = "i2d") -> list[tuple]:
    """[(file stem, rule YAML, tests)] for every kind of accepted indicator."""
    for ind in indicators:
        ind.rules = []
    accepted = [i for i in indicators if i.verdict is Verdict.ACCEPTED]
    out = []

    def emit(stem: str, what: str, note: str, group: list[Indicator], logsource: dict, detection: dict, tests: dict):
        expires = min((i.valid_until for i in group if i.valid_until), default=None)
        corroborated = all(i.corroboration == "corroborated" for i in group)
        rule = {
            "title": f"{what} From Report {report.meta['id']}",
            "id": str(uuid.uuid5(NAMESPACE, f"{report.meta['id']}/{stem}")),
            "status": "experimental",
            "description": (
                f"Matches {len(group)} validated indicator(s) from '{report.meta['title']}' "
                f"({report.meta['source']}). {note}"
            ).strip(),
            "references": report.references,
            "author": author,
            "date": report.meta["published"].isoformat(),
            "tags": ["detection.emerging-threats", f"tlp.{report.meta['tlp'].lower()}"],
            "logsource": logsource,
            "detection": detection,
            "falsepositives": ["Infrastructure reassigned since the report" if expires else "Unlikely"],
            "level": "high" if corroborated else "medium",
        }
        if isinstance(expires, date):
            rule["expires"] = expires.isoformat()
        for ind in group:
            ind.rules.append(stem)
        out.append((stem, yaml.safe_dump(rule, sort_keys=False, allow_unicode=True, width=110), tests))

    platform = {"product": report.platform}
    windows = report.platform == "windows"
    known_good = baseline if windows else None  # the baseline is Windows telemetry

    if domains := [i for i in accepted if i.type == "domain"]:
        listed = [i.value.encode("idna").decode() for i in domains]
        # The rule matches subdomains anyway, so naming them next to their parent adds nothing.
        names = [n for n in listed if not any(n.endswith(f".{parent}") for parent in listed)]
        # Sysmon for Linux has no DNS event, so ask the resolver's or sensor's log instead.
        logsource, name = (
            ({"category": "dns_query", **platform}, "QueryName") if windows else ({"category": "dns"}, "query")
        )
        host = _host_event(known_good, "dns_query", name) or {}
        origin = "transplant" if host else "synthetic"
        tests = {
            "positives": [
                _case(f"{label} {n}", origin, {**host, name: value})
                for n in names
                for label, value in (("lookup of", n), ("subdomain of", f"cdn.{n}"))
            ],
            "negatives": [
                *(_case(f"different domain ending in {n}", origin, {**host, name: f"x{n}"}) for n in names),
                *(_case(f"{n} as a subdomain", origin, {**host, name: f"{n}.example.net"}) for n in names),
                *([_case("unmodified host event", "observed", host)] if host else []),
            ],
        }
        detection = {
            "selection_exact": {name: names},
            "selection_subdomain": {f"{name}|endswith": [f".{n}" for n in names]},
            "condition": "1 of selection_*",
        }
        emit("ioc_dns_query", "DNS Query To Malicious Domain", "", domains, logsource, detection, tests)

    addresses = [i for i in accepted if i.type in ("ipv4", "ipv6")]
    for direction, stem, what, note, logsource, field, host in (
        ("outbound", "ioc_network_connection", "Connection To Malicious IP Address", "",
         {"category": "network_connection", **platform}, "DestinationIp",
         _host_event(known_good, "network_connection", "DestinationIp") or {}),
        ("inbound", "ioc_web_client", "Web Request From Malicious IP Address",
         "These addresses attack from outside. Behind a proxy or load balancer, match the forwarded client address.",
         {"category": "webserver"}, "c-ip", _host_event(baseline, "webserver", "c-ip") or {}),
        ("sign-in", "ioc_sign_in", "Cloud Sign-In From Malicious IP Address",
         "Needs the sign-in logs of Entra ID, with those of service principals.",
         {"product": "azure", "service": "signinlogs"}, "IPAddress", {}),
    ):  # fmt: skip
        if not (group := [i for i in addresses if direction in i.directions]):
            continue
        values = [i.value for i in group]
        origin = "transplant" if host else "synthetic"
        other = (
            {"ResultType": "0"}
            if direction == "sign-in"
            else {"cs-method": "GET", "cs-uri-stem": "/", "sc-status": 200}
        )
        base = host or other
        # Real addresses that a substring match would confuse with the listed ones.
        near = {n for v in values for n in (v[:-1], f"{v}1", f"1{v}") if parse_ip(n) is not None}
        tests = {
            "positives": [_case(f"{direction} {v}", origin, {**base, field: v}) for v in values],
            "negatives": [
                *(_case(f"near miss {v}", origin, {**base, field: v}) for v in sorted(near - set(values))),
                *([_case("unmodified host event", "observed", host)] if host else []),
            ],
        }
        emit(stem, what, note, group, logsource, {"selection": {field: values}, "condition": "selection"}, tests)

    if urls := [i for i in accepted if i.type == "url"]:
        # Anchored on '://' so that notevil.com/x does not match evil.com/x.
        stems = [f"://{i.value.partition('://')[2] or i.value}" for i in urls]
        host = {"cs-method": "GET", "sc-status": 200, "c-useragent": "Mozilla/5.0"}
        tests = {
            "positives": [_case(f"request for http{s}", "synthetic", {**host, "c-uri": f"http{s}"}) for s in stems],
            "negatives": [
                _case(f"lookalike host of {s}", "synthetic", {**host, "c-uri": f"http://x{s[3:]}"}) for s in stems
            ],
        }
        emit("ioc_proxy_url", "Web Request To Malicious URL",
             "Expects the proxy to log the full URL in c-uri.", urls, {"category": "proxy"},
             {"selection": {"c-uri|contains": [escape(s) for s in stems]}, "condition": "selection"},
             tests)  # fmt: skip

    by_source: dict[str, list[Indicator]] = {}
    for ind in (i for i in accepted if i.type in HASHES.values()):
        extension = ind.file_name.rpartition(".")[2].lower() if ind.file_name else None
        if not windows:
            sources = [] if ind.file_exact and extension in _NEVER_RUN else ["process_creation"]
        elif extension is None:  # nobody said what the file is: look everywhere
            sources = ["process_creation", "image_load", "create_stream_hash"]
        else:
            sources = [_HASH_SOURCE.get(extension, "create_stream_hash")]
        for source in sources:
            by_source.setdefault(source, []).append(ind)
    for category, group in sorted(by_source.items()):
        field = "Hash" if category == "create_stream_hash" else "Hashes"
        found = _host_event(known_good, category, field)
        host, origin = found or {field: _HASHES}, "transplant" if found else "synthetic"
        tokens = [f"{i.type.upper()}={i.value.upper()}" for i in group]

        def swap(token: str) -> dict:
            algorithm = token.partition("=")[0]
            return {**host, field: re.sub(rf"\b{algorithm}=[^,]*", token, host[field])}  # noqa: B023

        tests = {
            "positives": [_case(f"file {i.file_name or t[-12:]}", origin, swap(t)) for i, t in zip(group, tokens)],
            "negatives": [
                _case("one digit different", origin, swap(tokens[0][:-1] + ("0" if tokens[0][-1] != "0" else "1"))),
                _case("unmodified host event", "observed" if origin == "transplant" else origin, host),
            ],
        }
        note = {
            "create_stream_hash": "Sysmon only hashes these files when they are written with an alternate data "
            "stream, as browser downloads are; copies unpacked by an installer are not seen."
        }.get(category, "" if windows else "Needs Sysmon for Linux with SHA-256 hashing switched on.")
        what = {
            "process_creation": "Malicious Program Started", "image_load": "Malicious Module Loaded",
            "driver_load": "Malicious Driver Loaded", "create_stream_hash": "Malicious File Downloaded",
        }[category]  # fmt: skip
        emit(f"ioc_{category}", what, note, group, {"category": category, **platform},
             {"selection": {f"{field}|contains": tokens}, "condition": "selection"}, tests)  # fmt: skip
    return out
