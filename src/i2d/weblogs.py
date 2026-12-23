"""Reads web server and proxy logs into Sigma's field names, to build a baseline from them.

Understands what most products write: W3C extended logs (IIS, Blue Coat/Symantec ProxySG),
the common and combined formats (Apache, nginx, Tomcat, Squid's ``combined``) and Squid's
own format. Text stays as it was logged: a SIEM that collects the file sees the same.
"""

from __future__ import annotations

import bz2
import gzip
import json
import lzma
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

# Sigma's names for these logs. A log need not have them all: only IIS writes sc-win32-status,
# and Squid's own format has no user agent.
FIELDS = {
    "webserver": {
        "c-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "cs-host", "cs-user-agent", "cs-referer", "sc-status",
        "sc-substatus", "sc-win32-status", "cs-username", "cs-cookie", "cs-version", "s-ip", "s-port", "sc-bytes",
        "cs-bytes", "time-taken",
    },
    "proxy": {
        "c-uri", "c-uri-query", "c-uri-stem", "c-uri-extension", "c-useragent", "cs-host", "cs-method", "cs-referer",
        "cs-referrer", "sc-status", "cs-uri", "cs-cookie", "cs-version", "cs-bytes", "sc-bytes", "r-dns", "src_ip",
        "dst_ip",
    },
}  # fmt: skip

_QUOTED = r'(?:[^"\\]|\\.)*'
_COMBINED = re.compile(
    r"^(?:(?P<front>.{0,500}?\S) - .*?|(?P<client>\S+) \S+ \S+) \[\d{1,2}/\w{3}/\d{4}:[^\]]*\] "
    rf'"(?P<request>{_QUOTED})" (?P<status>\d{{3}}) (?:\d+|-)'
    rf'(?:[^"]*"(?P<referer>{_QUOTED})" "(?P<agent>{_QUOTED})")?'
)
_REQUEST = re.compile(r"(?P<method>\S+) (?P<target>\S.*?)(?: HTTP/\d(?:\.\d)?)?")
_SQUID = re.compile(
    r"(?:^|\s)\d{9,}\.\d{3}\s+-?\d+\s+\S+\s+(?:\d+\s+)?[A-Z_]+/(?P<status>\d{3})\s+(?:[\d-]+\s+)+"
    r"(?P<method>\S+)\s+(?P<url>\S+)"
)
_URL = re.compile(
    r"(?:(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?:[^/?#@]*@)?)?(?P<host>\[[^\]]+\]|[^/:?#\s]+)(?::(?P<port>\d+))?"
    r"(?P<path>[^?#]*)(?:\?(?P<query>.*))?"
)
_OPEN = {".gz": gzip.open, ".bz2": bz2.open, ".xz": lzma.open}


def _event(**values) -> dict:
    """Without what the log left empty, and with codes as numbers, as in Sigma rules."""
    out = {}
    for name, value in values.items():
        if value not in (None, "", "-"):
            out[name.replace("_", "-")] = int(value) if name.startswith("sc_") and value.isdigit() else value
    return out


def _request(ip, method, stem, query, status, agent, referer, **more) -> dict:
    return _event(c_ip=ip, cs_method=method, cs_uri_stem=stem, cs_uri_query=query, sc_status=status,
                  cs_user_agent=agent, cs_referer=referer, **more)  # fmt: skip


def _proxied(method, url, status, agent, referer) -> dict | None:
    """None if the log does not say which host was asked for."""
    found = _URL.fullmatch(url or "")
    if not found or not (found["scheme"] or found["port"]):
        return None
    extension = re.search(r"\.([A-Za-z0-9]{1,8})$", found["path"])
    return _event(cs_method=method, c_uri=url, c_uri_query=found["query"], cs_host=found["host"].lower(),
                  c_uri_extension=extension and extension[1].lower(), sc_status=status, c_useragent=agent,
                  cs_referer=referer)  # fmt: skip


def _w3c(line: str, names: list[str], category: str) -> dict | None:
    values = line.split()
    if len(values) == len(names):  # IIS: no quotes, and '+' for each space in the user agent
        row = {n: v[1:-1] if len(v) > 1 and v[0] == v[-1] == '"' else v for n, v in zip(names, values, strict=True)}
        if "+" in (agent := row.get("cs(User-Agent)", "")) and agent == values[names.index("cs(User-Agent)")]:
            row["cs(User-Agent)"] = agent.replace("+", " ")
    else:
        values = [quoted or plain for quoted, plain in re.findall(r'"([^"]*)"(?!\S)|(\S+)', line)]
        if len(values) != len(names):
            return None
        row = dict(zip(names, values, strict=True))
    row = {n: "" if v == "-" else v for n, v in row.items()}
    get = lambda name: row.get(name, "")  # noqa: E731
    seen = get("sc-status"), get("cs(User-Agent)"), get("cs(Referer)")
    stem, query = get("cs-uri-stem"), get("cs-uri-query").removeprefix("?")
    if category == "webserver":
        return _request(get("c-ip"), get("cs-method"), stem, query, *seen, cs_host=get("cs-host"),
                        sc_substatus=get("sc-substatus"), sc_win32_status=get("sc-win32-status"))  # fmt: skip
    url = get("cs-uri") or get("c-uri")
    if not url and get("cs-host"):
        scheme, port = get("cs-uri-scheme"), get("cs-uri-port")
        if get("cs-method") == "CONNECT" or scheme in ("tcp", "ssl"):
            url = f"{get('cs-host')}:{port or 443}"
        else:
            usual = {"http": "80", "https": "443"}.get(scheme or "http")
            url = f"{scheme or 'http'}://{get('cs-host')}{f':{port}' if port and port != usual else ''}"
            url += (get("cs-uri-path") or stem or "/") + (f"?{query}" if query else "")
    elif not url:
        url = stem + (f"?{query}" if query else "")
    return _proxied(get("cs-method"), url, *seen)


def _parse(line: str, names: list[str], category: str) -> dict | None:
    if names:
        return _w3c(line, names, category)
    if found := _COMBINED.match(line):
        request = _REQUEST.fullmatch(found["request"])
        method, target = request.group("method", "target") if request else (None, "")
        seen = found.group("status", "agent", "referer")
        if category == "proxy":
            return _proxied(method, target, *seen)
        # Forwarded addresses and the site's name can come first; the client itself is last.
        client = re.split(r"[\s,]+", found["front"] or found["client"])[-1].strip('"')
        client = re.sub(r"^(\d+(?:\.\d+){3}):\d+$", r"\1", client)
        stem, _, query = target.partition("?")
        return _request(client, method, stem, query, *seen)
    if category == "proxy" and (found := _SQUID.search(line)):
        return _proxied(*found.group("method", "url", "status"), None, None)
    return None


def read(path: Path | str, category: str) -> Iterator[tuple[str, dict | None]]:
    """Each line that should be a request, with the event it became, or None if it was not understood."""
    path, names = Path(path), []
    with _OPEN.get(path.suffix, open)(path, "rt", encoding="utf-8", errors="replace") as lines:
        for line in lines:
            if line.startswith("#"):
                if line.startswith("#Fields:"):  # can change halfway through a file
                    names = line.split()[1:]
            elif line := line.strip():
                yield line, _parse(line, names, category) or None


def count(path: str, category: str) -> tuple[Counter, int, str]:
    """({event: times}, lines not understood, one of those)"""
    events, unread, example = Counter(), 0, ""
    for line, event in read(path, category):
        if event is None:
            unread += 1
            example = example or f"{Path(path).name}: {line[:150]}"
        else:
            events[json.dumps(event, sort_keys=True, ensure_ascii=False, separators=(",", ":"))] += 1
    return events, unread, example
