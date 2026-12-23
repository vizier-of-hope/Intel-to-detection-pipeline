"""Offline reference data: the Public Suffix List and the MISP warninglists."""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from functools import cache
from importlib.resources import files
from ipaddress import ip_address, ip_network

import tldextract

# Bundled snapshot only: validation must not depend on network access.
_PSL = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)

# Our indicator type -> the MISP attribute a warninglist must declare to apply.
_ATTRIBUTES = {
    "ipv4": {"ip-dst"}, "ipv6": {"ip-dst"}, "cidr": {"ip-dst"},
    "domain": {"domain", "hostname"}, "url": {"domain", "hostname"},
    "email": {"email-src", "email-dst"},
    "md5": {"md5"}, "sha1": {"sha1"}, "sha256": {"sha256"},
}  # fmt: skip


def split_domain(host: str) -> tuple[str, str]:
    """(registrable domain, public suffix). Hosting platforms count as suffixes,
    so evil.github.io is its own registrable domain. Empty strings if invalid."""
    parts = _PSL(host)
    return (f"{parts.domain}.{parts.suffix}" if parts.domain and parts.suffix else "", parts.suffix)


class _Ranges:
    """Merged, sorted IP ranges with O(log n) lookup."""

    def __init__(self, networks: list[str]):
        ranges: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        for text in networks:
            try:
                net = ip_network(text, strict=False)
            except ValueError:
                continue
            ranges[net.version].append((int(net.network_address), int(net.broadcast_address)))
        self.merged = {}
        for version, items in ranges.items():
            merged: list[list[int]] = []
            for low, high in sorted(items):
                if merged and low <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], high)
                else:
                    merged.append([low, high])
            self.merged[version] = ([m[0] for m in merged], merged)

    def __contains__(self, address: str) -> bool:
        ip = ip_address(address)
        starts, merged = self.merged[ip.version]
        i = bisect_right(starts, int(ip)) - 1
        return i >= 0 and int(ip) <= merged[i][1]


@cache
def _warninglists() -> dict[str, dict]:
    root = files("pymispwarninglists") / "data" / "misp-warninglists" / "lists"
    lists = {}
    for directory in root.iterdir():
        source = directory / "list.json"
        if source.is_file():
            raw = json.loads(source.read_text(encoding="utf-8"))
            entries = raw["list"]
            lists[directory.name] = {
                "name": raw["name"],
                "type": raw["type"],
                "attributes": set(raw.get("matching_attributes", [])),
                "entries": _Ranges(entries) if raw["type"] == "cidr" else {str(e).lower().lstrip(".") for e in entries},
            }
    if not lists:
        raise RuntimeError("the installed pymispwarninglists package contains no lists")
    return lists


def warninglist_hits(type_: str, value: str) -> list[tuple[str, str]]:
    """[(list id, entry that matched)] for every warninglist containing the value.

    Hosts also match on a listed parent, down to the registrable domain: a hit on
    linkedin.com covers www.linkedin.com, but a hit on github.io says nothing
    about the tenant evil.github.io.
    """
    value, hits = value.lower(), []
    if type_ in ("domain", "url"):
        labels, registrable = value.split("."), split_domain(value)[0]
        depth = max(1, len(labels) - registrable.count("."))
        candidates = [".".join(labels[i:]) for i in range(depth)] if registrable else [value]
    else:
        candidates = [value]
    for list_id, wl in _warninglists().items():
        if not wl["attributes"] & _ATTRIBUTES[type_]:
            continue
        kind, entries = wl["type"], wl["entries"]
        if kind == "cidr":
            if type_ in ("ipv4", "ipv6") and value in entries:
                hits.append((list_id, value))
        elif kind == "regex":
            hits += [(list_id, value) for e in entries if re.search(e, value)][:1]
        elif kind == "substring":
            hits += [(list_id, e) for e in entries if e in value][:1]
        else:
            hits += [(list_id, c) for c in candidates if c in entries][:1]
    return sorted(hits)
