"""Does anyone else say this indicator is malicious?

Two kinds of source: local feed files, and online lookups (opt-in, TLP-gated).
A sighting only corroborates if it is independent. Feeds republish vendor reports,
so an entry that cites the report under test, or comes from its publisher, is the
same claim coming back round.
"""

from __future__ import annotations

import csv
import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from .models import Indicator, Sighting
from .report import TLP, Report

TIMEOUT = 20


class FeedFile:
    """CSV with columns indicator, source, and optionally reference, verdict, detail."""

    def __init__(self, path: Path | str):
        self.name = Path(path).name
        self.rows: dict[str, list[Sighting]] = {}
        with open(path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            if not {"indicator", "source"} <= set(reader.fieldnames or []):
                raise ValueError(f"{path}: a feed needs 'indicator' and 'source' columns")
            for row in reader:
                verdict = (row.get("verdict") or "malicious").strip().lower()
                if verdict not in ("malicious", "benign"):
                    raise ValueError(f"{path}: verdict must be malicious or benign, not {verdict!r}")
                self.rows.setdefault(row["indicator"].strip().lower(), []).append(
                    Sighting(row["source"].strip(), verdict == "malicious",
                             (row.get("reference") or "").strip(), (row.get("detail") or "").strip())
                )  # fmt: skip

    def lookup(self, indicator: Indicator) -> list[Sighting]:
        return self.rows.get(indicator.value.lower(), [])


def _request(url: str, headers: dict, body: dict | None = None) -> dict | None:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, headers={"User-Agent": "i2d", **headers})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404:  # not known to the service
            return None
        raise


class ThreatFox:
    name = "ThreatFox"
    url = "https://threatfox-api.abuse.ch/api/v1/"

    def __init__(self, key: str):
        self.key = key

    def lookup(self, indicator: Indicator) -> list[Sighting]:
        if indicator.type == "email":
            return []
        hash_query = indicator.type in ("md5", "sha256")
        body = (
            {"query": "search_hash", "hash": indicator.value}
            if hash_query
            else {"query": "search_ioc", "search_term": indicator.value, "exact_match": True}
        )
        answer = _request(self.url, {"Auth-Key": self.key, "Content-Type": "application/json"}, body) or {}
        if answer.get("query_status") != "ok":
            return []
        return [
            Sighting(self.name, True, row.get("reference") or "",
                     f"{row.get('malware_printable')}, confidence {row.get('confidence_level')}")
            for row in answer["data"]
        ]  # fmt: skip


class VirusTotal:
    name = "VirusTotal"
    url = "https://www.virustotal.com/api/v3"
    min_engines = 3  # a lone detection is usually a false positive

    def __init__(self, key: str):
        self.key = key

    def lookup(self, indicator: Indicator) -> list[Sighting]:
        kind = {"ipv4": "ip_addresses", "ipv6": "ip_addresses", "domain": "domains",
                "md5": "files", "sha1": "files", "sha256": "files"}.get(indicator.type)  # fmt: skip
        if kind is None:
            return []
        answer = _request(f"{self.url}/{kind}/{indicator.value}", {"x-apikey": self.key})
        if answer is None:
            return []
        stats = answer["data"]["attributes"]["last_analysis_stats"]
        flagged = stats.get("malicious", 0)
        detail = f"{flagged} of {sum(stats.values())} engines"
        return [Sighting(self.name, True, "", detail)] if flagged >= self.min_engines else []


def online_sources(report: Report, max_tlp: str) -> list:
    """Configured online services, or an error if the report may not be shared with them."""
    tlp = report.meta.get("tlp")
    if tlp not in TLP or TLP.index(tlp) > TLP.index(max_tlp):
        raise PermissionError(f"TLP:{tlp} report: indicators must not be sent to online services (limit TLP:{max_tlp})")
    sources = []
    if key := os.environ.get("ABUSECH_AUTH_KEY"):
        sources.append(ThreatFox(key))
    if key := os.environ.get("VT_API_KEY"):
        sources.append(VirusTotal(key))
    if not sources:
        raise LookupError("--online needs ABUSECH_AUTH_KEY and/or VT_API_KEY in the environment")
    return sources


def _same_page(a: str, b: str) -> bool:
    def key(url: str) -> tuple[str, str]:
        parts = urlsplit(url if "://" in url else f"//{url}")
        return ((parts.hostname or "").removeprefix("www."), parts.path.rstrip("/"))

    return key(a) == key(b)


def is_independent(sighting: Sighting, report: Report) -> bool:
    def words(text: str) -> str:
        return " ".join(re.findall(r"\w+", str(text).lower()))

    publisher, source = words(report.meta.get("source", "")), words(sighting.source)
    if publisher and source and (publisher in source or source in publisher):
        return False
    return not (sighting.reference and any(_same_page(sighting.reference, r) for r in report.references))
