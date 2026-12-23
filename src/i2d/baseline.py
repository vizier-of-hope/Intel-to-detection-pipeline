"""Known-good telemetry: what rules are measured against for false positives.

A baseline is a directory of ``<sigma category>.jsonl.xz`` files. Each line is
``{"n": how often this event occurred, "e": the event}``. Events are deduplicated
after dropping per-instance fields, so ``n`` keeps the real alert volume.

The packaged baseline is real goodware activity from five Windows builds (see
data/NOTICE.md). It cannot know your environment: build one from your own logs
with ``i2d baseline``.
"""

from __future__ import annotations

import json
import lzma
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import cached_property
from pathlib import Path

PACKAGED = Path(__file__).parent / "data" / "baseline"

# Sysmon event ID -> Sigma logsource category.
SYSMON = {
    1: "process_creation",
    3: "network_connection",
    6: "driver_load",
    7: "image_load",
    11: "file_event",
    13: "registry_set",
    15: "create_stream_hash",
    22: "dns_query",
}

# Unique per event instance. Keeping them would defeat deduplication, and a
# detection that relies on one of them does not generalise.
VOLATILE = {
    "UtcTime", "ProcessGuid", "ProcessId", "LogonGuid", "LogonId", "ThreadId",
    "TerminalSessionId", "ParentProcessGuid", "ParentProcessId", "CreationUtcTime",
    "PreviousCreationUtcTime", "SourcePort", "SourceHostname", "RuleName",
}  # fmt: skip


class Baseline:
    def __init__(self, directory: Path | str = PACKAGED):
        self.directory = Path(directory)
        self._cache: dict[str, list[tuple[int, dict]]] = {}
        self.tables: dict = {}  # the same events loaded into SQL, by category

    @cached_property
    def categories(self) -> set[str]:
        return {p.name.removesuffix(".jsonl.xz") for p in self.directory.glob("*.jsonl.xz")}

    def events(self, category: str | None) -> list[tuple[int, dict]]:
        if category not in self.categories:
            return []
        if category not in self._cache:
            with lzma.open(self.directory / f"{category}.jsonl.xz", "rt", encoding="utf-8") as f:
                rows = [json.loads(line) for line in f]
            self._cache[category] = [(r["n"], r["e"]) for r in rows]
        return self._cache[category]

    @cached_property
    def _observables(self) -> Counter:
        """How often each host, address and file hash occurs in known-good activity."""
        seen: Counter = Counter()
        for n, event in self.events("dns_query"):
            labels = str(event.get("QueryName", "")).lower().rstrip(".").split(".")
            for i in range(len(labels) - 1):  # a lookup of a.b.c is also activity below b.c
                seen["domain", ".".join(labels[i:])] += n
        for n, event in self.events("network_connection"):
            seen["ip", str(event.get("DestinationIp", ""))] += n
        for category in ("process_creation", "image_load", "driver_load", "create_stream_hash"):
            for n, event in self.events(category):
                for token in str(event.get("Hashes") or event.get("Hash") or "").split(","):
                    algorithm, _, digest = token.partition("=")
                    seen[algorithm.lower(), digest.lower()] += n
        return seen

    def sightings(self, type_: str, value: str) -> int:
        kind = "ip" if type_ in ("ipv4", "ipv6") else type_
        return self._observables[kind, value]

    def populated_fields(self, category: str | None) -> set[str]:
        return {k for _, e in self.events(category) for k, v in e.items() if v not in ("", "-", None)}


def _read_evtx(path: str) -> dict[str, Counter]:
    from evtx import PyEvtxParser

    found: dict[str, Counter] = {}
    for record in PyEvtxParser(path, number_of_threads=1).records_json():
        event = json.loads(record["data"])["Event"]
        event_id = event["System"]["EventID"]
        event_id = event_id["#text"] if isinstance(event_id, dict) else event_id
        if (category := SYSMON.get(event_id)) is None:
            continue
        data = {k: v for k, v in (event.get("EventData") or {}).items() if k not in VOLATILE}
        found.setdefault(category, Counter())[
            json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        ] += 1
    return found


def build(evtx_dir: Path, out: Path, categories: set[str] | None = None) -> dict[str, tuple[int, int]]:
    """Convert every Sysmon EVTX below a directory. Returns {category: (events, unique)}."""
    paths = sorted(str(p) for p in Path(evtx_dir).rglob("*.evtx") if "sysmon" in p.name.lower())
    if not paths:
        raise FileNotFoundError(f"no Sysmon .evtx files below {evtx_dir}")
    total: dict[str, Counter] = {}
    with ProcessPoolExecutor() as pool:
        for found in pool.map(_read_evtx, paths):
            for category, events in found.items():
                total.setdefault(category, Counter()).update(events)
    out.mkdir(parents=True, exist_ok=True)
    stats = {}
    for category, events in sorted(total.items()):
        if categories and category not in categories:
            continue
        with lzma.open(out / f"{category}.jsonl.xz", "wt", encoding="utf-8", preset=9) as f:
            for event, n in sorted(events.items()):
                f.write(f'{{"n":{n},"e":{event}}}\n')
        stats[category] = (sum(events.values()), len(events))
    return stats
