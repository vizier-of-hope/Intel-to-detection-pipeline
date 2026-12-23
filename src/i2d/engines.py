"""Run Sigma rules against events, on independent engines.

* RuleLogic evaluates pySigma's native matcher atom by atom, which makes fault
  injection possible: force one condition and see whether any test notices.
* SqliteEngine, ElasticEngine and sentinel.KustoEngine execute the *converted* query.
  A converted query is what actually gets deployed, and conversion can change a rule's meaning.
"""

from __future__ import annotations

import json
import re
import sqlite3
import urllib.error
import urllib.request
from dataclasses import dataclass
from types import SimpleNamespace

from sigma.backends.elasticsearch import ESQLBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.backends.sqlite.runtime import register_sqlite_functions
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionNOT, ConditionOR
from sigma.matching.compiler import MatchCompiler
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.rule import SigmaRule

from . import sentinel


@dataclass(frozen=True)
class Atom:
    """One indivisible condition: a field compared with one value."""

    field: str | None
    value: str

    def __str__(self) -> str:
        return f"{self.field or 'keyword'} ~ {self.value}"


class RuleLogic:
    """A rule's condition tree over individually evaluated atoms."""

    def __init__(self, rule: SigmaRule):
        self.atoms: list[Atom] = []
        self._matchers: list = []
        self._negated: set[int] = set()
        compiler = MatchCompiler()

        def build(node, negated: bool):
            if isinstance(node, (ConditionAND, ConditionOR)):
                kind = "and" if isinstance(node, ConditionAND) else "or"
                return (kind, [build(arg, negated) for arg in node.args])
            if isinstance(node, ConditionNOT):
                return ("not", [build(node.args[0], not negated)])
            # The same atom used twice is one atom: a fault must hit both places.
            values = getattr(node.value, "values", None)  # an expansion such as |windash
            shown = " | ".join(str(v) for v in values) if values else str(node.value)
            if type(node.value).__name__ not in ("SigmaString", "SigmaExpansion", "SigmaNumber"):
                shown = f"{type(node.value).__name__.removeprefix('Sigma')}({_describe(node.value)})"
            atom = Atom(getattr(node, "field", None), shown)
            if atom not in self.atoms:
                self.atoms.append(atom)
                stub = SimpleNamespace(parsed_condition=[SimpleNamespace(parsed=node)])
                self._matchers.append(compiler.compile_rule(SimpleNamespace(detection=stub, source=None)))
            index = self.atoms.index(atom)
            if negated:
                self._negated.add(index)
            return ("atom", index)

        trees = [build(c.parsed, False) for c in rule.detection.parsed_condition]
        self._tree = trees[0] if len(trees) == 1 else ("or", trees)
        self._keywords = any(a.field is None for a in self.atoms)

    @property
    def fields(self) -> set[str]:
        return {a.field for a in self.atoms if a.field}

    def is_filter(self, index: int) -> bool:
        return index in self._negated

    def truth(self, event: dict) -> tuple[bool, ...]:
        # Only keywords (atoms without a field) search the raw event.
        raw = json.dumps(event, ensure_ascii=False) if self._keywords else ""
        return tuple(match(event, raw) for match in self._matchers)

    def decide(self, truth: tuple[bool, ...], fault: tuple[int, bool] | None = None) -> bool:
        """Evaluate the condition, optionally with one atom stuck at a value."""

        def walk(node) -> bool:
            kind, body = node
            if kind == "atom":
                return fault[1] if fault and fault[0] == body else truth[body]
            if kind == "and":
                return all(walk(n) for n in body)
            if kind == "or":
                return any(walk(n) for n in body)
            return not walk(body[0])

        return walk(self._tree)

    def matches(self, event: dict) -> bool:
        return self.decide(self.truth(event))


def _describe(value) -> str:
    for name in ("regexp", "cidr", "number", "exists", "field"):
        if hasattr(value, name):
            return str(getattr(value, name))
    return str(value) if type(value).__str__ is not object.__str__ else ""


class SqliteEngine:
    """Executes the rule's SQL conversion over a table of events."""

    def __init__(self, events: list[dict]):
        self.db = sqlite3.connect(":memory:")
        register_sqlite_functions(self.db)
        # Column names are case-insensitive in SQL; one spelling per field is enough.
        self.columns = {c.lower(): c for e in events for c in e}
        names = ", ".join(f'"{c}" COLLATE NOCASE' for c in self.columns.values())
        self.db.execute(f"CREATE TABLE logs (_i INTEGER PRIMARY KEY{', ' + names if names else ''})")
        marks = ", ".join("?" * (len(self.columns) + 1))
        self.db.executemany(
            f"INSERT INTO logs VALUES ({marks})",
            ([i, *(e.get(c) for c in self.columns.values())] for i, e in enumerate(events)),
        )

    def run(self, rule_yaml: str, fields: set[str]) -> set[int]:
        for name in fields:
            if name.lower() not in self.columns:
                self.db.execute(f'ALTER TABLE logs ADD COLUMN "{name}" COLLATE NOCASE')
                self.columns[name.lower()] = name
        hits: set[int] = set()
        for query in sqliteBackend().convert(SigmaCollection.from_yaml(rule_yaml)):
            hits |= {row[0] for row in self.db.execute(query.replace("SELECT *", "SELECT _i", 1))}
        return hits


class ElasticEngine:
    """Executes the rule's ES|QL conversion on a live Elasticsearch.

    Events are stored under the ECS names the conversion queries, in a temporary
    index that is deleted afterwards.
    """

    def __init__(self, url: str, api_key: str | None = None):
        self.url = url.rstrip("/")
        self.headers = {"Content-Type": "application/json"}
        if api_key:
            self.headers["Authorization"] = f"ApiKey {api_key}"
        self.name = f"Elasticsearch {self._call('GET', '/')['version']['number']}"

    def _call(self, method: str, path: str, body=None) -> dict:
        data = None
        if body is not None:
            lines = body if isinstance(body, list) else None
            data = ("".join(json.dumps(x) + "\n" for x in lines) if lines else json.dumps(body)).encode()
        request = urllib.request.Request(self.url + path, data=data, method=method, headers=self.headers)
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"Elasticsearch {method} {path}: {error.read().decode()[:500]}") from error

    def run(self, rule_yaml: str, events: list[dict], event_id: int | None = None) -> set[int]:
        """Indices of the events the deployed query returns. With event_id, the events
        are stored as if Sysmon had logged them under that ID instead of their own."""
        rule = SigmaCollection.from_yaml(rule_yaml).rules[0]
        index = f"i2d-check-{rule.id}"
        documents = [_to_ecs(rule, e) for e in events]
        if event_id is not None:
            documents = [{**d, "event.code": str(event_id)} for d in documents]
        mapping = _elastic_types(documents)
        self._call("PUT", f"/{index}", {"mappings": {"properties": mapping}})
        try:
            bulk = [x for i, d in enumerate(documents) for x in ({"index": {"_id": str(i)}}, d)]
            answer = self._call("POST", f"/{index}/_bulk?refresh=true", bulk)
            if answer["errors"]:
                raise RuntimeError(f"Elasticsearch refused test events: {json.dumps(answer['items'])[:500]}")
            hits: set[int] = set()
            for query in convert(rule_yaml, "elastic"):
                query = query.replace("from * ", f"from {index} ", 1) + " | keep _id | limit 10000"
                hits |= {int(row[0]) for row in self._call("POST", "/_query", {"query": query})["values"]}
            return hits
        finally:
            self._call("DELETE", f"/{index}")


# The pipelines rules are deployed with. Sysmon's comes first: it restricts a query
# to the event ID the rule is about, without which it would search every event type.
TARGETS = {
    "splunk": (SplunkBackend, lambda: sysmon_pipeline() + splunk_windows_pipeline()),
    # ES|QL, not Lucene: the Lucene conversion is case-sensitive on keyword fields, so
    # '*\\msiexec.exe' misses the 'MsiExec.exe' that Windows itself logs.
    "elastic": (ESQLBackend, lambda: sysmon_pipeline() + ecs_windows()),
}


LANGUAGES = (*TARGETS, "sentinel")


def convert(rule_yaml: str, target: str) -> list[str]:
    rules = SigmaCollection.from_yaml(rule_yaml)
    if target == "sentinel":
        return [sentinel.convert(rule) for rule in rules.rules]
    backend, pipeline = TARGETS[target]
    return backend(pipeline()).convert(rules)


def _elastic_types(documents: list[dict]) -> dict:
    """The types ECS gives the fields; what it does not name is a keyword, or a number
    if it is one in the log, such as the status in a web server's."""
    special = {"process.command_line": "wildcard", "process.parent.command_line": "wildcard",
               "registry.data.strings": "wildcard", "destination.ip": "ip", "source.ip": "ip"}  # fmt: skip
    return {
        n: {"type": special.get(n) or ("long" if isinstance(v, int) and "." not in n else "keyword")}
        for d in documents
        for n, v in d.items()
    }


def _to_ecs(rule: SigmaRule, event: dict) -> dict:
    """Rename an event's fields the way the deployed pipeline renames the rule's."""
    source = {k: v for k in ("category", "product", "service") if (v := getattr(rule.logsource, k))}

    def convert_items(name: str, value: str) -> dict:
        probe = SigmaRule.from_dict(
            {"title": "probe", "logsource": source, "detection": {"probe": {name: value}, "condition": "probe"}}
        )
        TARGETS["elastic"][1]().apply(probe)
        items = {}
        for detection in probe.detection.detections.values():
            stack = list(detection.detection_items)
            while stack:
                item = stack.pop()
                if hasattr(item, "detection_items"):
                    stack += item.detection_items
                else:
                    items[item.field] = str(item.value[0])
        return items

    document = {}
    for name, value in event.items():
        if value in ("", None):
            continue
        # ECS has one field per algorithm, but only mapped log sources are converted to it.
        if name in ("Hashes", "Hash") and name not in convert_items(name, str(value).split(",")[0]):
            for token in str(value).split(","):
                document |= convert_items(name, token)
        else:
            scope = convert_items(name, "probe")
            field = next(k for k, v in scope.items() if v == "probe")
            if re.match(r"[DQ]WORD \(0x", str(value)):  # Elastic stores the number alone
                value = convert_items(name, value)[field]
            document |= {**scope, field: value}  # scope also carries event.code and the channel
    return document
