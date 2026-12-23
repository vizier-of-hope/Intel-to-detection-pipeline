"""Turn Sigma rules into queries for Microsoft Sentinel, and run them on a Kusto engine.

pySigma's own Kusto backend does not support the pySigma version used here. It also turns
'a*b' into 'contains a and contains b', and '|contains|all' into a search for whole words,
so that the query no longer means what the rule says.

Table layouts and column names follow Microsoft's parsers and connectors in
https://github.com/Azure/Azure-Sentinel.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from xml.sax.saxutils import escape

from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionNOT, ConditionOR
from sigma.pipelines.sysmon import sysmon
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

COMPARE = {"LT": "<", "LTE": "<=", "GT": ">", "GTE": ">="}


class Unsupported(ValueError):
    """Sentinel has no standard table or column for this, so there is no query to write."""


@dataclass
class Source:
    """Where Sentinel keeps a kind of log, and how it writes it."""

    note: str
    # (columns to read, those of them to decode) -> the query that yields them
    head: Callable[[list[str], list[str]], str]
    # (events, event ID or None for the usual one) -> a 'let' statement per table, filled with them
    tables: Callable[[list[dict], int | None], list[str]]
    columns: dict[str, str] | None = None  # Sigma's field -> column. None: every name is kept.
    integers: tuple[str, ...] = ()
    altered: str = ""  # characters that the table shows differently unless decoded


# --- Conditions ----------------------------------------------------------------------


def literal(text: str) -> str:
    if re.search(r"[\x00-\x1f]", text):  # a verbatim string cannot hold a line break
        return json.dumps(text, ensure_ascii=False)
    return '@"' + text.replace('"', '""') + '"'


def _match_string(column: str, value: SigmaString) -> str:
    parts, many, cased = value.s, SpecialChars.WILDCARD_MULTI, isinstance(value, SigmaCasedString)
    if not any(parts):
        return f"isempty({column})"
    if all(p is many for p in parts):
        return f"isnotempty({column})"
    start, end = parts[0] is many, parts[-1] is many
    inner = parts[start : len(parts) - end]
    if len(inner) == 1 and isinstance(inner[0], str):
        if not start and not end:
            return f"{column} {'==' if cased else '=~'} {literal(inner[0])}"
        operator = "contains" if start and end else "endswith" if start else "startswith"
        return f"{column} {operator}{'_cs' if cased else ''} {literal(inner[0])}"
    text = "".join(
        re.sub(r"([\\.+*?()|\[\]{}^$])", r"\\\1", p) if isinstance(p, str) else ".*" if p is many else "."
        for p in parts
    )
    flags = "(?s)" if cased else "(?is)"
    return f"{column} matches regex {literal(f'{flags}^{text}$')}"


def _match_regex(column: str, value: SigmaRegularExpression) -> str:
    pattern = str(value.regexp)
    flags = "".join(sorted({"IGNORECASE": "i", "MULTILINE": "m", "DOTALL": "s"}[f.name] for f in value.flags))
    return f"{column} matches regex {literal(f'(?{flags}){pattern}' if flags else pattern)}"


def _match(column: str, value, source: Source) -> str:
    if isinstance(value, SigmaExpansion):
        return "(" + " or ".join(_match(column, v, source) for v in value.values) + ")"
    if isinstance(value, SigmaNull):
        return f"isempty({column})"
    if isinstance(value, SigmaExists):
        return f"{'isnotempty' if value.exists else 'isempty'}({column})"
    if isinstance(value, SigmaCIDRExpression):
        # The answer is null for text that is not such an address, and 'not null' is not true.
        version = "ipv6" if ":" in str(value.cidr) else "ipv4"
        return f'coalesce({version}_is_in_range({column}, "{value.cidr}"), false)'
    if isinstance(value, SigmaCompareExpression) and value.op.name in COMPARE:
        return f"todouble({column}) {COMPARE[value.op.name]} {value.number}"
    if isinstance(value, SigmaRegularExpression):
        return _match_regex(column, value)
    if column in source.integers and str(value).isdigit():
        return f"{column} == {value}"
    if isinstance(value, (SigmaNumber, SigmaBool)):
        return f"{column} =~ {literal(str(value))}"
    if isinstance(value, SigmaString):
        if source.altered == "+ ":  # the log cannot tell the two apart, so neither can the query
            value = value.map_parts(lambda s: s.replace("+", " "), lambda s: isinstance(s, str))
        return _match_string(column, value)
    raise Unsupported(f"cannot convert {type(value).__name__}")


def _leaves(node) -> list:
    if isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
        return [leaf for arg in node.args for leaf in _leaves(arg)]
    return [node]


def _needs_decoding(value, source: Source) -> bool:
    """Decoding costs time on every event, so only do it where the value can tell."""
    if isinstance(value, SigmaExpansion):
        return any(_needs_decoding(v, source) for v in value.values)
    if isinstance(value, SigmaRegularExpression):
        return bool(source.altered)
    if not isinstance(value, SigmaString) or not source.altered:
        return False
    return SpecialChars.WILDCARD_SINGLE in value.s or bool(set(source.altered) & set(str(value)))


def convert(rule: SigmaRule) -> str:
    """The rule as a query. Raises Unsupported if Sentinel has no place to ask it."""
    source = _source(rule)
    trees = [c.parsed for c in rule.detection.parsed_condition]
    leaves = [leaf for tree in trees for leaf in _leaves(tree) if getattr(leaf, "field", None)]
    columns = {leaf.field: leaf.field if source.columns is None else source.columns.get(leaf.field) for leaf in leaves}
    if unknown := sorted(f for f, c in columns.items() if not re.fullmatch(r"\w+", c or "")):
        raise Unsupported(f"no known column for {', '.join(unknown)}")

    def either(nodes: list) -> list[str]:
        """The alternatives, with 'x is a' and 'x is b' written as 'x is one of a, b'."""
        out: list[str | list[str]] = []
        lists: dict[str, list[str]] = {}
        for node in nodes:
            text, match = walk(node), None
            if not isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
                match = re.fullmatch(r"(\w+) =~ (.*)", text, re.S)
            if not match:
                out.append(text)
            elif match[1] in lists:
                lists[match[1]].append(match[2])
            else:
                lists[match[1]] = [match[1], match[2]]
                out.append(lists[match[1]])
        return [
            t if isinstance(t, str) else f"{t[0]} =~ {t[1]}" if len(t) == 2 else f"{t[0]} in~ ({', '.join(t[1:])})"
            for t in out
        ]

    def walk(node, nested: bool = True) -> str:
        if isinstance(node, ConditionNOT):
            return f"not({walk(node.args[0], nested=False)})"
        if isinstance(node, (ConditionAND, ConditionOR)):
            both = isinstance(node, ConditionAND)
            parts = [walk(arg) for arg in node.args] if both else either(node.args)
            text = (" and " if both else " or ").join(parts)
            return f"({text})" if nested and len(parts) > 1 else text
        if getattr(node, "field", None):
            return _match(columns[node.field], node.value, source)
        if not isinstance(node.value, SigmaString) or node.value.contains_special():
            raise Unsupported("a keyword can only be plain text")
        return f"* contains {literal(''.join(node.value.s))}"

    decode = sorted({columns[leaf.field] for leaf in leaves if _needs_decoding(leaf.value, source)})
    where = walk(trees[0], nested=False) if len(trees) == 1 else " or ".join(walk(tree) for tree in trees)
    head = source.head(sorted(set(columns.values())), decode)
    return f"// {rule.title}\n// Reads {source.note}.\n{head}\n| where {where}"


# --- Tables --------------------------------------------------------------------------

_DECODE = (
    'let decode = (s: string) { replace_string(replace_string(replace_string(replace_string(replace_string(s, "&lt;", '
    '"<"), "&gt;", ">"), "&quot;", "\\""), "&apos;", "\'"), "&amp;", "&") };\n'
)


def _datatable(name: str, types: dict[str, str], rows: list[dict]) -> str:
    def cell(kind: str, value) -> str:
        if kind == "dynamic":
            return f"dynamic({json.dumps(value, ensure_ascii=False)})"
        return (
            str(int(value or 0))
            if kind == "int"
            else json.dumps("" if value is None else str(value), ensure_ascii=False)
        )

    layout = ", ".join(f"{column}: {kind}" for column, kind in types.items())
    cells = ",\n".join(", ".join(cell(kind, row.get(column)) for column, kind in types.items()) for row in rows)
    head, tail = ("(){ ", " }") if name.startswith("_") else ("", "")  # Microsoft's parsers are functions
    return f"let {name} = {head}datatable({layout})[\n{cells}\n]{tail};\n"


def _xml_columns(text: str, columns: list[str], decode: list[str], indent: str) -> str:
    names = ", ".join(f"{c}: string" for c in columns)
    lines = (
        [f"""| parse-kv {text} as ({names}) with (regex=@'<Data Name="(\\w+)">([^<]*)</Data>')"""] if columns else []
    )
    lines += ["| extend " + ", ".join(f"{c} = decode({c})" for c in decode)] if decode else []
    return "".join(f"\n{indent}{line}" for line in lines)


def _xml(event: dict) -> str:
    return "".join(f'<Data Name="{k}">{escape(str(v))}</Data>' for k, v in event.items() if v is not None)


def _windows_log(what: str, provider: str, ids: list[int]) -> Source:
    """A log of Windows. Events collected from the machine itself are in 'Event', as XML.
    Those collected from a server that events are forwarded to are in 'WindowsEvent'."""
    which = f"EventID == {ids[0]}" if len(ids) == 1 else f"EventID in ({', '.join(map(str, ids))})"

    def head(columns: list[str], decode: list[str]) -> str:
        fields = "\n  | extend " + ", ".join(f"{c} = tostring(EventData.{c})" for c in columns) if columns else ""
        return (
            (_DECODE if decode else "")
            + "union isfuzzy=true\n"
            + f'  (WindowsEvent\n  | where Provider == "{provider}" and {which}{fields}),\n'
            + f'  (Event\n  | where Source == "{provider}" and {which}'
            + _xml_columns("EventData", columns, decode, "  ")
            + ")"
        )

    def tables(events: list[dict], event_id: int | None) -> list[str]:
        number, layout = event_id or ids[0], {"_i": "int", "EventID": "int"}
        xmlns = "http://schemas.microsoft.com/win/2004/08/events/event"
        return [
            _datatable(
                "WindowsEvent",
                {**layout, "Provider": "string", "EventData": "dynamic"},
                [{"_i": i, "EventID": number, "Provider": provider, "EventData": e} for i, e in enumerate(events)],
            ),
            _datatable(
                "Event",
                {**layout, "Source": "string", "EventData": "string"},
                [
                    {
                        "_i": i,
                        "EventID": number,
                        "Source": provider,
                        "EventData": f'<DataItem><EventData xmlns="{xmlns}">{_xml(e)}</EventData></DataItem>',
                    }
                    for i, e in enumerate(events)
                ],
            ),
        ]

    return Source(f"{what} from the table Event or WindowsEvent", head, tables, altered="&<>\"'")


def _linux_sysmon(ids: list[int]) -> Source:
    which = " or ".join(f'SyslogMessage has "<EventID>{i}</EventID>"' for i in ids)
    which = f"({which})" if len(ids) > 1 else which

    def head(columns: list[str], decode: list[str]) -> str:
        return (
            (_DECODE if decode else "")
            + f"Syslog\n| where SyslogMessage has '<Provider Name=\"Linux-Sysmon\"' and {which}"
            + _xml_columns("SyslogMessage", columns, decode, "")
        )

    def tables(events: list[dict], event_id: int | None) -> list[str]:
        system = f'<Provider Name="Linux-Sysmon"/><EventID>{event_id or ids[0]}</EventID>'
        rows = [
            {"_i": i, "SyslogMessage": f"<Event><System>{system}</System><EventData>{_xml(e)}</EventData></Event>"}
            for i, e in enumerate(events)
        ]
        return [_datatable("Syslog", {"_i": "int", "SyslogMessage": "string"}, rows)]

    return Source("Sysmon for Linux from the table Syslog", head, tables, altered="&<>\"'")


def _plain(
    note: str,
    names: list[str],
    columns: dict[str, str],
    integers: tuple[str, ...] = (),
    altered: str = "",
    fix: str = "",
) -> Source:
    """Tables with a column per field. 'fix' is applied to the column it names."""

    def head(used: list[str], decode: list[str]) -> str:
        text = f"union isfuzzy=true {', '.join(names)}" if len(names) > 1 else names[0]
        text += "()" if text.startswith("_") else ""
        if fix and fix.partition(" ")[0] in used:
            text += f"\n| extend {fix}"
        return text + "".join(f'\n| extend {c} = replace_string({c}, "+", " ")' for c in decode)

    def tables(events: list[dict], event_id: int | None) -> list[str]:
        types = {"_i": "int", **{c: "int" if c in integers else "string" for c in columns.values()}}
        rows = [{"_i": i, **{c: e.get(f) for f, c in columns.items()}} for i, e in enumerate(events)]
        if altered:
            rows = [{k: v.replace(" ", "+") if isinstance(v, str) else v for k, v in row.items()} for row in rows]
        return [_datatable(name, types, rows) for name in names]

    return Source(note, head, tables, columns, integers, altered)


def _same(*names: str) -> dict[str, str]:
    return {name: name for name in names}


def _pascal(*names: str) -> dict[str, str]:
    return {name: "".join(part.capitalize() for part in name.split("_")) for name in names}


# (product, category, service) -> source
SOURCES = {
    ("windows", None, "security"): _plain(
        "the Windows Security log from the table SecurityEvent", ["SecurityEvent"],
        _same("EventID", "TargetUserName", "TargetDomainName", "SubjectUserName", "SubjectDomainName", "LogonType",
              "IpAddress", "WorkstationName", "ServiceName", "CommandLine", "NewProcessName", "ParentProcessName"),
        integers=("EventID", "LogonType"),
    ),
    ("windows", "ps_script", None): _windows_log("PowerShell script blocks", "Microsoft-Windows-PowerShell", [4104]),
    ("azure", None, "signinlogs"): _plain(
        "the sign-ins of Entra ID to people's and to applications' accounts",
        ["SigninLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs"],
        _same("IPAddress", "ResultType", "ResultDescription", "Location", "UserAgent", "AppId",
              "ServicePrincipalId", "ServicePrincipalName", "ResourceDisplayName", "ConditionalAccessStatus"),
    ),
    ("aws", None, "cloudtrail"): _plain(
        "AWS CloudTrail from the table AWSCloudTrail", ["AWSCloudTrail"],
        {"eventName": "EventName", "eventSource": "EventSource", "errorCode": "ErrorCode",
         "errorMessage": "ErrorMessage", "sourceIPAddress": "SourceIpAddress", "userAgent": "UserAgent",
         "awsRegion": "AWSRegion", "userIdentity.type": "UserIdentityType", "userIdentity.arn": "UserIdentityArn",
         "userIdentity.userName": "UserIdentityUserName"},
    ),
    ("github", None, "audit"): _plain(
        "GitHub's audit log from the tables of Microsoft's connectors",
        ["GitHubAuditLogsV2_CL", "GitHubAuditLogsV3_CL"],
        _pascal("action", "actor", "actor_ip", "org", "repo", "user", "user_agent", "name", "event", "conclusion",
                "head_branch", "head_sha", "visibility", "permission"),
    ),
    (None, "webserver", None): _plain(
        "IIS logs from the table W3CIISLog. Other web servers need another table and other column names",
        ["W3CIISLog"],
        {"c-ip": "cIP", "cs-method": "csMethod", "cs-uri-stem": "csUriStem", "cs-uri-query": "csUriQuery",
         "cs-user-agent": "csUserAgent", "cs-referer": "csReferer", "cs-cookie": "csCookie", "cs-host": "csHost",
         "cs-username": "csUserName", "sc-status": "scStatus", "sc-substatus": "scSubStatus",
         "sc-win32-status": "scWin32Status"},
        altered="+ ",  # IIS writes a plus sign for a space
    ),
    (None, "proxy", None): _plain(
        "every proxy that Microsoft's parser _Im_WebSession knows", ["_Im_WebSession"],
        {"c-uri": "Url", "c-useragent": "HttpUserAgent", "cs-method": "HttpRequestMethod",
         "sc-status": "EventResultDetails", "c-ip": "SrcIpAddr"},
        # Some proxies log the address without 'https://', which rules use as an anchor.
        fix='Url = iff(Url contains "://", Url, strcat("http://", Url))',
    ),
    (None, "dns", None): _plain(
        "every DNS log that Microsoft's parser _Im_Dns knows", ["_Im_Dns"], {"query": "DnsQuery"}
    ),
}  # fmt: skip


def _source(rule: SigmaRule) -> Source:
    log = rule.logsource
    ids = sysmon.sysmon_generic_logsource_eventid_mapping.get(log.category)
    # A few categories share an event ID and need more conditions. No rule here uses them.
    if ids and log.category not in sysmon.sysmon_generic_logsource_additional_conditions:
        ids = ids if isinstance(ids, list) else [ids]
        if log.product == "windows":
            return _windows_log("Sysmon", "Microsoft-Windows-Sysmon", ids)
        if log.product == "linux":
            return _linux_sysmon(ids)
    key = (log.product, log.category, log.service)
    if key not in SOURCES:
        raise Unsupported(f"no standard table for {'/'.join(k for k in key if k)}")
    return SOURCES[key]


# --- Engine --------------------------------------------------------------------------


class KustoEngine:
    """Executes the deployed query on a Kusto engine, such as Microsoft's emulator.

    The events are part of the query, in the layout of Sentinel's tables. Nothing is
    written to the engine.
    """

    def __init__(self, url: str):
        self.url = url.rstrip("/")
        self.name = f"Kusto {self._call('mgmt', '.show version')[0][3]}"

    def _call(self, kind: str, text: str) -> list[list]:
        body = json.dumps({"db": "NetDefaultDB", "csl": text}).encode()
        request = urllib.request.Request(
            f"{self.url}/v1/rest/{kind}", data=body, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                answer = json.load(response)
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"Kusto refused the query: {error.read().decode()[:500]}") from error
        if answer.get("Exceptions"):
            raise RuntimeError(f"Kusto: {str(answer['Exceptions'])[:500]}")
        return answer["Tables"][0]["Rows"]

    def run(self, rule_yaml: str, events: list[dict], event_id: int | None = None) -> set[int]:
        """Indices of the events the query returns, which must be the same for every table
        it reads. With event_id, the events are stored as if logged under that ID."""
        rule = SigmaCollection.from_yaml(rule_yaml).rules[0]
        query = convert(rule)
        answers = {}
        for table in _source(rule).tables(events, event_id):
            rows = self._call("query", f"{table}{query}\n| project _i")
            answers[table.split()[1]] = {row[0] for row in rows}
        first, *others = answers.values()
        if any(hits != first for hits in others):
            raise RuntimeError(f"different answers from {', '.join(f'{t}: {sorted(h)}' for t, h in answers.items())}")
        return first
