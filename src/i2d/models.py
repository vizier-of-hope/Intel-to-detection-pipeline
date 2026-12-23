"""Shared result types."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from enum import StrEnum


class Status(StrEnum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    SKIP = "skip"  # the check could not run; never counts as a pass


class Verdict(StrEnum):
    ACCEPTED = "accepted"  # may be used in a rule
    REVIEW = "review"  # needs a recorded analyst decision first
    REJECTED = "rejected"  # must not be used


class Outcome(StrEnum):
    VALIDATED = "validated"
    PROVISIONAL = "provisional"  # nothing failed, but a required gate could not run
    REJECTED = "rejected"


@dataclass
class Finding:
    check: str
    status: Status
    detail: str


@dataclass
class Occurrence:
    line: int
    text: str
    section: str
    context: str  # indicator | reference | benign | prose
    defanged: bool
    listing: str | None = None  # the headings above say it is a list of sign-in or inbound addresses


@dataclass
class Sighting:
    """What another source says about an indicator."""

    source: str
    malicious: bool
    reference: str = ""
    detail: str = ""


@dataclass
class Indicator:
    type: str  # ipv4 ipv6 cidr domain url email md5 sha1 sha256
    value: str
    occurrences: list[Occurrence] = field(default_factory=list)
    file_name: str | None = None  # hashes only: the file the report ties it to
    file_exact: bool = False  # the name stands right next to the hash, so it is the file's own
    # Addresses only: victims connect to it (outbound), it connects to victims (inbound),
    # it signs in to their cloud accounts (sign-in), or several of these.
    directions: set[str] = field(default_factory=lambda: {"outbound"})
    findings: list[Finding] = field(default_factory=list)
    verdict: Verdict = Verdict.REVIEW
    corroboration: str = "single-source"  # single-source | corroborated | disputed
    valid_until: date | None = None
    decision: str | None = None
    rules: list[str] = field(default_factory=list)  # the generated rules that look for it

    @property
    def key(self) -> tuple[str, str]:
        return (self.type, self.value)

    def add(self, check: str, status: Status, detail: str) -> None:
        self.findings.append(Finding(check, status, detail))


@dataclass
class RuleResult:
    path: str
    title: str
    kind: str  # indicator | behaviour
    gates: list[Finding] = field(default_factory=list)
    queries: dict[str, str] = field(default_factory=dict)
    source: str = ""

    def add(self, gate: str, status: Status, detail: str) -> None:
        self.gates.append(Finding(gate, status, detail))

    @property
    def outcome(self) -> Outcome:
        states = {g.status for g in self.gates}
        if Status.FAIL in states or not self.gates:
            return Outcome.REJECTED
        return Outcome.PROVISIONAL if Status.SKIP in states else Outcome.VALIDATED
