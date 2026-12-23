"""Pull indicators out of a report, keeping where and how each one was stated."""

from __future__ import annotations

import re
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit

from .models import Indicator, Occurrence
from .reference import split_domain
from .report import Report

HASHES = {32: "md5", 40: "sha1", 64: "sha256"}

_REFANG = [
    (re.compile(r"\bh(?:xx|zz|\*\*|tt)p(s?)(?=\W)", re.I), r"http\1"),
    (re.compile(r"\bfxp(s?)(?=\W)", re.I), r"ftp\1"),
    (re.compile(r"\[(?:\.|dot)\]|\((?:\.|dot)\)|\{(?:\.|dot)\}|\\\.|(?<=\w)\[\.|(?<=\w)\.\]", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[(://|//|/)\]"), r"\1"),
    (re.compile(r"\[(?:@|at)\]|\((?:@|at)\)", re.I), "@"),
    # '*.evil.com' and '[redacted].evil.com' state something about evil.com.
    (re.compile(r"(?:\*|\[\w+\])\.(?=\w)"), " "),
]

_CONTEXTS = [
    ("reference", re.compile(r"^(references?|sources?(?! (?:ip )?addresses\b)|further reading|credits?|authors?"
                             r"|see also|links)\b", re.I)),
    ("benign", re.compile(r"\b(benign|legitimate|false positives?|allow-?list|not malicious|victims?)\b", re.I)),
    ("indicator", re.compile(r"\b(indicators?|iocs?|c2|c&c|command and control|malicious|hash(es)?|infrastructure"
                             r"|sha-?\d+|md5|domains?|urls?|ip addresses|traffic|payloads?|samples?)\b", re.I)),
]  # fmt: skip

_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`|\\^{}\u2014]+", re.I)  # an em dash ends a URL
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@((?:[\w-]+\.)+[\w-]{2,})")
_IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(/\d{1,2})?(?!\.?\w)")
_IPV6 = re.compile(r"(?<![\w:.])([0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?![\w:.])", re.I)
_HEX = re.compile(r"(?<![0-9a-z])[0-9a-f]{28,72}(?![0-9a-z])", re.I)
_HOST = r"(?:[^\W_](?:[\w-]{0,61}[^\W_])?\.)+[^\W\d_][\w-]{1,62}"
# Without a scheme, '1.2.3.0/24' is a network, not a URL.
_BARE_IP = r"(?:\d{1,3}\.){3}\d{1,3}(?!/\d{1,2}\b)"
_BARE_URL = re.compile(rf"(?<![\w@/\\.-])({_HOST}|{_BARE_IP})(?::\d+)?/[^\s<>\"'`|\\^{{}}]*")
# A path component is not a host, but \\host\share and scheme://host are.
_DOMAIN = re.compile(rf"(?:(?<![\w@/\\.%-])|(?<=//)|(?<=\\\\))({_HOST})(?![\w(])")
_HASH_LABEL = re.compile(r"\b(md5|sha-?1|sha-?256)\b", re.I)
_FILE = re.compile(r"\b(?!node\.js)[^\s\\/:*?\"<>|(),]+\.(?:exe|dll|sys|scr|com|cpl|ocx|bpl|msi|msp|js|jse|vbs|vbe"
                   r"|wsf|hta|ps1|psm1|bat|cmd|zip|rar|7z|iso|img|vhdx?|cab|tar\.gz|tar|gz|whl|ya?ml|lnk|chm|one|docx?|docm|xlsx?|xlsm|pdf|html?|jar|py|elf|so|bin|dat|sh"
                   r"|pak|tmp)\b", re.I)  # fmt: skip
_FILE_LINE = re.compile(r"\bfile\s?(name|location|path)\b", re.I)
_VERSION = re.compile(r"(?:\bversions?|\bver\.?|\bbuild|\bv|\w/)\s*$", re.I)


def refang(text: str) -> str:
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def _heading(line: str) -> str | None:
    """Markdown headings, and the bare 'SOME TITLE:' lines plain-text reports use."""
    if match := re.match(r"\s{0,3}#{1,6}\s+(.+)", line):
        return match[1].strip(" #:")
    if re.match(r"[^\s\-*>|].{2,120}:\s*$", line):
        return line.strip(" :")
    return None


def _context(section: str) -> str:
    # 'Malicious DLLs side-loaded by a legitimate program' is not a list of harmless files.
    if re.search(r"\bmalicious\b", re.sub(r"\bnon-malicious|\bnot (\w+ )?malicious", "", section, flags=re.I), re.I):
        return "indicator"
    return next((name for name, pattern in _CONTEXTS if pattern.search(section)), "prose")


def canonical_url(url: str) -> str:
    url = url.partition("](")[0].rstrip(".,;:!?'\"")  # '](' ends a Markdown link's text
    while url.endswith((")", "]")) and url.count(url[-1]) > url.count({")": "(", "]": "["}[url[-1]]):
        url = url[:-1].rstrip(".,;:!?'\"")
    if "://" not in url:
        host, slash, rest = url.partition("/")
        return host.lower() + slash + rest
    scheme, _, rest = url.partition("://")
    end = min((i for c in "/?#" if (i := rest.find(c)) >= 0), default=len(rest))
    return f"{scheme.lower()}://{rest[:end].lower()}{rest[end:]}"


def url_host(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else f"//{url}").hostname or "").rstrip(".")
    except ValueError:
        return ""


def _file_near(lines: list[str], i: int) -> str | None:
    """The file a hash belongs to: named on its line, or in the lines of its entry."""
    if match := _FILE.search(lines[i]):
        return match[0]
    for line in lines[i + 1 : i + 7]:
        if not line.strip() or _HEX.search(line):
            break
        if _FILE_LINE.search(line) and (match := _FILE.search(line)):
            return match[0]
    return None


def scan_line(line: str) -> list[tuple[str, str]]:
    """[(type, canonical value)] found in one refanged line. Matched text is
    blanked so that a URL's host or a hash in a URL is not reported twice."""
    found: list[tuple[str, str]] = []

    def take(pattern: re.Pattern, handle) -> None:
        nonlocal line
        for match in list(pattern.finditer(line)):
            if (item := handle(match)) is not None:
                found.append(item)
                line = line[: match.start()] + " " * len(match[0]) + line[match.end() :]

    def ipv4(m: re.Match):
        if _VERSION.search(line[: m.start()]):
            return ("version", m[0])
        return ("cidr", m[0]) if m[2] else ("ipv4", m[1])

    def ipv6(m: re.Match):
        try:
            return ("ipv6", str(ip_address(m[1]))) if m[1].strip(":") else None
        except ValueError:
            return None

    def hash_(m: re.Match):
        label = _HASH_LABEL.search(line)
        kind = HASHES.get(len(m[0])) or (label and label[1].lower().replace("-", ""))
        return (kind, m[0].lower()) if kind else None

    def domain(m: re.Match):
        host = m[1].lower().rstrip(".")
        return ("domain", host) if split_domain(host)[0] else None

    take(_URL, lambda m: ("url", canonical_url(m[0])))
    take(_EMAIL, lambda m: ("email", m[0].lower()) if split_domain(m[1])[0] else None)
    take(_BARE_URL, lambda m: ("url", canonical_url(m[0])) if split_domain(m[1])[0] or parse_ip(m[1]) else None)
    take(_IPV4, ipv4)
    take(_IPV6, ipv6)
    take(_HEX, hash_)
    take(_DOMAIN, domain)
    return [f for f in found if f[0] != "version"]


def extract(report: Report) -> list[Indicator]:
    found: dict[tuple[str, str], Indicator] = {}
    section, context = "", "prose"
    for i, raw in enumerate(report.lines):
        if (heading := _heading(raw)) is not None:
            section, context = heading, _context(heading)
        for type_, value in scan_line(refang(raw)):
            indicator = found.setdefault((type_, value), Indicator(type_, value))
            indicator.occurrences.append(
                Occurrence(
                    line=report.first_line + i,
                    text=raw.strip(),
                    section=section,
                    context=context,
                    defanged=value.lower() not in raw.lower(),
                )
            )
            if type_ in HASHES.values() and not indicator.file_name:
                indicator.file_name = _file_near(report.lines, i)
    return list(found.values())


def parse_ip(value: str):
    """The parsed address or network, or None if malformed."""
    try:
        return ip_network(value) if "/" in value else ip_address(value)
    except ValueError:
        return None
