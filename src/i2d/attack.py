"""ATT&CK claims, checked against an index built from MITRE's published STIX.

ATT&CK changes under your feet (v20 replaced the Defense Evasion tactic), so tags
written from memory go stale. ``i2d attack build`` refreshes the index.
"""

from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path

from .models import Finding, Status

INDEX = Path(__file__).parent / "data" / "attack.json"
TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def _attack_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def build_index(stix_path: Path) -> dict:
    objects = json.loads(Path(stix_path).read_text(encoding="utf-8"))["objects"]
    by_stix_id = {o["id"]: o for o in objects}
    replaced_by = {
        o["source_ref"]: _attack_id(by_stix_id[o["target_ref"]])
        for o in objects
        if o["type"] == "relationship" and o["relationship_type"] == "revoked-by"
    }
    index = {"version": None, "tactics": [], "techniques": {}, "others": {}}
    for o in objects:
        kind, attack_id = o["type"], _attack_id(o)
        if kind == "x-mitre-collection":
            index["version"] = o["x_mitre_version"]
        elif kind == "x-mitre-tactic" and not o.get("x_mitre_deprecated") and not o.get("revoked"):
            index["tactics"].append(o["x_mitre_shortname"])
        elif kind == "attack-pattern" and attack_id:
            entry = {
                "name": o["name"],
                "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
            }
            if o.get("revoked"):
                entry["revoked_by"] = replaced_by.get(o["id"])
            elif o.get("x_mitre_deprecated"):
                entry["deprecated"] = True
            # A revoked object can share an ID with nothing else, but never let it win.
            if attack_id not in index["techniques"] or "revoked_by" not in entry:
                index["techniques"][attack_id] = entry
        elif kind in ("intrusion-set", "malware", "tool", "campaign") and attack_id:
            if not o.get("revoked") and not o.get("x_mitre_deprecated"):
                index["others"][attack_id] = o["name"]
    index["tactics"].sort()
    return index


@cache
def load() -> dict:
    return json.loads(INDEX.read_text(encoding="utf-8"))


def check_technique(technique_id: str, name: str | None = None) -> Finding:
    entry = load()["techniques"].get(technique_id)
    check = f"attack:{technique_id}"
    if entry is None:
        return Finding(check, Status.FAIL, f"does not exist in ATT&CK v{load()['version']}")
    if "revoked_by" in entry:
        return Finding(check, Status.FAIL, f"revoked, replaced by {entry['revoked_by']}")
    if entry.get("deprecated"):
        return Finding(check, Status.FAIL, "deprecated")
    if name and name.casefold() != entry["name"].casefold():
        return Finding(check, Status.FAIL, f"is '{entry['name']}', not '{name}'")
    return Finding(check, Status.PASS, entry["name"])


def check_tags(tags: list[str]) -> list[Finding]:
    """Check a rule's attack.* tags: they exist, are current, and fit together."""
    index, out = load(), []
    techniques, tactics = [], []
    for tag in tags:
        if not tag.startswith("attack."):
            continue
        value = tag.removeprefix("attack.")
        if re.fullmatch(r"t\d{4}(\.\d{3})?", value):
            finding = check_technique(value.upper())
            out.append(finding)
            if finding.status is Status.PASS:
                techniques.append(value.upper())
        elif re.fullmatch(r"[gsc]\d{4}", value):
            known = value.upper() in index["others"]
            out.append(
                Finding(tag, Status.PASS if known else Status.FAIL,
                        index["others"].get(value.upper(), "no such group, software or campaign"))
            )  # fmt: skip
        elif value in index["tactics"]:
            tactics.append(value)
        else:
            valid = ", ".join(index["tactics"])
            out.append(Finding(tag, Status.FAIL, f"not a tactic in ATT&CK v{index['version']} ({valid})"))
    if not techniques:
        out.append(Finding("attack", Status.FAIL, "no valid technique tag"))
    supported = {t for x in techniques for t in index["techniques"][x]["tactics"]}
    for tactic in tactics:
        if techniques and tactic not in supported:
            out.append(
                Finding(f"attack.{tactic}", Status.FAIL,
                        f"not a tactic of {', '.join(techniques)} (those are {', '.join(sorted(supported))})")
            )  # fmt: skip
    return out
