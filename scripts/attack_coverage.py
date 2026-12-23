"""docs/coverage.md and docs/attack-navigator.json: what the rules and hunts cover of ATT&CK, and
what coverage/plan.yaml means to add, slice by slice. Used by catalogue.py, which reads the files.

Techniques are checked against coverage/attack-enterprise.json, which scripts/attack.py writes
from the ATT&CK version named there. A planned detection must name techniques ATT&CK still has; a
rule may keep one ATT&CK has revoked, since its techniques go to Defender, which may not take the
new ones yet. Each technique must sit under a tactic ATT&CK gives it, or Defender refuses the
rule. The map draws each revoked technique as what replaced it, and the page lists them.
"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAN = ROOT / "coverage" / "plan.yaml"
ATTACK = ROOT / "coverage" / "attack-enterprise.json"
PAGE = ROOT / "docs" / "coverage.md"
LAYER = ROOT / "docs" / "attack-navigator.json"
NAVIGATOR = "https://mitre-attack.github.io/attack-navigator/"
# The ATT&CK Navigator release and layer format the map is written for.
NAVIGATOR_VERSION, LAYER_FORMAT = "5.3.2", "4.5"
# How the map colours a technique: covered by a rule, by hunts alone, or only planned.
COLOURS = {"rule": "#66bb6a", "hunt": "#64b5f6", "planned": "#ffb74d"}
LEGEND = {
    "rule": "A rule detects it",
    "hunt": "Only a hunt looks for it",
    "planned": "Planned: coverage/plan.yaml",
}
PRIORITIES = ["high", "medium", "low"]


def attack() -> dict:
    """What coverage/attack-enterprise.json says of ATT&CK."""
    return json.loads(ATTACK.read_text(encoding="utf-8"))


def tactic_name(shortname: str) -> str:
    """A tactic as ATT&CK titles it: command-and-control is Command and Control."""
    words = [w if w == "and" else w.capitalize() for w in shortname.split("-")]
    return " ".join(words)


def current(technique: str, known: dict) -> str:
    """The technique ATT&CK has now in place of ``technique``: itself, unless revoked."""
    seen, table = {technique}, known["techniques"]
    while table.get(technique, {}).get("revoked_by"):
        technique = table[technique]["revoked_by"]
        if technique in seen:
            break
        seen.add(technique)
    return technique


def _technique_problems(where: str, techniques: list[str], known: dict, planned: bool) -> list[str]:
    """What is wrong with the techniques one rule, hunt or planned detection names."""
    found = []
    for technique in techniques:
        entry = known["techniques"].get(technique)
        if entry is None:
            found.append(f"{where}: {technique} is not an ATT&CK technique")
        elif entry.get("deprecated"):
            found.append(f"{where}: ATT&CK has deprecated {technique}, {entry['name']}")
        elif planned and "revoked_by" in entry:
            found.append(
                f"{where}: ATT&CK has revoked {technique}, {entry['name']}: write "
                f"{current(technique, known)}"
            )
    return found


def _tactic_problems(where: str, mapped: list[tuple[str, list[str]]], known: dict) -> list[str]:
    """Each technique under a tactic ATT&CK does not give it, for which Defender refuses a rule.

    A tactic ATT&CK no longer has is left alone: it split Defense Evasion in two, and Defender
    still takes the old one.
    """
    found = []
    for tactic, techniques in mapped:
        shortname = re.sub(r"(?<!^)(?=[A-Z])", "-", tactic).lower()
        if shortname not in known["tactics"]:
            continue
        for technique in techniques:
            entry = known["techniques"].get(technique, {})
            if "tactics" in entry and shortname not in entry["tactics"]:
                right = " or ".join(tactic_name(t) for t in entry["tactics"])
                found.append(
                    f"{where}: {technique}, {entry['name']}, is not under {tactic_name(shortname)} "
                    f"in ATT&CK, so Defender refuses it there: give it an entry of its own under "
                    f"{right}"
                )
    return found


def _plan_problems(plan: dict, written: dict[str, str], known: dict) -> list[str]:
    """What is wrong with coverage/plan.yaml, beyond what its schema checks."""
    found, names = [], set()
    for entry in plan["planned"]:
        where = f"coverage/plan.yaml: {entry['name']}"
        if entry["name"] in names:
            found.append(f"{where} is planned twice")
        names.add(entry["name"])
        if entry["name"] in written:
            found.append(f"{where} is written, {written[entry['name']]}: delete it from the plan")
        if str(entry["slice"]) not in plan["slices"]:
            found.append(f"{where}: slice {entry['slice']} is not one of slices")
        found += _technique_problems(where, entry["techniques"], known, planned=True)
    return found


def problems(plan: dict, rows: list[dict], hunts: list[dict], known: dict) -> list[str]:
    """Each thing to put right before the coverage can be drawn."""
    written = {r["id"]: r["file"] for r in [*rows, *hunts]}
    found = _plan_problems(plan, written, known)
    for r in [*rows, *hunts]:
        found += _technique_problems(r["file"], r["techniques"], known, planned=False)
        found += _tactic_problems(r["file"], r["mapped"], known)
    return found


def revoked(rows: list[dict], known: dict) -> list[tuple[str, str, str]]:
    """Each (file, technique, what replaced it) where a rule or hunt names a revoked technique."""
    found = []
    for r in rows:
        for technique in r["techniques"]:
            if "revoked_by" in known["techniques"].get(technique, {}):
                found.append((r["file"], technique, current(technique, known)))
    return found


def covered(plan: dict, rows: list[dict], hunts: list[dict], known: dict) -> dict[str, dict]:
    """Each technique, as ATT&CK has it now, and the rules, hunts and planned detections on it."""
    found: dict[str, dict] = {}

    def add(technique: str, kind: str, name: str) -> None:
        entry = found.setdefault(current(technique, known), {"rule": [], "hunt": [], "planned": []})
        if name not in entry[kind]:
            entry[kind].append(name)

    for kind, written in (("rule", rows), ("hunt", hunts)):
        for r in written:
            for technique in r["techniques"]:
                add(technique, kind, r["id"])
    for entry in plan["planned"]:
        for technique in entry["techniques"]:
            add(technique, "planned", f"{entry['name']} (slice {entry['slice']})")
    return dict(sorted(found.items()))


def state(entry: dict) -> str:
    """How far a technique is covered: by a rule, by hunts alone, or only planned."""
    return "rule" if entry["rule"] else "hunt" if entry["hunt"] else "planned"


def _comment(entry: dict) -> str:
    """What the map says of one technique when it is pointed at."""
    parts = []
    for kind, heading in (("rule", "Rules"), ("hunt", "Hunts"), ("planned", "Planned")):
        if entry[kind]:
            parts.append(f"{heading}: {', '.join(sorted(entry[kind]))}.")
    return " ".join(parts)


def layer(techniques: dict[str, dict], known: dict) -> dict:
    """An ATT&CK Navigator layer drawing ``techniques``."""
    return {
        "name": "xdr-detections",
        "versions": {
            "attack": known["attack"].split(".")[0],
            "navigator": NAVIGATOR_VERSION,
            "layer": LAYER_FORMAT,
        },
        "domain": "enterprise-attack",
        "description": (
            "What this repository's rules and hunts detect of Enterprise ATT&CK, and what "
            "coverage/plan.yaml plans. Written by just catalogue: do not edit it by hand."
        ),
        "sorting": 0,
        "layout": {
            "layout": "side",
            "showID": True,
            "showName": True,
            "expandedSubtechniques": "annotated",
        },
        "hideDisabled": False,
        "techniques": [
            {
                "techniqueID": technique,
                "color": COLOURS[state(entry)],
                "comment": _comment(entry),
                "enabled": True,
            }
            for technique, entry in techniques.items()
        ],
        "legendItems": [{"label": LEGEND[k], "color": COLOURS[k]} for k in COLOURS],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "metadata": [{"name": "ATT&CK", "value": f"Enterprise {known['attack']}"}],
    }


def _tactic_table(techniques: dict[str, dict], known: dict) -> list[str]:
    """How many techniques of each tactic a rule, hunts alone, or only the plan covers."""
    lines = [
        "| Tactic | By a rule | By hunts alone | Only planned |",
        "| ------ | --------- | -------------- | ------------ |",
    ]
    for tactic in known["tactics"]:
        counts = dict.fromkeys(COLOURS, 0)
        for technique, entry in techniques.items():
            if tactic in known["techniques"].get(technique, {}).get("tactics", []):
                counts[state(entry)] += 1
        lines.append(
            f"| {tactic_name(tactic)} | {counts['rule']} | {counts['hunt']} | {counts['planned']} |"
        )
    return lines


def _slice_table(plan: dict) -> list[str]:
    """Each slice, and how many rules and hunts it plans."""
    lines = [
        "| Slice | What it covers | Rules | Hunts | High priority |",
        "| ----- | -------------- | ----- | ----- | ------------- |",
    ]
    for number, theme in sorted(plan["slices"].items(), key=lambda s: int(s[0])):
        mine = [p for p in plan["planned"] if str(p["slice"]) == number]
        rules = sum(1 for p in mine if p["kind"] == "rule")
        high = sum(1 for p in mine if p["priority"] == "high")
        lines.append(
            f"| [{number}](#slice-{number}) | {theme} | {rules} | {len(mine) - rules} | {high} |"
        )
    return lines


def link(technique: str) -> str:
    """A technique as a link to its page on attack.mitre.org."""
    return f"[{technique}](https://attack.mitre.org/techniques/{technique.replace('.', '/')}/)"


def _planned_table(entries: list[dict]) -> list[str]:
    """One slice's planned detections, the most wanted first."""
    lines = [
        "| Planned | Kind | Category | Reads | ATT&CK | Priority |",
        "| ------- | ---- | -------- | ----- | ------ | -------- |",
    ]
    for p in sorted(entries, key=lambda p: (PRIORITIES.index(p["priority"]), p["name"])):
        category = p["category"] + (f" ({p['platform']})" if p.get("platform") else "")
        lines.append(
            f"| {p['title']} (`{p['name']}`) | {p['kind']} | {category} "
            f"| {', '.join(p['tables'])} | {', '.join(link(t) for t in p['techniques'])} "
            f"| {p['priority']} |"
        )
    return lines


def _revoked_section(rows: list[dict], hunts: list[dict], known: dict) -> list[str]:
    """The rules and hunts that name a technique ATT&CK has revoked, if any do."""
    found = revoked([*rows, *hunts], known)
    if not found:
        return []
    lines = [
        "## Techniques ATT&CK has revoked",
        "",
        (
            f"These name a technique ATT&CK {known['attack']} has revoked; the map draws each as "
            "what replaced it. A rule's techniques go to Defender: change one when Defender "
            "takes the new technique, and a hunt's whenever you like."
        ),
        "",
        "| File | Names | ATT&CK now has |",
        "| ---- | ----- | -------------- |",
    ]
    for file, technique, now in found:
        name = known["techniques"][technique]["name"]
        lines.append(f"| [{file}](../{file}) | {technique} ({name}) | {link(now)} |")
    return [*lines, ""]


def page(plan: dict, rows: list[dict], hunts: list[dict], known: dict) -> str:
    """The whole of docs/coverage.md."""
    techniques = covered(plan, rows, hunts, known)
    built = sum(1 for entry in techniques.values() if state(entry) != "planned")
    lines = [
        "# ATT&CK coverage",
        "",
        (
            "Written by `just catalogue` from the rules, the hunts and `coverage/plan.yaml`: do "
            "not edit it by hand. Drawn against Enterprise ATT&CK "
            f"{known['attack']} (`coverage/attack-enterprise.json`, written by "
            "`just attack VERSION`)."
        ),
        "",
        (
            f"{len(rows)} rules and {len(hunts)} hunts cover {built} techniques. "
            f"{len(plan['planned'])} detections are planned in {len(plan['slices'])} slices, "
            f"which would cover {len(techniques)}. To see it on the matrix, open "
            f"[attack-navigator.json](attack-navigator.json) in the [ATT&CK Navigator]"
            f"({NAVIGATOR}): Open Existing Layer, then Upload from local."
        ),
        "",
        "## By tactic",
        "",
        "A technique under more than one tactic counts under each.",
        "",
        *_tactic_table(techniques, known),
        "",
        "## The slices",
        "",
        *_slice_table(plan),
        "",
    ]
    for number, theme in sorted(plan["slices"].items(), key=lambda s: int(s[0])):
        mine = [p for p in plan["planned"] if str(p["slice"]) == number]
        lines += [f"## Slice {number}", "", f"{theme}.", "", *_planned_table(mine), ""]
    lines += _revoked_section(rows, hunts, known)
    return "\n".join(lines).rstrip("\n") + "\n"


def written(plan: dict, rows: list[dict], hunts: list[dict], known: dict) -> dict[Path, str]:
    """Each file this writes, and its text."""
    techniques = covered(plan, rows, hunts, known)
    drawn = json.dumps(layer(techniques, known), indent=2) + "\n"
    return {PAGE: page(plan, rows, hunts, known), LAYER: drawn}
