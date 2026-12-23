# /// script
# requires-python = ">=3.11"
# ///
"""Write docs/rules.md and docs/hunts.md, the catalogues of rules and hunts, the README's
summaries of them, and docs/coverage.md and docs/attack-navigator.json, their ATT&CK coverage
beside coverage/plan.yaml (scripts/attack_coverage.py).

Each file's YAML is read as JSON through `ldo yaml show --json`, so this needs nothing beyond
the standard library. The summaries go between the README's BEGIN_RULES and END_RULES markers,
and BEGIN_HUNTS and END_HUNTS, as terraform-docs fills a module's README. With --check, nothing
is written: it fails if any is out of step, or if a hunt's tables are not those its query reads.
Either way it fails on a technique ATT&CK does not have or a plan that is out of step with the
files, and warns of each rule past its metadata's review_by date.
"""

import argparse
import json
import re
import shlex
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import attack_coverage
from attack_coverage import link

ROOT = Path(__file__).resolve().parent.parent
CATALOGUE = ROOT / "docs" / "rules.md"
HUNTS = ROOT / "docs" / "hunts.md"
README = ROOT / "README.md"
BEGIN, END = "<!-- BEGIN_RULES -->", "<!-- END_RULES -->"
BEGIN_HUNTS, END_HUNTS = "<!-- BEGIN_HUNTS -->", "<!-- END_HUNTS -->"
# Defender's advanced hunting tables are named ...Events or ...Info; no column is.
TABLE = re.compile(r"\b[A-Z][A-Za-z]*(?:Events|Info)\b")
TACTICS = [
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
    "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement",
    "Collection", "CommandAndControl", "Exfiltration", "Impact",
]  # fmt: skip
SEVERITIES = ["high", "medium", "low", "informational"]
SCHEDULES = {"PT0S": "continuous", "PT1H": "hourly", "PT3H": "3 hours", "PT12H": "12 hours"}
SCHEDULES |= {"PT24H": "daily", "P1D": "daily"}


def read(ldo: list[str], path: Path) -> dict:
    """One YAML file as JSON, read by ldo."""
    shown = subprocess.run(
        [*ldo, "yaml", "show", str(path), "--json", "--compact"],
        capture_output=True,
        text=True,
        check=False,
    )
    if shown.returncode != 0:
        sys.exit(f"{path}: {shown.stderr.strip()}")
    return json.loads(shown.stdout)


def words(tactic: str) -> str:
    """A tactic as ATT&CK writes it: DefenseEvasion is Defense Evasion."""
    spaced = "".join(f" {c}" if c.isupper() else c for c in tactic).strip()
    return spaced.replace(" And ", " and ")


def techniques(mitre: list[dict]) -> list[str]:
    """Each technique a rule or hunt maps to, its sub-techniques where it names them."""
    found: list[str] = []
    for mapping in mitre:
        for item in mapping.get("techniques", []):
            if isinstance(item, str):
                found.append(item.upper())
            else:
                found += [s.upper() for s in item.get("sub_techniques", [])] or [
                    item["technique"].upper()
                ]
    return sorted(set(found))


def row(ldo: list[str], path: Path) -> dict:
    """What the catalogue says of one rule."""
    rule = read(ldo, path)
    relative = path.relative_to(ROOT)
    tests = ROOT / "tests" / relative.relative_to("rules")
    cases = read(ldo, tests).get("cases", []) if tests.exists() else []
    return {
        "id": path.stem,
        "file": relative.as_posix(),
        "category": relative.parts[1],
        "name": rule["display_name"],
        "severity": str(rule["alert"]["severity"]).lower(),
        "schedule": SCHEDULES.get(str(rule["frequency"]).upper(), rule["frequency"]),
        "tactics": [m["tactic"] for m in rule["alert"].get("mitre", [])],
        "techniques": techniques(rule["alert"].get("mitre", [])),
        "mapped": [(m["tactic"], techniques([m])) for m in rule["alert"].get("mitre", [])],
        "cases": len(cases),
        "review_by": str((rule.get("metadata") or {}).get("review_by", ""))[:10],
    }


def overdue(rows: list[dict]) -> list[str]:
    """Each rule whose metadata's review_by date has passed, as a warning."""
    today = datetime.now(UTC).date().isoformat()
    return [
        f"warning: {r['file']}: its review was due by {r['review_by']}: look at it again, "
        "then move review_by on"
        for r in rows
        if r["review_by"] and r["review_by"] < today
    ]


def hunt_row(ldo: list[str], path: Path) -> dict:
    """What the catalogue says of one hunt."""
    hunt = read(ldo, path)
    relative = path.relative_to(ROOT)
    tests = ROOT / "tests" / relative
    cases = read(ldo, tests).get("cases", []) if tests.exists() else []
    return {
        "id": path.stem,
        "file": relative.as_posix(),
        "category": relative.parts[1],
        "name": hunt["title"],
        "question": " ".join(str(hunt["question"]).split()),
        "tables": hunt["tables"],
        "read": sorted(set(TABLE.findall(hunt["query"]))),
        "tactics": [m["tactic"] for m in hunt["mitre"]],
        "techniques": techniques(hunt["mitre"]),
        "mapped": [(m["tactic"], techniques([m])) for m in hunt["mitre"]],
        "cases": len(cases),
    }


def hunt_table(rows: list[dict]) -> list[str]:
    """One category's hunts as a markdown table."""
    lines = [
        "| Hunt | The question it answers | Reads | ATT&CK | Tests |",
        "| ---- | ----------------------- | ----- | ------ | ----- |",
    ]
    for r in sorted(rows, key=lambda r: r["id"]):
        mapped = ", ".join(link(t) for t in r["techniques"])
        lines.append(
            f"| [{r['name']}](../{r['file']}) | {r['question']} | {', '.join(r['tables'])} "
            f"| {mapped} | [{r['cases']}](../tests/{r['file']}) |"
        )
    return lines


def render_hunts(rows: list[dict]) -> str:
    """The whole catalogue of hunts."""
    cases = sum(r["cases"] for r in rows)
    lines = [
        "# The hunts",
        "",
        (
            "Written by `just catalogue` from the hunts and their tests: do not edit it by hand. "
            f"{len(rows)} hunts, tested by {cases} cases. Run one in the tenant with "
            "`just hunt hunts/<category>/<name>.yaml`; [Hunting](hunting.md) says how to read "
            "its rows."
        ),
        "",
    ]
    for category in sorted({r["category"] for r in rows}):
        mine = [r for r in rows if r["category"] == category]
        lines += [f"## {category}", "", *hunt_table(mine), ""]
    lines += ["## ATT&CK coverage", "", *coverage(rows, "Hunts"), ""]
    return "\n".join(lines)


def hunt_summary(rows: list[dict]) -> list[str]:
    """The README's account of the hunts."""
    covered = sum(1 for tactic in TACTICS if any(tactic in r["tactics"] for r in rows))
    cases = sum(r["cases"] for r in rows)
    lines = [
        (
            f"{len(rows)} hunts, tested by {cases} cases, covering {covered} of the "
            f"{len(TACTICS)} ATT&CK tactics:"
        ),
        "",
        "| Category | Hunts | Tests |",
        "| -------- | ----- | ----- |",
    ]
    for category in sorted({r["category"] for r in rows}):
        mine = [r for r in rows if r["category"] == category]
        lines.append(
            f"| [{category}](docs/hunts.md#{category}) | {len(mine)} "
            f"| {sum(r['cases'] for r in mine)} |"
        )
    return lines


def mismatched_tables(rows: list[dict]) -> list[str]:
    """Each hunt whose tables are not the ones its query reads."""
    return [
        f"{r['file']}: tables says {', '.join(r['tables'])}, but the query reads "
        f"{', '.join(r['read'])}"
        for r in rows
        if sorted(r["tables"]) != r["read"]
    ]


def table(rows: list[dict]) -> list[str]:
    """One category's rules as a markdown table, the most severe first."""
    lines = [
        "| Rule | Severity | Runs | ATT&CK | Tests |",
        "| ---- | -------- | ---- | ------ | ----- |",
    ]
    for r in sorted(rows, key=lambda r: (SEVERITIES.index(r["severity"]), r["id"])):
        mapped = ", ".join(link(t) for t in r["techniques"])
        lines.append(
            f"| [{r['name']}](../{r['file']}) | {r['severity']} | {r['schedule']} | {mapped} "
            f"| [{r['cases']}](../tests/{r['file'].removeprefix('rules/')}) |"
        )
    return lines


def coverage(rows: list[dict], heading: str = "Rules") -> list[str]:
    """How many rules (or hunts) cover each tactic, in ATT&CK's order."""
    lines = [f"| Tactic | {heading} |", f"| ------ | {'-' * len(heading)} |"]
    for tactic in TACTICS:
        covering = sorted(r["id"] for r in rows if tactic in r["tactics"])
        named = ", ".join(covering) if covering else "none yet"
        lines.append(f"| {words(tactic)} | {len(covering)}: {named} |")
    return lines


def render(rows: list[dict]) -> str:
    """The whole catalogue."""
    cases = sum(r["cases"] for r in rows)
    lines = [
        "# The rules",
        "",
        (
            "Written by `just catalogue` from the rules and their tests: do not edit it by hand. "
            f"{len(rows)} rules, tested by {cases} cases."
        ),
        "",
    ]
    for category in sorted({r["category"] for r in rows}):
        lines += [f"## {category}", "", *table([r for r in rows if r["category"] == category]), ""]
    lines += [
        "## ATT&CK coverage",
        "",
        "Defender takes only a rule's first tactic today; this counts every tactic it maps.",
        "",
        *coverage(rows),
        "",
    ]
    return "\n".join(lines)


def summary(rows: list[dict]) -> list[str]:
    """The README's account of the rules: how many, how severe, and how much of ATT&CK."""
    covered = sum(1 for tactic in TACTICS if any(tactic in r["tactics"] for r in rows))
    cases = sum(r["cases"] for r in rows)
    lines = [
        (
            f"{len(rows)} rules, tested by {cases} cases, covering {covered} of the "
            f"{len(TACTICS)} ATT&CK tactics:"
        ),
        "",
        "| Category | Rules | Continuous (NRT) | High | Medium | Low | Tests |",
        "| -------- | ----- | ---------------- | ---- | ------ | --- | ----- |",
    ]
    for category in sorted({r["category"] for r in rows}):
        mine = [r for r in rows if r["category"] == category]
        counts = [sum(1 for r in mine if r["severity"] == s) for s in SEVERITIES[:3]]
        continuous = sum(1 for r in mine if r["schedule"] == "continuous")
        lines.append(
            f"| [{category}](docs/rules.md#{category}) | {len(mine)} | {continuous} | "
            + " | ".join(str(c) for c in counts)
            + f" | {sum(r['cases'] for r in mine)} |"
        )
    return lines


def between(text: str, begin: str, end: str, lines: list[str]) -> str:
    """``text`` with what is between its ``begin`` and ``end`` markers replaced by ``lines``."""
    if text.count(begin) != 1 or text.count(end) != 1:
        sys.exit(f"README.md needs one {begin} and one {end}, around a summary")
    before, rest = text.split(begin)
    after = rest.split(end)[1]
    return "\n".join([before + begin, *lines, end + after])


def readme(rows: list[dict], hunts: list[dict]) -> str:
    """The README, its summaries of the rules and hunts brought up to date."""
    text = README.read_text(encoding="utf-8")
    text = between(text, BEGIN, END, summary(rows))
    return between(text, BEGIN_HUNTS, END_HUNTS, hunt_summary(hunts))


def main() -> None:
    """Write the catalogue, or check it is in step."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ldo", required=True, help="the command that runs ldo")
    parser.add_argument("--check", action="store_true", help="fail if it is out of step")
    given = parser.parse_args()
    ldo = shlex.split(given.ldo)
    rules = sorted((ROOT / "rules").rglob("*.y*ml"))
    rows = [row(ldo, path) for path in rules]
    hunts = [hunt_row(ldo, path) for path in sorted((ROOT / "hunts").rglob("*.y*ml"))]
    plan, known = read(ldo, attack_coverage.PLAN), attack_coverage.attack()
    wrong = attack_coverage.problems(plan, rows, hunts, known)
    if wrong:
        sys.exit("\n".join(wrong))
    for warning in overdue(rows):
        print(warning, file=sys.stderr)
    written = {CATALOGUE: render(rows), HUNTS: render_hunts(hunts), README: readme(rows, hunts)}
    written |= attack_coverage.written(plan, rows, hunts, known)
    if given.check:
        mismatched = mismatched_tables(hunts)
        if mismatched:
            sys.exit("\n".join(mismatched))
        for path, text in written.items():
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                name = path.relative_to(ROOT).as_posix()
                sys.exit(f"{name} is out of step with the rules and hunts: run `just catalogue`")
        print("The catalogues, the coverage and the README's summaries are in step.")
        return
    CATALOGUE.parent.mkdir(exist_ok=True)
    for path, text in written.items():
        path.write_text(text, encoding="utf-8", newline="\n")
    print(
        f"wrote docs/rules.md, docs/hunts.md, docs/coverage.md, docs/attack-navigator.json and "
        f"the README's summaries: {len(rules)} rules, {len(hunts)} hunts, "
        f"{len(plan['planned'])} planned"
    )


if __name__ == "__main__":
    main()
