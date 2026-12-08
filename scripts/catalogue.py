# /// script
# requires-python = ">=3.11"
# ///
"""Write docs/rules.md, the catalogue of rules, and the README's summary of it.

Each rule's YAML is read as JSON through `ldo yaml show --json`, so this needs nothing beyond
the standard library. The summary goes between the README's BEGIN_RULES and END_RULES markers,
as terraform-docs fills a module's README. With --check, nothing is written: it fails if either
is out of step.
"""

import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATALOGUE = ROOT / "docs" / "rules.md"
README = ROOT / "README.md"
BEGIN, END = "<!-- BEGIN_RULES -->", "<!-- END_RULES -->"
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


def techniques(rule: dict) -> list[str]:
    """Each technique a rule maps to, its sub-techniques where it names them."""
    found: list[str] = []
    for mapping in rule["alert"].get("mitre", []):
        for item in mapping.get("techniques", []):
            if isinstance(item, str):
                found.append(item.upper())
            else:
                found += [s.upper() for s in item.get("sub_techniques", [])] or [
                    item["technique"].upper()
                ]
    return sorted(set(found))


def link(technique: str) -> str:
    """A technique as a link to its page on attack.mitre.org."""
    return f"[{technique}](https://attack.mitre.org/techniques/{technique.replace('.', '/')}/)"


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
        "techniques": techniques(rule),
        "cases": len(cases),
    }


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


def coverage(rows: list[dict]) -> list[str]:
    """How many rules cover each tactic, in ATT&CK's order."""
    lines = ["| Tactic | Rules |", "| ------ | ----- |"]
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


def readme(rows: list[dict]) -> str:
    """The README, its summary of the rules brought up to date."""
    text = README.read_text(encoding="utf-8")
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        sys.exit(f"README.md needs one {BEGIN} and one {END}, around the rules' summary")
    before, rest = text.split(BEGIN)
    after = rest.split(END)[1]
    return "\n".join([before + BEGIN, *summary(rows), END + after])


def main() -> None:
    """Write the catalogue, or check it is in step."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ldo", required=True, help="the command that runs ldo")
    parser.add_argument("--check", action="store_true", help="fail if it is out of step")
    given = parser.parse_args()
    ldo = shlex.split(given.ldo)
    rules = sorted((ROOT / "rules").rglob("*.y*ml"))
    rows = [row(ldo, path) for path in rules]
    written = {CATALOGUE: render(rows), README: readme(rows)}
    if given.check:
        for path, text in written.items():
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                name = path.relative_to(ROOT).as_posix()
                sys.exit(f"{name} is out of step with the rules: run `just catalogue`")
        print("docs/rules.md and the README's summary are in step with the rules.")
        return
    CATALOGUE.parent.mkdir(exist_ok=True)
    for path, text in written.items():
        path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote docs/rules.md and the README's summary: {len(rules)} rules")


if __name__ == "__main__":
    main()
