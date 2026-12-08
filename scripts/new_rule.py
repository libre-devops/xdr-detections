# /// script
# requires-python = ">=3.11"
# ///
"""Start a new rule, or a hunt, and its test file from the templates.

A rule goes in rules/<category>/<name>.yaml and its tests in tests/<category>/<name>.yaml; with
--hunt, a hunt goes in hunts/<category>/<name>.yaml and its tests in tests/hunts/<category>/. The
file name is a rule's id in the tenant, and ldo finds tests by it, so a name must be unique across
every category, rules and hunts alike, and the category one of those
terraform/tests/rules.tftest.hcl allows.
"""

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
ALLOWED = re.compile(r"contains\(\[([^\]]*)\], rule\.category\)")


def categories() -> list[str]:
    """The categories the house rules allow, read from the Terraform test that enforces them."""
    found = ALLOWED.search((ROOT / "terraform" / "tests" / "rules.tftest.hcl").read_text())
    if not found:
        sys.exit("terraform/tests/rules.tftest.hcl no longer lists the categories")
    return re.findall(r'"([^"]+)"', found.group(1))


def check(category: str, name: str) -> None:
    """Refuse a category, or a name, that Terraform or the house rules would refuse."""
    allowed = categories()
    if category not in allowed:
        sys.exit(f"'{category}' is not a category: use one of {', '.join(allowed)}")
    if not NAME.fullmatch(name) or len(name) > 100:
        sys.exit(f"'{name}' is not a name: lower case words and hyphens, as in lsass-dump")
    for folder in ("rules", "hunts", "tests"):
        taken = sorted((ROOT / folder).rglob(f"{name}.y*ml"))
        if taken:
            sys.exit(f"{taken[0].relative_to(ROOT).as_posix()} is already there")


# What each kind starts from: (template, the folder it goes in) for the file and its tests,
# the title to replace, and what to do next.
KINDS = {
    "rule": (
        [("rule.yaml", "rules"), ("test.yaml", "tests")],
        "New rule",
        (
            "describe the attack in the test file's cases, run `just test --case NAME` and watch "
            "it fail, then change the query until it passes. docs/writing-a-rule.md has more."
        ),
    ),
    "hunt": (
        [("hunt.yaml", "hunts"), ("hunt-test.yaml", "tests/hunts")],
        "New hunt",
        (
            "describe what it must find in the test file's cases, and the lookalikes it must not, "
            "run `just test-hunts --case NAME` and watch it fail, then change the query until it "
            "passes. docs/hunting.md has more."
        ),
    ),
}


def main() -> None:
    """Write the rule or hunt and its tests, and say what to do next."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("category")
    parser.add_argument("name")
    parser.add_argument("--hunt", action="store_true", help="a hunt, not a rule")
    given = parser.parse_args()
    check(given.category, given.name)
    files, placeholder, after = KINDS["hunt" if given.hunt else "rule"]
    title = given.name.replace("-", " ").capitalize()
    for template, folder in files:
        text = (ROOT / "templates" / template).read_text(encoding="utf-8")
        target = ROOT / folder / given.category / f"{given.name}.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text.replace(placeholder, title), encoding="utf-8")
        print(f"wrote {target.relative_to(ROOT).as_posix()}")
    print(f"\nNext: {after}")


if __name__ == "__main__":
    main()
