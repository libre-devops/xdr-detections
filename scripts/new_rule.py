# /// script
# requires-python = ">=3.11"
# ///
"""Start a new rule and its test file from the templates.

The rule goes in rules/<category>/<name>.yaml and its tests in tests/<category>/<name>.yaml. The
file name is the rule's id in the tenant, so it must be unique across every category, and the
category one of those terraform/tests/rules.tftest.hcl allows.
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
        sys.exit(f"'{name}' is not a rule name: lower case words and hyphens, as in lsass-dump")
    for folder in ("rules", "tests"):
        taken = sorted((ROOT / folder).rglob(f"{name}.y*ml"))
        if taken:
            sys.exit(f"{taken[0].relative_to(ROOT).as_posix()} is already there")


def main() -> None:
    """Write the rule and its tests, and say what to do next."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("category")
    parser.add_argument("name")
    given = parser.parse_args()
    check(given.category, given.name)
    title = given.name.replace("-", " ").capitalize()
    for folder in ("rules", "tests"):
        text = (ROOT / "templates" / f"{folder[:-1]}.yaml").read_text(encoding="utf-8")
        target = ROOT / folder / given.category / f"{given.name}.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text.replace("New rule", title), encoding="utf-8")
        print(f"wrote {target.relative_to(ROOT).as_posix()}")
    print(
        "\nNext: describe the attack in the test file's cases, run `just test --case NAME` and "
        "watch it fail, then change the query until it passes. docs/writing-a-rule.md has more."
    )


if __name__ == "__main__":
    main()
