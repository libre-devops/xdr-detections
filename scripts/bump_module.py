# /// script
# requires-python = ">=3.11"
# ///
"""Move every pin of the Terraform module to one version, or check that they agree.

The module's version is written in terraform/main.tf, in the docs, and in the line at the top of
each rule and exclusion that tells an editor which schema to check it against. An editor reads the
schema from GitHub and Terraform reads the module from the Registry, which can lag behind, so a
version is taken only once the Registry has it.
"""

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAIN = ROOT / "terraform" / "main.tf"
VERSIONS = (
    "https://registry.terraform.io/v1/modules/libre-devops/xdr-custom-detection-rules/msgraph/versions"
)
VERSION = r"\d+\.\d+\.\d+"
PINS = [
    re.compile(rf"(terraform-msgraph-xdr-custom-detection-rules/)({VERSION})(?=/schema/)"),
    re.compile(rf"(xdr-custom-detection-rules/msgraph[`)]*\s+)({VERSION})\b"),
    re.compile(
        rf'(source\s*=\s*"libre-devops/xdr-custom-detection-rules/msgraph"\s+version\s*=\s*")({VERSION})(?=")'
    ),
]


def pinned_files() -> list[Path]:
    """Every file that can hold a pin."""
    found = [MAIN, ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
    for folder in ("rules", "exclusions", "templates"):
        found += sorted((ROOT / folder).rglob("*.y*ml"))
    return found


def read(path: Path) -> str:
    """The file's text, with its line endings as they are."""
    with path.open(encoding="utf-8", newline="") as file:
        return file.read()


def pins(text: str) -> list[tuple[int, str]]:
    """Each pin in the text: its line, and its version."""
    return sorted(
        (text.count("\n", 0, m.start(2)) + 1, m.group(2)) for p in PINS for m in p.finditer(text)
    )


def deployed() -> str:
    """The version terraform/main.tf deploys with."""
    found = pins(read(MAIN))
    if len(found) != 1:
        sys.exit("terraform/main.tf does not pin the module to one version, such as 4.1.2")
    return found[0][1]


def published() -> list[str]:
    """The versions on the Terraform Registry, oldest first."""
    request = urllib.request.Request(VERSIONS, headers={"User-Agent": "xdr-detections-bump"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            listed = json.load(response)["modules"][0]["versions"]
    except (OSError, ValueError, KeyError, IndexError) as exc:
        sys.exit(f"could not read the module's versions from the Terraform Registry: {exc}")
    released = [v["version"] for v in listed if re.fullmatch(VERSION, v["version"])]
    return sorted(released, key=lambda v: [int(part) for part in v.split(".")])


def check() -> None:
    """Stop, naming each pin, unless they all match terraform/main.tf."""
    version = deployed()
    wrong = [
        f"{path.relative_to(ROOT).as_posix()}:{line}: {pin}"
        for path in pinned_files()
        for line, pin in pins(read(path))
        if pin != version
    ]
    if wrong:
        print("\n".join(wrong), file=sys.stderr)
        sys.exit(f"terraform/main.tf pins the module to {version}: run just bump {version}")
    print(f"Every pin of the module is {version}.")


def bump(version: str | None) -> None:
    """Write the version given, or the Registry's newest, into every pin."""
    versions = published()
    version = version or versions[-1]
    if version not in versions:
        sys.exit(f"the Terraform Registry does not have {version}; its newest is {versions[-1]}")
    changed = 0
    for path in pinned_files():
        old = read(path)
        new = old
        for pin in PINS:
            new = pin.sub(rf"\g<1>{version}", new)
        if new != old:
            path.write_text(new, encoding="utf-8", newline="")
            changed += 1
    print(f"The module is pinned to {version}: {changed} file(s) changed.")


def main() -> None:
    """Bump the pins, or check them."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version", nargs="?", help="such as 4.1.2; the Registry's newest if left out")
    parser.add_argument("--check", action="store_true", help="change nothing: only check they agree")
    given = parser.parse_args()
    if given.check:
        check()
    else:
        bump(given.version)


if __name__ == "__main__":
    main()
