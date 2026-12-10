# /// script
# requires-python = ">=3.11"
# ///
"""Write coverage/attack-enterprise.json, what the coverage check needs of Enterprise ATT&CK.

MITRE publishes each version of Enterprise ATT&CK as a STIX bundle of some 50 MB. This keeps of it
each technique's name and tactics, what replaced each revoked technique, and the tactics in the
matrix's order, in a file small enough to commit, so the check runs offline and the version it
checks against changes only when someone runs `just attack VERSION` and commits the result.
"""

import argparse
import json
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "coverage" / "attack-enterprise.json"
BUNDLE = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack-{version}.json"
)


def external_id(stix: dict) -> str | None:
    """An object's ATT&CK id, such as T1003.001 or TA0006."""
    for reference in stix.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            return reference.get("external_id")
    return None


def tactic_order(objects: list[dict]) -> list[str]:
    """The matrix's tactics, by short name, in the order the matrix shows them."""
    by_ref = {o["id"]: o for o in objects if o["type"] == "x-mitre-tactic"}
    for matrix in objects:
        if matrix["type"] == "x-mitre-matrix" and not matrix.get("revoked"):
            return [by_ref[ref]["x_mitre_shortname"] for ref in matrix["tactic_refs"]]
    sys.exit("the bundle has no matrix")


def replacements(objects: list[dict]) -> dict[str, str]:
    """Each revoked technique's STIX id, and the STIX id of what replaced it."""
    return {
        o["source_ref"]: o["target_ref"]
        for o in objects
        if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by"
    }


def techniques(objects: list[dict]) -> dict[str, dict]:
    """Each technique by its id: its name and tactics, or what replaced it, or that it went."""
    ids = {o["id"]: external_id(o) for o in objects if o["type"] == "attack-pattern"}
    replaced = replacements(objects)
    found: dict[str, dict] = {}
    for stix in objects:
        technique = ids.get(stix["id"])
        if stix["type"] != "attack-pattern" or technique is None:
            continue
        entry: dict = {"name": stix["name"]}
        if stix.get("revoked"):
            entry["revoked_by"] = ids.get(replaced.get(stix["id"], ""))
        elif stix.get("x_mitre_deprecated"):
            entry["deprecated"] = True
        else:
            entry["tactics"] = [p["phase_name"] for p in stix.get("kill_chain_phases", [])]
        found[technique] = entry
    return dict(sorted(found.items()))


def written(version: str, url: str, objects: list[dict]) -> str:
    """The file's text: one technique to a line, so a new version reads as a short diff."""
    head = {
        "attack": version,
        "source": url,
        "written_by": "just attack " + version,
        "tactics": tactic_order(objects),
    }
    lines = ["{"]
    lines += [f"  {json.dumps(key)}: {json.dumps(value)}," for key, value in head.items()]
    lines.append('  "techniques": {')
    entries = techniques(objects)
    for number, (technique, entry) in enumerate(entries.items(), 1):
        comma = "," if number < len(entries) else ""
        lines.append(f"    {json.dumps(technique)}: {json.dumps(entry)}{comma}")
    lines += ["  }", "}"]
    return "\n".join(lines) + "\n"


def download(url: str, folder: Path) -> list[dict]:
    """The bundle's objects, downloaded into ``folder``."""
    request = urllib.request.Request(url, headers={"User-Agent": "xdr-detections-attack"})
    path = folder / "bundle.json"
    with urllib.request.urlopen(request, timeout=120) as response:
        path.write_bytes(response.read())
    bundle = json.loads(path.read_text(encoding="utf-8"))
    return [o for o in bundle["objects"] if isinstance(o, dict) and "type" in o]


def main() -> None:
    """Download the version given and write what the check needs of it."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version", help="the ATT&CK version, such as 20.1")
    given = parser.parse_args()
    url = BUNDLE.format(version=given.version)
    with tempfile.TemporaryDirectory() as folder:
        try:
            objects = download(url, Path(folder))
        except (OSError, ValueError, KeyError) as exc:
            sys.exit(f"could not read {url}: {exc}")
    TARGET.write_text(written(given.version, url, objects), encoding="utf-8", newline="\n")
    print(f"wrote {TARGET.relative_to(ROOT).as_posix()} from Enterprise ATT&CK {given.version}")


if __name__ == "__main__":
    main()
