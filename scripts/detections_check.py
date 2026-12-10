# /// script
# requires-python = ">=3.11"
# ///
"""Run `ldo xdr detections check` with Defender's list of action types, fetched and cached.

A rule comparing ActionType with a value Defender never writes can never fire, and its tests pass
regardless: `--action-types` checks each value against the list of each table's action types that
XDRInternals publishes from the Defender portal's schema reference. The list is fetched into
.cache/ (not committed) at most once a day. When it cannot be fetched, the copy already there is
used; with none, the check runs without it and says so, rather than failing a build on a website.
schema/action-types-extra.yaml, when it exists, adds values the published list lacks.

Everything after -- is passed to ldo: uv run --script scripts/detections_check.py --ldo "uvx ..."
-- rules hunts --exclusions exclusions
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
URL = "https://xdrinternals.com/ActionTypeSchema-latest.json"
CACHE = ROOT / ".cache" / "action-types.json"
EXTRA = ROOT / "schema" / "action-types-extra.yaml"
DAY = 24 * 60 * 60


def fetch() -> None:
    """Fetch the list into the cache unless the cached copy is less than a day old."""
    if CACHE.exists() and time.time() - CACHE.stat().st_mtime < DAY:
        return
    request = urllib.request.Request(URL, headers={"User-Agent": "xdr-detections-lint"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read()
        listed = json.loads(body)
        if not isinstance(listed, list) or not listed:
            raise ValueError("not a list of tables")
    except (OSError, ValueError) as exc:
        print(f"could not fetch {URL} ({exc})", file=sys.stderr)
        return
    CACHE.parent.mkdir(exist_ok=True)
    written = CACHE.with_suffix(".tmp")
    written.write_bytes(body)
    os.replace(written, CACHE)


def main() -> None:
    """Fetch the list, then run the check with it, exiting as ldo does."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ldo", required=True, help="the command that runs ldo")
    parser.add_argument("args", nargs="*", help="what to pass to ldo xdr detections check")
    given = parser.parse_args()
    fetch()
    lists: list[str] = []
    if CACHE.exists():
        lists += ["--action-types", str(CACHE)]
        if EXTRA.exists():
            lists += ["--action-types", str(EXTRA)]
    else:
        print("checking without the action types: there is no copy of the list", file=sys.stderr)
    command = [*shlex.split(given.ldo), "xdr", "detections", "check", *given.args, *lists]
    sys.exit(subprocess.run(command, check=False).returncode)


if __name__ == "__main__":
    main()
