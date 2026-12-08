# /// script
# requires-python = ">=3.11"
# ///
"""Start Microsoft's Kusto emulator for the rules' tests, stop it, or show its licence.

The emulator is Microsoft's own image, run with Podman or Docker (Podman first, if both are
installed) and published on this machine only. Microsoft builds it for x86-64; on an Arm machine
it runs under emulation, slowly.
"""

import argparse
import json
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

NAME = "xdr-detections-kusto"
PLATFORM = "linux/amd64"
WAIT_SECONDS = 300


def runtime() -> str:
    """Podman or Docker, whichever is installed."""
    for name in ("podman", "docker"):
        found = shutil.which(name)
        if found:
            return found
    sys.exit("Install Podman or Docker to run the Kusto emulator.")


def answering(port: int) -> bool:
    """Whether an engine on this machine answers a management command."""
    request = urllib.request.Request(
        f"http://localhost:{port}/v1/rest/mgmt",
        data=json.dumps({"db": "NetDefaultDB", "csl": ".show version"}).encode(),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return bool(response.status == 200)
    except (OSError, urllib.error.URLError):
        return False


def running(engine: str) -> bool:
    """Whether the emulator's container is running."""
    found = subprocess.run(
        [engine, "container", "inspect", "--format", "{{.State.Running}}", NAME],
        capture_output=True,
        text=True,
        check=False,
    )
    return found.returncode == 0 and found.stdout.strip() == "true"


def start(image: str, port: int) -> None:
    """Start the emulator unless an engine already answers, then wait for it."""
    if answering(port):
        print(f"The Kusto emulator is answering at http://localhost:{port}.")
        return
    engine = runtime()
    if not running(engine):
        subprocess.run([engine, "rm", "--force", NAME], capture_output=True, check=False)
        print(
            "Starting Microsoft's Kusto emulator (about 3.6 GB to pull the first time). Running "
            "it accepts Microsoft's licence: read it with `just emulator-licence`.",
            file=sys.stderr,
        )
        subprocess.run(
            [engine, "run", "--detach", "--rm", "--name", NAME, "--platform", PLATFORM,
             "--env", "ACCEPT_EULA=Y", "--publish", f"127.0.0.1:{port}:8080", image],
            check=True,
            stdout=subprocess.DEVNULL,
        )  # fmt: skip
    wait(engine, port)


def wait(engine: str, port: int) -> None:
    """Wait for the emulator to answer, showing its log if it stops first."""
    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        if answering(port):
            print(f"The Kusto emulator is answering at http://localhost:{port}.")
            return
        if not running(engine):
            subprocess.run([engine, "logs", "--tail", "30", NAME], check=False)
            sys.exit("The Kusto emulator stopped before it answered.")
        time.sleep(3)
    sys.exit(f"The Kusto emulator did not answer within {WAIT_SECONDS} seconds.")


def stop() -> None:
    """Stop and remove the emulator's container."""
    subprocess.run([runtime(), "rm", "--force", NAME], capture_output=True, check=False)
    print("The Kusto emulator is stopped.")


def licence(image: str) -> None:
    """Print the licence inside Microsoft's image."""
    subprocess.run(
        [runtime(), "run", "--rm", "--platform", PLATFORM, "--entrypoint", "cat", image,
         "/EULA-Container.txt"],
        check=True,
    )  # fmt: skip


def main() -> None:
    """Read the arguments and do what they ask."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=["start", "stop", "licence"])
    parser.add_argument("--image", help="the emulator's image, pinned by digest")
    parser.add_argument("--port", type=int, default=8080)
    given = parser.parse_args()
    if given.action != "stop" and not given.image:
        parser.error("--image is needed to start the emulator or show its licence")
    if given.action == "start":
        start(given.image, given.port)
    elif given.action == "licence":
        licence(given.image)
    else:
        stop()


if __name__ == "__main__":
    main()
