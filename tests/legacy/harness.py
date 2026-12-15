#!/usr/bin/env python3
"""Host side of the 0.2.1 legacy-layout harness (see README.md).

Everything that runs `aitp` happens in a disposable Docker container this
script starts (name prefix ``aitp-legacy-``, label below) and removes at
the end; on the host it only downloads the 0.2.1 release program, builds
the image and runs ``docker``. It never starts, stops or registers a
service on the host.

  harness.py fetch [--dest DIR]          (v0.2.1 program, manifest, setup.sh)
  harness.py image [--tag TAG]
  harness.py list
  harness.py run --scenario NAME --mode systemd|plain --candidate PATH
                 --evidence-dir NEW_DIR [--legacy-dir DIR] [--image TAG] [--keep]
                 [--online]
  harness.py clean

Exit status of ``run``: 0 all checks passed; 1 a check failed; 2 bad
arguments or the container could not start (systemd mode needs a host
where systemd can run as PID 1 in a privileged container); 3 the
container could not be removed; 5 the scenario is pending (PR3b) or does
not run in this mode.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
LABEL = "io.github.2742zdz.aitp.legacy-harness"
PREFIX = "aitp-legacy-"
LEGACY_VERSION = "0.2.1"
LEGACY_ASSET = "aitp-linux-x86_64"
LEGACY_BASE = f"https://github.com/2742zdz/AITP/releases/download/v{LEGACY_VERSION}"
# sha256 of the published v0.2.1 files (the program's is also in that
# release's signed aitp-manifest.json; setup.sh equals `git show
# v0.2.1:scripts/setup.sh`).
LEGACY_FILES = {
    LEGACY_ASSET: "187999b324eac02bea0699e41be18c9e1359e30751dc78aaa1392cbcc3e7b9cf",
    "aitp-manifest.json": "d7f60c0e4ae37eb4cb7f3e8dc98047a9137cf1a285a3b25e2fefbc0c80e96151",
    "setup.sh": "39f776411a3868053355a57768120cbd166b42d6666b917d6a38a8644c1edc2c",
}

def default_cache() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "aitp-legacy"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def docker(*args: str, check: bool = True, capture: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=check, text=True,
                          capture_output=capture)


def image_tag() -> str:
    return "aitp-legacy-harness:" + sha256(HERE / "Dockerfile")[:12]


# ------------------------------------------------------------------ fetch


def cmd_fetch(args) -> int:
    dest = Path(args.dest or default_cache() / f"v{LEGACY_VERSION}")
    dest.mkdir(parents=True, exist_ok=True)
    for name, expected in LEGACY_FILES.items():
        target = dest / name
        if target.exists() and sha256(target) == expected:
            continue
        partial = dest / f".{name}.part"
        with urllib.request.urlopen(f"{LEGACY_BASE}/{name}", timeout=120) as response, partial.open("wb") as out:
            shutil.copyfileobj(response, out)
        actual = sha256(partial)
        if actual != expected:
            partial.unlink()
            print(f"downloaded {name} has sha256 {actual}, expected {expected}", file=sys.stderr)
            return 1
        partial.chmod(0o755 if name == LEGACY_ASSET else 0o644)
        partial.replace(target)
    print(dest)
    return 0


# ------------------------------------------------------------------ image


def cmd_image(args) -> int:
    tag = args.tag or image_tag()
    command = ["build", "-t", tag, "--label", f"{LABEL}=1"]
    # Package downloads go through the host's proxy when it has one.
    for name in ("http_proxy", "https_proxy", "no_proxy"):
        if os.environ.get(name):
            command += ["--build-arg", f"{name}={os.environ[name]}"]
    if any(os.environ.get(n) for n in ("http_proxy", "https_proxy")):
        command += ["--network", "host"]
    result = docker(*command, str(HERE), check=False, capture=False)
    if result.returncode == 0:
        print(tag)
    return result.returncode


# ------------------------------------------------------------------ list


def cmd_list(_args) -> int:
    result = subprocess.run([sys.executable, "-I", str(HERE / "inside.py"), "list"],
                            check=True, text=True, capture_output=True)
    print(f"{'scenario':26} {'matrix':6} {'modes':17} title")
    for line in result.stdout.splitlines():
        item = json.loads(line)
        modes = ",".join(item["modes"]) or "real machine"
        print(f"{item['name']:26} {item['matrix']:6} {modes:17} {item['title']}")
    return 0


# ------------------------------------------------------------------ run


def wait_for_systemd(name: str) -> str | None:
    """None when the container's systemd reached running/degraded, else
    the reason."""
    deadline = time.time() + 90
    while time.time() < deadline:
        state = docker("inspect", "-f", "{{.State.Status}}", name, check=False).stdout.strip()
        if state != "running":
            logs = docker("logs", "--tail", "15", name, check=False)
            return f"container {state}; systemd output:\n{logs.stdout}{logs.stderr}"
        result = docker("exec", name, "systemctl", "is-system-running", check=False)
        if result.stdout.strip() in ("running", "degraded"):
            return None
        time.sleep(1)
    return "systemd did not finish booting within 90 s"


def cmd_run(args) -> int:
    legacy = Path(args.legacy_dir or default_cache() / f"v{LEGACY_VERSION}").resolve()
    candidate = Path(args.candidate).resolve()
    evidence = Path(args.evidence_dir).resolve()
    for name, expected in LEGACY_FILES.items():
        if not (legacy / name).is_file():
            print(f"no {name} in {legacy}; run `harness.py fetch` first", file=sys.stderr)
            return 2
        if sha256(legacy / name) != expected:
            print(f"{legacy / name} is not the published v{LEGACY_VERSION} file (sha256 mismatch)", file=sys.stderr)
            return 2
    if not candidate.is_file() or candidate.read_bytes()[:4] != b"\x7fELF":
        print(f"--candidate {candidate} is not a Linux program", file=sys.stderr)
        return 2
    if evidence.exists():
        print(f"--evidence-dir {evidence} already exists; give a new path", file=sys.stderr)
        return 2
    image = args.image or image_tag()
    if docker("image", "inspect", image, check=False).returncode != 0:
        print(f"image {image} is missing; run `harness.py image` first", file=sys.stderr)
        return 2

    name = f"{PREFIX}{args.mode}-{secrets.token_hex(4)}"
    # Offline by default; --online lets the pinned 0.2.1 one-liner download
    # from the GitHub release itself (Docker's default network).
    network = ["-e", "AITP_LEGACY_ONLINE=1"] if args.online else ["--network", "none"]
    command = ["run", "-d", "--name", name, "--label", f"{LABEL}=1", *network,
               "--hostname", "legacy", "-e", "AITP_LEGACY_CONTAINER=1",
               "-v", f"{HERE}:/kit/tests/legacy:ro",
               "-v", f"{REPO / 'scripts' / 'e2e'}:/kit/scripts/e2e:ro",
               "-v", f"{REPO / 'scripts' / 'setup.sh'}:/kit/scripts/setup.sh:ro",
               "-v", f"{legacy}:/opt/aitp/release-0.2.1:ro",
               "-v", f"{candidate}:/opt/aitp/candidate:ro"]
    if args.mode == "systemd":
        # systemd as PID 1 needs a writable cgroup tree of its own.
        command += ["-t", "--privileged", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock",
                    "-e", "container=docker", image, "/sbin/init"]
    else:
        # No service manager at all; tini reaps the detached workers.
        command += ["--init", image, "sleep", "infinity"]
    print(f"container {name} ({args.mode}, image {image})", flush=True)
    started = docker(*command, check=False)
    code = 0
    try:
        if started.returncode != 0:
            print(f"docker run failed: {started.stderr.strip()}", file=sys.stderr)
            return 2
        if args.mode == "systemd":
            reason = wait_for_systemd(name)
            if reason:
                print(f"systemd did not start in the container: {reason}\n"
                      "This host cannot run systemd as PID 1 in a container (for example a host "
                      "whose Docker cgroups are threaded, or Docker inside a container). Use mode "
                      "`plain` here and run mode `systemd` on a Linux VM or in CI.", file=sys.stderr)
                return 2
        inside = docker("exec", name, "python3", "-I", "/kit/tests/legacy/inside.py", "run",
                        "--scenario", args.scenario, "--mode", args.mode, check=False, capture=False)
        code = inside.returncode
    finally:
        if started.returncode == 0:
            evidence.parent.mkdir(parents=True, exist_ok=True)
            copied = docker("cp", f"{name}:/evidence", str(evidence), check=False)
            if copied.returncode == 0:
                print(f"evidence: {evidence}")
            else:
                print(f"could not copy evidence: {copied.stderr.strip()}", file=sys.stderr)
            if args.keep:
                print(f"kept container {name}; remove it with `harness.py clean`")
            else:
                docker("rm", "-f", "-v", name, check=False)
                if docker("inspect", name, check=False).returncode == 0:
                    print(f"container {name} could not be removed", file=sys.stderr)
                    code = 3
    return code


# ------------------------------------------------------------------ clean


def cmd_clean(_args) -> int:
    listed = docker("ps", "-a", "--filter", f"label={LABEL}=1", "--format", "{{.Names}}")
    names = [n for n in listed.stdout.split() if n.startswith(PREFIX)]
    for name in names:
        docker("rm", "-f", "-v", name, check=False)
        print(f"removed {name}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    fetch = sub.add_parser("fetch", help="download the published 0.2.1 Linux program, manifest and setup.sh (sha256-pinned)")
    fetch.add_argument("--dest")
    image = sub.add_parser("image", help="build the test machine image")
    image.add_argument("--tag")
    sub.add_parser("list", help="scenarios and their matrix numbers")
    run = sub.add_parser("run", help="run one scenario in a new container")
    run.add_argument("--scenario", required=True)
    run.add_argument("--mode", required=True, choices=("systemd", "plain"))
    run.add_argument("--candidate", required=True, help="Linux x86_64 aitp built from the branch under test")
    run.add_argument("--legacy-dir", help=f"directory with the published {LEGACY_VERSION} files "
                     "(default: the `fetch` cache)")
    run.add_argument("--evidence-dir", required=True)
    run.add_argument("--image")
    run.add_argument("--keep", action="store_true", help="keep the container for inspection")
    run.add_argument("--online", action="store_true",
                     help=f"give the container a network: the pinned one-liner downloads from {LEGACY_BASE}")
    sub.add_parser("clean", help=f"remove containers left by --keep or an interrupted run (label {LABEL})")
    args = parser.parse_args()
    if shutil.which("docker") is None and args.command in ("image", "run", "clean"):
        print("docker is required", file=sys.stderr)
        return 2
    return {"fetch": cmd_fetch, "image": cmd_image, "list": cmd_list, "run": cmd_run, "clean": cmd_clean}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
