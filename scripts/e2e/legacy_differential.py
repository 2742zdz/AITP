#!/usr/bin/env python3
"""Old-layout differential run: the same commands with two ``aitp`` builds.

A root without ``services.json`` (the old layout, one service per
environment) must behave exactly as before the single service: this runs one
fixed command sequence with a baseline build (``--baseline``, e.g. the
previous main) and the build under test (``--candidate``), each in its own
throwaway home, and compares exit codes and normalized output line by line.

The roots are made "old layout" the way a 0.2.1 user's root is: an old
per-environment unit file exists before the first ``init`` (so ``init`` is not
a fresh installation and never creates the registry). A ``systemctl`` that
always fails is first on PATH, so both builds use their background process;
nothing reaches the host's service managers.

Allowed differences (documented additions of the single-service change):
output lines that tell the user to run ``aitp migrate``.

Standard library only; run with ``python3 -I``. Linux only. Exit status 0
when the runs match (apart from the allowed lines), 1 otherwise.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

ALLOWED = re.compile(r"aitp migrate")


def sequence(gateway: str) -> list[tuple[list[str], dict[str, str]]]:
    """(arguments, extra variables) in order; `{project}` is replaced."""
    init = ["init", "--base-url", gateway, "--api-key", "TEST_ONLY_AITP_KEY_A", "--brief"]
    project = {"CLAUDE_CONFIG_DIR": "{project}"}
    return [
        (["--version"], {}),
        (init, {}),
        (["status"], {}),
        (["stop"], {}),
        (["status"], {}),
        (["start"], {}),
        (["restart"], {}),
        (["--environment", "default", "status"], {}),
        (["--environment", "all", "status"], {}),
        (["--environment", "claude-0123456789abcdef01234567", "stop"], {}),
        (["provider", "list"], {}),
        (["profile", "list"], {}),
        (["upstream-proxy"], {}),
        (init[:-2] + ["TEST_ONLY_AITP_KEY_B", "--brief"], project),
        (["status"], project),
        (["stop"], project),
        (["start"], project),
        (["init-codex", "--base-url", gateway, "--api-key", "TEST_ONLY_AITP_KEY_C", "--brief"], {}),
        (["status"], {}),
        (["doctor", "codex"], {}),
        (["stop"], project),
        (["stop"], {}),
        (["uninstall", "--dry-run"], {}),
    ]


def normalize(text: str, base: Path) -> list[str]:
    text = text.replace(str(base), "<SB>")
    text = re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:<PORT>", text)
    text = re.sub(r"\b(pid|PID)[: ]+\d+", r"\1 <PID>", text)
    text = re.sub(r"aitp-local-[A-Za-z0-9_-]+", "aitp-local-<SECRET>", text)
    text = re.sub(r"\d{8}-\d{6}(\.\d+)?", "<TIME>", text)
    text = re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-]\d\d:\d\d)", "<TIME>", text)
    text = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<UUID>", text)
    text = re.sub(r"(sha256|digest)[ :=]+[0-9a-f]{12,64}", r"\1 <HASH>", text)
    text = re.sub(r"[0-9a-f]{64}", "<HASH>", text)
    # Environment ids hash the project path (another temporary directory).
    text = re.sub(r"\b(claude|codex)-[0-9a-f]{24}\b", r"\1-<ID>", text)
    # Provider and profile ids are random.
    text = re.sub(r"\b([pc])_[0-9a-f]{12}\b", r"\1_<ID>", text)
    # Masked keys end with random characters.
    text = re.sub(r"\*{4}[A-Za-z0-9_-]{4}", "****<KEY>", text)
    text = re.sub(r"revision \d+ \(\d+\)", "revision <N>", text)
    return [line.rstrip() for line in text.splitlines()]


def run_build(program: Path, gateway: str) -> list[tuple[int, list[str]]]:
    base = Path(tempfile.mkdtemp(prefix="aitp-legacy-diff-")).resolve()
    os.chmod(base, 0o700)
    results = []
    try:
        home = base / "home"
        (base / "shim").mkdir()
        shim = base / "shim" / "systemctl"
        shim.write_text("#!/bin/sh\nexit 1\n")
        shim.chmod(0o755)
        units = home / ".config" / "systemd" / "user"
        units.mkdir(parents=True)
        (units / "aitp.service").write_text("[Service]\n")
        (base / "bin").mkdir()
        exe = base / "bin" / "aitp"
        shutil.copy2(program, exe)
        project = base / "project" / ".claude"
        project.mkdir(parents=True)
        env = {
            "HOME": str(home),
            "PATH": f"{base / 'shim'}:/usr/bin:/bin",
            "XDG_CONFIG_HOME": str(home / ".config"),
            "AITP_UPSTREAM_PROXY": "direct",
            "LANG": "C.UTF-8",
        }
        for args, extra in sequence(gateway):
            variables = dict(env)
            for name, value in extra.items():
                variables[name] = value.replace("{project}", str(project))
            proc = subprocess.run(
                [str(exe), *args],
                env=variables,
                cwd=base,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=120,
            )
            results.append(
                (proc.returncode, [f"$ aitp {' '.join(args)}"] + normalize(proc.stdout + proc.stderr, base))
            )
    finally:
        # Every process that still uses this home.
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                environ = (entry / "environ").read_bytes()
            except OSError:
                continue
            if f"HOME={base / 'home'}".encode() in environ.split(b"\0"):
                try:
                    os.kill(int(entry.name), signal.SIGKILL)
                except OSError:
                    pass
        shutil.rmtree(base, ignore_errors=True)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    options = parser.parse_args()
    if not sys.platform.startswith("linux"):
        print("Linux only", file=sys.stderr)
        return 2
    gateway = "http://127.0.0.1:9"
    baseline = run_build(options.baseline.resolve(), gateway)
    candidate = run_build(options.candidate.resolve(), gateway)
    failed = 0
    for (code_a, lines_a), (code_b, lines_b) in zip(baseline, candidate):
        extra = [line for line in lines_b if line not in lines_a]
        allowed = all(ALLOWED.search(line) for line in extra)
        kept_b = [line for line in lines_b if line in lines_a or not ALLOWED.search(line)]
        same = code_a == code_b and lines_a == kept_b
        print(f"{'SAME' if same else 'DIFF'} {lines_a[0]} (exit {code_a} / {code_b})")
        if extra and allowed:
            for line in extra:
                print(f"     + allowed: {line}")
        if not same:
            failed += 1
            for line in lines_a[1:]:
                print(f"     baseline : {line}")
            for line in lines_b[1:]:
                print(f"     candidate: {line}")
    print(f"{len(baseline)} commands, {failed} differing")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
