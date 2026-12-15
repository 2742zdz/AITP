#!/usr/bin/env python3
"""End-to-end acceptance run of an ``aitp`` binary against two mock Gateways.

Standard library only; run with ``python3 -I``. Builds nothing: pass the
binary under test with ``--aitp``. Every subprocess (aitp, the mock
Gateways, Claude Code) gets one sanitized environment that points HOME,
USERPROFILE, APPDATA, LOCALAPPDATA, TMPDIR/TEMP/TMP, AITP_HOME,
CLAUDE_CONFIG_DIR and CODEX_HOME into a temporary workspace, clears proxy
variables and sets ``AITP_UPSTREAM_PROXY=direct``. On Linux, a
``systemctl`` that always fails is first on PATH and is verified to resolve
and execute before aitp runs. Every process and directory is removed on
exit, failure, Ctrl-C or SIGTERM; a cleanup that cannot be confirmed makes
the exit status non-zero (``--keep`` keeps the directory).

Scenarios (see README.md):

1. baseline: requests through the proxy reach Gateway A with A's key and the
   exact request bytes;
2. switch while a stream is in flight (``--switch reinit|profile-use|ui|all``);
3. rollback drill old -> new -> old (new key) -> new (needs ``--old-aitp``);
5. upgrade with a running Claude Code session: the session started on the old
   binary follows ``aitp profile use`` after the upgrade (needs ``--old-aitp``
   and ``--claude``).
6. several environments in one background service (background mode): the
   default environment on Gateway A and a project environment on Gateway B,
   both streaming; stopping the project environment leaves the default
   environment's stream to finish; started again, it answers from B.

``--claude <path>`` adds the real Claude Code binary as a second driver for
scenarios 1 and 2.

Exit status: 0 all checks PASS/XFAIL/XPASS/SKIP/INFO and cleanup verified;
1 a check FAILed (with ``--strict`` also an XFAIL); 2 bad arguments or an
unsafe environment; 3 cleanup failed (something may still run or remain);
4 otherwise clean, but this platform cannot verify that nothing was left
behind (macOS, Windows); 130 interrupted.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ANTHROPIC_HOST = "api.anthropic.com"
IS_LINUX = sys.platform.startswith("linux")
IS_WINDOWS = os.name == "nt"
POSIX = os.name == "posix"
SCENARIOS = ("1", "2", "3", "5", "6")
SHIM_MARKER = "E2E-SERVICE-MANAGER-SHIM"
# Scenario 5: seconds between the upgrade writing settings.json and the
# turn that must follow the switch. Claude Code 2.1.326 re-reads
# settings.json from a file watcher a moment after it changes (under 3 s
# observed), not at its next request.
UPGRADE_SETTLE_S = 3.0
PROXY_ENV = (
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
)


def message_body(stream: bool, text: str = "e2e") -> bytes:
    """A body a re-serializing proxy would change: odd spacing, key order,
    escaped and raw non-ASCII text."""
    return (
        '{"model":"claude-e2e-model",  "max_tokens":32,"stream":%s,'
        '"messages":[{"role":"user","content":"%s h\\u00e9llo  ünïcode"}],'
        '"metadata":{"user_id":"e2e"}}' % ("true" if stream else "false", text)
    ).encode()


def expected_text(gateway: str, chunks: int) -> str:
    """The text mock_gateway.py answers with."""
    return "".join(f"[gateway {gateway} chunk {i + 1}/{chunks}] " for i in range(chunks))


def sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: str) -> str:
    with open(path, "rb") as handle:
        return sha256(handle.read())


def key_hash(key: str) -> str:
    """The short hash mock_gateway.py logs for a credential."""
    return sha256(key)[:12]


def redact(value):
    """Drop credentials from a JSON value before it is printed or saved."""
    if isinstance(value, dict):
        out = {}
        for name, item in value.items():
            lowered = name.lower()
            if isinstance(item, str) and (
                "key" in lowered or "token" in lowered or "secret" in lowered
            ):
                out[name] = f"<redacted len={len(item)} sha256={key_hash(item)}>"
            else:
                out[name] = redact(item)
        return out
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


def wait_listening(listen: str, timeout: float) -> bool:
    host, port = listen.rsplit(":", 1)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, int(port)), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def read_regular(path: Path | str, root: Path) -> bytes | None:
    """Read a regular file inside `root` without following a link: the real
    path must lie in `root`, and the opened file must be the one lstat saw
    (same device and inode), so a swap between lstat and open is refused."""
    root_real = os.path.realpath(root)
    real = os.path.realpath(path)
    if os.path.commonpath([root_real, real]) != root_real:
        return None
    try:
        before = os.lstat(path)
        if not stat.S_ISREG(before.st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        after = os.fstat(handle.fileno())
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino) or not stat.S_ISREG(after.st_mode):
            return None
        return handle.read()


def write_private(path: Path, text: str) -> None:
    """Create a new file (never follow or overwrite anything) with mode 0600."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


class HarnessError(RuntimeError):
    """A precondition of the harness itself failed (exit status 2)."""


# ------------------------------------------------------------- environment


def sanitized_env(profile: Path, **extra) -> dict:
    """The one environment every subprocess gets; `profile` is a directory
    in the workspace with home/, tmp/ and shim/ below it."""
    home = profile / "home"
    tmp = profile / "tmp"
    shim = profile / "shim"
    env = {
        key: value
        for key, value in os.environ.items()
        if key in ("LANG", "LC_ALL", "TERM", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")
    }
    if IS_WINDOWS:
        system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
        path = [str(shim), os.path.join(system_root, "System32"), system_root]
    else:
        path = [str(shim), "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    env.update(
        PATH=os.pathsep.join(path),
        HOME=str(home),
        USERPROFILE=str(home),
        APPDATA=str(home / "AppData" / "Roaming"),
        LOCALAPPDATA=str(home / "AppData" / "Local"),
        TMPDIR=str(tmp),
        TEMP=str(tmp),
        TMP=str(tmp),
        XDG_CONFIG_HOME=str(home / ".config"),
        XDG_DATA_HOME=str(home / ".local" / "share"),
        XDG_CACHE_HOME=str(home / ".cache"),
        XDG_STATE_HOME=str(home / ".local" / "state"),
        AITP_HOME=str(home / ".aitp"),
        CLAUDE_CONFIG_DIR=str(home / ".claude"),
        CODEX_HOME=str(home / ".codex"),
        AITP_UPSTREAM_PROXY="direct",
        E2E_SHIM_LOG=str(profile / "service-manager-shim.log"),
        E2E_OPENED_LOG=str(profile / "opened.log"),
    )
    for name in PROXY_ENV:
        env.pop(name, None)
    env.update({k: v for k, v in extra.items() if v is not None})
    return env


def make_profile(profile: Path) -> None:
    """Create home/, tmp/ and shim/ (fake service managers) for `profile` and
    verify the shims are what PATH resolves and that they execute."""
    for sub in ("home", "tmp", "shim", "work"):
        (profile / sub).mkdir(parents=True, mode=0o700)
    for sub in ("AppData/Roaming", "AppData/Local"):
        (profile / "home" / sub).mkdir(parents=True, mode=0o700)
    if not POSIX:
        return
    log = profile / "service-manager-shim.log"
    for tool in ("systemctl", "launchctl"):
        script = profile / "shim" / tool
        write_private(
            script,
            # No path is interpolated into the script: the log path comes from
            # the environment (E2E_SHIM_LOG), so --tmp-root cannot inject code.
            "#!/bin/sh\n"
            'echo "$0 $*" >> "${E2E_SHIM_LOG:-/dev/null}"\n'
            f"echo '{SHIM_MARKER}: service managers are disabled' >&2\n"
            "exit 1\n",
        )
        script.chmod(0o700)
    # `aitp ui` opens its launch file with the platform opener: these only
    # record the path (no browser is ever started).
    for opener in ("xdg-open", "open"):
        script = profile / "shim" / opener
        write_private(script, '#!/bin/sh\nprintf \'%s\\n\' "$1" >> "${E2E_OPENED_LOG:-/dev/null}"\n')
        script.chmod(0o700)
    env = sanitized_env(profile)
    tools = ("systemctl", "launchctl") if not sys.platform == "darwin" else ("systemctl",)
    for tool in tools:
        expected = str(profile / "shim" / tool)
        resolved = shutil.which(tool, path=env["PATH"])
        if resolved != expected:
            raise HarnessError(
                f"`{tool}` resolves to {resolved}, not the shim {expected}; "
                "use --tmp-root on an exec-capable filesystem"
            )
        try:
            probe = subprocess.run(
                [tool, "--e2e-probe"],
                env=env,
                cwd=profile / "work",
                capture_output=True,
                text=True,
                timeout=10,
            )
        except OSError as error:
            raise HarnessError(
                f"the {tool} shim does not execute ({error}); the temp filesystem may be "
                "mounted noexec: use --tmp-root on an exec-capable filesystem"
            ) from error
        if SHIM_MARKER not in probe.stderr or probe.returncode != 1:
            raise HarnessError(
                f"`{tool}` did not run the shim (exit {probe.returncode}, stderr "
                f"{probe.stderr.strip()[:200]!r}); refusing to run aitp"
            )
    log.unlink(missing_ok=True)


# ----------------------------------------------------------------- results


class Results:
    ORDER = ("PASS", "FAIL", "XFAIL", "XPASS", "SKIP", "INFO")

    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str, str]] = []

    def add(self, scenario: str, name: str, status: str, evidence: str = "") -> None:
        assert status in self.ORDER, status
        self.rows.append((scenario, name, status, evidence))
        print(f"[{status}] {scenario}: {name}", flush=True)
        for line in evidence.strip().splitlines():
            print(f"        {line}", flush=True)

    def check(
        self,
        scenario: str,
        name: str,
        ok: bool,
        evidence: str,
        gap: bool = False,
        known_failure: bool = False,
    ) -> bool:
        """gap: a requirement the current release is known to miss. A failure
        is XFAIL only when `known_failure` says this run reproduced exactly
        that known failure; any other failure is FAIL."""
        if ok:
            self.add(scenario, name, "XPASS" if gap else "PASS", evidence)
        elif gap and known_failure:
            self.add(scenario, name, "XFAIL", evidence)
        else:
            self.add(scenario, name, "FAIL", evidence)
        return ok

    def summary(self) -> dict:
        counts = {status: 0 for status in self.ORDER}
        for row in self.rows:
            counts[row[2]] += 1
        return counts


# --------------------------------------------------------------- processes


class Signals:
    """SIGINT/SIGTERM raise KeyboardInterrupt, except inside `critical()`,
    where they are held until the section ends (spawn + registration)."""

    depth = 0
    pending: int | None = None

    @classmethod
    def install(cls) -> None:
        signal.signal(signal.SIGINT, cls.handler)
        signal.signal(signal.SIGTERM, cls.handler)

    @classmethod
    def handler(cls, signum, _frame):
        if cls.depth:
            cls.pending = signum
            return
        raise KeyboardInterrupt(f"signal {signum}")

    @classmethod
    def ignore(cls) -> None:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)

    class critical:
        def __enter__(self):
            Signals.depth += 1

        def __exit__(self, *exc):
            Signals.depth -= 1
            if Signals.depth == 0 and Signals.pending is not None and exc[0] is None:
                signum, Signals.pending = Signals.pending, None
                raise KeyboardInterrupt(f"signal {signum}")


def linux_group_members(pgid: int) -> list[int]:
    """Live (non-zombie) processes in process group `pgid`."""
    members = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            data = Path(f"/proc/{entry}/stat").read_text()
        except OSError:
            continue
        fields = data.rsplit(")", 1)[1].split()
        if int(fields[2]) == pgid and fields[0] != "Z":
            members.append(int(entry))
    return members


def leader_exited(proc: subprocess.Popen) -> bool:
    """Whether the group leader exited, WITHOUT reaping it: while it is an
    unreaped zombie its pid (= the group id) cannot be reused, so killpg
    on that group cannot hit an unrelated process."""
    if proc.returncode is not None:
        return True
    if IS_WINDOWS:
        # No process groups or zombies to protect there: poll() reaps, and
        # stop_group() only uses the pid with taskkill /T before reaping.
        return proc.poll() is not None
    if hasattr(os, "waitid"):
        try:
            info = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            return True
        return info is not None
    # macOS Pythons without waitid: a zombie shows state Z in ps.
    state = subprocess.run(
        ["/bin/ps", "-o", "stat=", "-p", str(proc.pid)], capture_output=True, text=True
    ).stdout.strip()
    return state == "" or state.startswith("Z")


class Cleanup:
    """Owns every spawned process group and the undo stack.

    `failures` (something is or may still be running / could not be removed)
    make the exit status 3; `unverified` (this platform cannot confirm that
    nothing was left behind) makes a clean run exit 4."""

    def __init__(self) -> None:
        self.actions: list[tuple[str, callable, object]] = []
        self.failures: list[str] = []
        self.unverified: list[str] = []

    def push(self, label: str, action, owner=None) -> None:
        self.actions.append((label, action, owner))

    def forget(self, owner) -> None:
        """Drop the undo action of a process that has been stopped and reaped."""
        self.actions = [entry for entry in self.actions if entry[2] is not owner]

    def fail(self, message: str) -> None:
        self.failures.append(message)
        print(f"CLEANUP FAILED: {message}", file=sys.stderr, flush=True)

    def spawn(self, label: str, argv: list[str], **kwargs) -> subprocess.Popen:
        """Popen in its own process group, registered before any signal can
        interrupt between creation and registration."""
        if POSIX:
            kwargs["start_new_session"] = True
        elif IS_WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        with Signals.critical():
            proc = subprocess.Popen(argv, **kwargs)
            self.push(label, lambda: self.stop_group(label, proc), proc)
        return proc

    def wait_exit(self, proc: subprocess.Popen, timeout: float) -> bool:
        """Wait for the leader to exit without reaping it."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if leader_exited(proc):
                return True
            time.sleep(0.05)
        return leader_exited(proc)

    def run(self, label: str, argv: list[str], timeout: float, **kwargs):
        """subprocess.run for a short command. The leader is reaped only after
        its group has been killed, so nothing it left behind escapes."""
        proc = self.spawn(
            label,
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            # aitp prints UTF-8 (also on Windows, where the locale may be GBK).
            encoding="utf-8",
            errors="replace",
            **kwargs,
        )
        output = {"stdout": "", "stderr": ""}
        readers = [
            threading.Thread(target=lambda n=n: output.__setitem__(n, getattr(proc, n).read()), daemon=True)
            for n in ("stdout", "stderr")
        ]
        for reader in readers:
            reader.start()
        try:
            exited = self.wait_exit(proc, timeout)
        except BaseException:
            self.stop_group(label, proc)
            raise
        if not exited:
            self.stop_group(label, proc)
            raise subprocess.TimeoutExpired(argv, timeout)
        self.stop_group(label, proc)
        for reader in readers:
            reader.join(5)
        return subprocess.CompletedProcess(argv, proc.returncode, output["stdout"], output["stderr"])

    def stop_group(self, label: str, proc: subprocess.Popen) -> None:
        """Stop the whole group (or, on Windows, the process tree), then reap
        the leader. Linux confirms the group is empty."""
        self.forget(proc)
        if IS_WINDOWS:
            if proc.poll() is None:
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                    capture_output=True,
                    text=True,
                    errors="replace",  # taskkill prints in the console code page
                )
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.fail(f"{label}: pid {proc.pid} still running after taskkill /T /F")
            self.unverified.append(
                f"{label}: Windows cannot confirm that no descendant outlived pid {proc.pid}"
            )
            return
        if proc.returncode is not None:
            # Reaped elsewhere: the group id may be reused, never signal it.
            if IS_LINUX and linux_group_members(proc.pid):
                self.fail(f"{label}: leader {proc.pid} was reaped before its group was stopped")
            return
        pgid = proc.pid
        # Leader not reaped (running or zombie): the group id is still ours.
        if not leader_exited(proc):
            try:
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            self.wait_exit(proc, 5)
        try:
            os.killpg(pgid, signal.SIGKILL)  # whatever is left in the group
        except (ProcessLookupError, PermissionError):
            pass
        if IS_LINUX:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and linux_group_members(pgid):
                time.sleep(0.05)
            left = linux_group_members(pgid)
            if left:
                self.fail(f"{label}: process group {pgid} still has {left}")
        elif not self.wait_exit(proc, 10):
            self.fail(f"{label}: group leader {pgid} did not exit")
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.fail(f"{label}: group leader {pgid} could not be reaped")

    def run_all(self) -> None:
        # A second Ctrl-C must not abandon processes half way.
        Signals.ignore()
        while self.actions:
            label, action, _owner = self.actions.pop()
            try:
                action()
            except Exception as error:
                self.fail(f"{label}: {type(error).__name__}: {error}")


def linux_processes_under(base: Path) -> list[str]:
    """Live processes of this user whose HOME or AITP_HOME lies in `base`."""
    found = []
    prefix = str(base).rstrip("/") + "/"
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            environ = Path(f"/proc/{entry}/environ").read_bytes().split(b"\0")
            state = Path(f"/proc/{entry}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except OSError:
            continue
        if state == "Z":
            continue
        for item in environ:
            name, _, value = item.decode(errors="replace").partition("=")
            if name in ("HOME", "AITP_HOME") and value.startswith(prefix):
                found.append(f"pid {entry} {name}={value}")
                break
    return found


def verify_nothing_left(cleanup: Cleanup, base: Path) -> None:
    """Final check before the workspace is removed."""
    if IS_LINUX:
        left = linux_processes_under(base)
        if left:
            cleanup.fail(f"processes still use the workspace: {left}")
    else:
        cleanup.unverified.append(
            f"{sys.platform}: processes that left their group (e.g. a setsid background "
            "proxy) cannot be detected; check manually that none uses the workspace"
        )


def remove_tree(cleanup: Cleanup, path: Path) -> None:
    errors = []
    shutil.rmtree(path, onerror=lambda _f, p, e: errors.append(f"{p}: {e[1]}"))
    if errors or path.exists():
        cleanup.fail(f"could not remove {path}: {errors[:3]}")


# ------------------------------------------------------------- identities


class ProcessIdentity:
    """A Linux process pinned by pid + start time + executable + AITP_HOME."""

    def __init__(self, pid: int, start: str, exe: str, aitp_home: str | None) -> None:
        self.pid, self.start, self.exe, self.aitp_home = pid, start, exe, aitp_home

    @classmethod
    def read(cls, pid: int) -> "ProcessIdentity | None":
        if not IS_LINUX:
            return None
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            exe = os.readlink(f"/proc/{pid}/exe")
            environ = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
        except (OSError, IndexError):
            return None
        home = None
        for item in environ:
            if item.startswith(b"AITP_HOME="):
                home = item[len(b"AITP_HOME=") :].decode(errors="replace")
        # Field 22 of /proc/<pid>/stat (index 19 after the comm field).
        return cls(pid, fields[19], exe, home)

    def same(self, other: "ProcessIdentity | None") -> bool:
        return other is not None and (self.pid, self.start, self.exe, self.aitp_home) == (
            other.pid,
            other.start,
            other.exe,
            other.aitp_home,
        )

    def __str__(self) -> str:
        return f"pid={self.pid} start={self.start} exe={self.exe} AITP_HOME={self.aitp_home}"


class Gateway:
    def __init__(self, gateway_id: str, base: Path, cleanup: Cleanup, accept_keys) -> None:
        self.id = gateway_id
        self.log_path = base / f"gateway-{gateway_id}.jsonl"
        profile = base / f"gateway-{gateway_id}"
        make_profile(profile)
        command = [
            sys.executable,
            "-I",
            str(HERE / "mock_gateway.py"),
            "--id",
            gateway_id,
            "--port",
            "0",
            "--log",
            str(self.log_path),
        ]
        for key in accept_keys:
            command += ["--accept-key", key]
        stderr = open(profile / "stderr.log", "wb")
        self.proc = cleanup.spawn(
            f"gateway {gateway_id}",
            command,
            env=sanitized_env(profile),
            cwd=profile / "work",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=stderr,
            text=True,
        )
        stderr.close()
        box: list[str] = []
        reader = threading.Thread(target=lambda: box.append(self.proc.stdout.readline()), daemon=True)
        reader.start()
        reader.join(15)
        line = box[0] if box else ""
        if not line.startswith("READY port="):
            raise HarnessError(f"gateway {gateway_id} did not start: {line!r}")
        self.port = int(line.strip().split("=", 1)[1])
        self.url = f"http://127.0.0.1:{self.port}"

    def configure(self, **change) -> None:
        data = json.dumps(change).encode()
        request = urllib.request.Request(f"{self.url}/__e2e/config", data=data, method="POST")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        opener.open(request, timeout=5).read()

    def records(self) -> list[dict]:
        if not self.log_path.exists():
            return []
        return [json.loads(line) for line in self.log_path.read_text().splitlines() if line]

    def tagged(self, tag: str, event: str = "request") -> list[dict]:
        return [r for r in self.records() if r.get("tag") == tag and r["event"] == event]

    def by_id(self, request_id: int, event: str) -> list[dict]:
        return [r for r in self.records() if r.get("id") == request_id and r["event"] == event]

    def messages(self) -> list[dict]:
        """Requests to exactly /v1/messages (not count_tokens)."""
        return [r for r in self.records() if r["event"] == "request" and r["path"] == "/v1/messages"]


class Workspace:
    """A temporary user profile with its own AITP and Claude directories."""

    def __init__(self, base: Path, name: str, cleanup: Cleanup, mode: str) -> None:
        self.cleanup = cleanup
        self.mode = mode
        self.root = base / name
        make_profile(self.root)
        self.home = self.root / "home"
        self.aitp_home = self.home / ".aitp"
        self.claude_dir = self.home / ".claude"
        self.work = self.root / "work"
        self.shim_log = self.root / "service-manager-shim.log"
        self.foreground: subprocess.Popen | None = None
        self.foreground_binary: str | None = None
        self.last_binary: str | None = None
        self.background: list[ProcessIdentity] = []
        cleanup.push(f"proxy in {self.root}", self.stop_proxy)

    def env(self, **extra) -> dict:
        return sanitized_env(self.root, **extra)

    # -- files

    def config(self) -> dict:
        return json.loads((self.aitp_home / "config.json").read_text())

    def settings_env(self) -> dict:
        return json.loads((self.claude_dir / "settings.json").read_text()).get("env", {})

    def listen(self) -> str:
        return self.config()["listen"]

    def ca_path(self) -> str:
        return self.config()["ca_cert_path"]

    def session_key(self) -> str:
        """The credential a Claude Code session started now would send."""
        return self.settings_env()["CLAUDE_CODE_OAUTH_TOKEN"]

    # -- aitp commands

    def aitp(self, binary: str, *args: str, timeout: float = 60, **env) -> subprocess.CompletedProcess:
        result = self.cleanup.run(
            f"aitp {' '.join(args[:1])}",
            [binary, *args],
            timeout,
            env=self.env(**env),
            cwd=self.work,
        )
        self.last_binary = binary
        return result

    def init(self, binary: str, base_url: str, api_key: str, binary_updated: bool = False):
        """`aitp init` as the one-liner runs it. Background mode lets aitp
        start/refresh its own (non-systemd) background proxy; foreground
        mode skips the start and the harness runs `aitp` itself."""
        skip = "1" if self.mode == "foreground" else None
        result = self.aitp(
            binary,
            "init",
            "--base-url",
            base_url,
            "--api-key",
            api_key,
            AITP_SKIP_START=skip,
            AITP_BINARY_UPDATED="1" if binary_updated else None,
        )
        if result.returncode != 0:
            raise RuntimeError(f"aitp init failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")
        if self.mode == "background":
            if not wait_listening(self.listen(), 15):
                raise RuntimeError(f"proxy not listening on {self.listen()} after init")
            self.record_background()
        return result

    def record_background(self) -> None:
        """Pin the background proxy aitp started (cleanup fallback only
        signals exactly this process)."""
        pid = self.pidfile_pid()
        identity = ProcessIdentity.read(pid) if pid else None
        if identity and identity.aitp_home == str(self.aitp_home):
            if not any(identity.same(known) for known in self.background):
                self.background.append(identity)

    def pidfile_pid(self) -> int | None:
        """The background proxy's pid: the single service's state file
        (``service.pid``, one process for every environment) when the root
        uses it, else the per-environment ``aitp.pid``."""
        for name in ("service.pid", "aitp.pid"):
            try:
                return int(json.loads((self.aitp_home / name).read_text())["pid"])
            except (OSError, ValueError, KeyError, TypeError):
                continue
        return None

    def start_foreground(self, binary: str) -> None:
        log = open(self.root / "foreground-proxy.log", "ab")
        self.foreground = self.cleanup.spawn(
            f"foreground proxy in {self.root}",
            [binary],
            env=self.env(),
            cwd=self.work,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        log.close()
        self.foreground_binary = binary
        self.last_binary = binary
        if not wait_listening(self.listen(), 15):
            raise RuntimeError(f"foreground proxy not listening on {self.listen()}")

    def running_proxy(self) -> tuple[str | None, str]:
        """(realpath of the running proxy's executable, evidence)."""
        if not IS_LINUX:
            # The launch path is not evidence of the process that serves the
            # port, and the proxy does not report its own version.
            return None, f"unverifiable on {sys.platform} (no /proc/<pid>/exe)"
        if self.foreground is not None and not leader_exited(self.foreground):
            identity = ProcessIdentity.read(self.foreground.pid)
            if identity is None:
                return None, f"/proc/{self.foreground.pid}/exe unreadable"
            return identity.exe, f"/proc/{self.foreground.pid}/exe={identity.exe}"
        pid = self.pidfile_pid()
        identity = ProcessIdentity.read(pid) if pid else None
        if identity is None:
            return None, f"no readable process for pid file pid={pid}"
        if identity.aitp_home != str(self.aitp_home):
            return None, f"pid {pid} belongs to AITP_HOME={identity.aitp_home}"
        return identity.exe, f"/proc/{pid}/exe={identity.exe}"

    def restart_foreground(self, binary: str) -> None:
        """Foreground mode: what a user does after `init` (stop, start again)."""
        self.stop_foreground()
        self.start_foreground(binary)

    def stop_foreground(self) -> None:
        if self.foreground is not None:
            self.cleanup.stop_group("foreground proxy", self.foreground)
            self.foreground = None

    def stop_proxy(self) -> None:
        self.stop_foreground()
        if self.mode != "background" or not (self.aitp_home / "config.json").exists():
            return
        try:
            if self.last_binary and os.path.exists(self.last_binary):
                result = self.aitp(self.last_binary, "stop", timeout=30)
                if result.returncode != 0:
                    print(f"aitp stop exited {result.returncode}: {result.stderr.strip()[:200]}", file=sys.stderr)
        except (subprocess.TimeoutExpired, OSError) as error:
            print(f"aitp stop: {type(error).__name__}: {error}", file=sys.stderr)
        finally:
            # Always verify, whatever `aitp stop` did.
            self.kill_background_fallback()

    def kill_background_fallback(self) -> None:
        """Kill what is still running for this AITP_HOME: the proxies pinned
        after init, and (Linux) any live process whose environment has
        exactly AITP_HOME=<this workspace>, e.g. a background proxy that
        detached before its pid file was written."""
        for pinned in self.background:
            self.kill_pinned(pinned)
        if not IS_LINUX:
            return
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            found = ProcessIdentity.read(int(entry))
            if found is not None and found.aitp_home == str(self.aitp_home):
                self.kill_pinned(found)

    def kill_pinned(self, pinned: ProcessIdentity) -> None:
        """SIGKILL exactly `pinned` through a pidfd. Without pidfd_open (or if
        the identity no longer matches) nothing is killed and the cleanup is
        reported as failed."""
        current = ProcessIdentity.read(pinned.pid)
        if current is None or current.start != pinned.start:
            return  # gone (or the pid now belongs to another process)
        if not pinned.same(current) or pinned.aitp_home != str(self.aitp_home):
            self.cleanup.fail(f"pid {pinned.pid} no longer matches {pinned}; not killed")
            return
        if not hasattr(os, "pidfd_open"):
            self.cleanup.fail(f"{pinned} is still running and no pidfd is available; not killed")
            return
        try:
            pidfd = os.pidfd_open(pinned.pid)
        except ProcessLookupError:
            return
        try:
            # The pidfd now pins the process; re-check it is still the same one.
            if not pinned.same(ProcessIdentity.read(pinned.pid)):
                self.cleanup.fail(f"pid {pinned.pid} changed identity; not killed")
                return
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        except ProcessLookupError:
            return
        finally:
            os.close(pidfd)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            current = ProcessIdentity.read(pinned.pid)
            if current is None or current.start != pinned.start:
                print(f"cleanup: killed leftover background proxy {pinned}", file=sys.stderr)
                return
            time.sleep(0.05)
        self.cleanup.fail(f"background proxy {pinned} survived SIGKILL")

    def snapshot(self) -> dict:
        """Every entry under HOME without following symlinks: mode, size,
        sha256 for files, the target for links; JSON files redacted."""
        files = {}
        for directory, dirnames, filenames in os.walk(self.home, followlinks=False):
            for name in sorted(dirnames + filenames):
                path = Path(directory) / name
                info = os.lstat(path)
                rel = str(path.relative_to(self.home))
                if stat.S_ISLNK(info.st_mode):
                    files[rel] = {"symlink": os.readlink(path)}
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                if name.endswith(".lock") or name.endswith(".log"):
                    continue
                data = read_regular(path, self.root)
                if data is None:
                    files[rel] = {"error": "changed while reading or outside the workspace; not read"}
                    continue
                entry = {"mode": oct(info.st_mode & 0o777), "size": len(data), "sha256": sha256(data)}
                if name.endswith(".json") and name != "aitp.pid":
                    try:
                        entry["json"] = redact(json.loads(data))
                    except ValueError:
                        pass
                files[rel] = entry
        return dict(sorted(files.items()))


# ------------------------------------------------------------------ driver


class Response:
    def __init__(self) -> None:
        self.status = 0
        self.headers: dict[str, str] = {}
        self.body = b""
        self.events: list[tuple[float, str]] = []  # (time, event name)
        self.error: str | None = None
        self.complete = False  # read to the end without an error

    @property
    def gateway(self) -> str | None:
        return self.headers.get("x-e2e-gateway")

    @property
    def deltas(self) -> int:
        return sum(1 for _, name in list(self.events) if name == "content_block_delta")

    @property
    def completed_stream(self) -> bool:
        return self.complete and any(name == "message_stop" for _, name in self.events)

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None

    @property
    def text(self) -> str:
        out = []
        for block in self.body.decode(errors="replace").split("\n\n"):
            for line in block.splitlines():
                if line.startswith("data: "):
                    try:
                        data = json.loads(line[6:])
                    except ValueError:
                        continue
                    if data.get("type") == "content_block_delta":
                        out.append(data["delta"].get("text", ""))
        return "".join(out)

    def describe(self) -> str:
        return (
            f"status={self.status} gateway={self.gateway} deltas={self.deltas} "
            f"complete={'yes' if self.complete else 'no'} "
            f"message_stop={'yes' if self.completed_stream else 'no'} error={self.error}"
        )


def proxy_request(
    listen: str,
    ca_path: str,
    method: str,
    path: str,
    body: bytes | None,
    headers: dict,
    timeout: float = 30,
    response: Response | None = None,
) -> Response:
    """One request to https://api.anthropic.com through the AITP proxy
    (HTTP CONNECT), trusting only the AITP installation CA. `response` is
    filled while the body streams in."""
    response = response or Response()
    host, port = listen.rsplit(":", 1)
    context = ssl.create_default_context(cafile=ca_path)
    conn = http.client.HTTPSConnection(host, int(port), context=context, timeout=timeout)
    conn.set_tunnel(ANTHROPIC_HOST, 443)
    try:
        all_headers = {"host": ANTHROPIC_HOST, "anthropic-version": "2023-06-01", **headers}
        if body is not None:
            all_headers["content-type"] = "application/json"
        conn.request(method, path, body=body, headers=all_headers)
        resp = conn.getresponse()
        response.status = resp.status
        response.headers = {k.lower(): v for k, v in resp.getheaders()}
        pending = b""
        while True:
            chunk = resp.read1(65536)
            if not chunk:
                break
            response.body += chunk
            pending += chunk
            while b"\n\n" in pending:
                block, pending = pending.split(b"\n\n", 1)
                for line in block.split(b"\n"):
                    if line.startswith(b"event: "):
                        response.events.append((time.monotonic(), line[7:].decode()))
        # read1() returns b"" at an early EOF too: require the framing to be
        # satisfied (Content-Length fully read; chunked: the terminating
        # chunk was read, which closes the response).
        if resp.length:
            raise http.client.IncompleteRead(b"", resp.length)
        if resp.chunked and resp.fp is not None:
            raise http.client.IncompleteRead(b"")
        response.complete = True
    except Exception as error:  # evidence, not a crash
        response.error = f"{type(error).__name__}: {error}"
    finally:
        conn.close()
    return response


def bearer(key: str | None) -> dict:
    return {"authorization": f"Bearer {key}"} if key else {}


def gateway_evidence(record: dict | None) -> str:
    if not record:
        return "gateway log: no matching request"
    auth = record["headers"].get("authorization") or record["headers"].get("x-api-key")
    return (
        f"gateway {record['gateway']} log: {record['method']} {record['path']} "
        f"auth={auth} body_sha256={record['body_sha256'][:16]}"
    )


def auth_hash_of(record: dict | None) -> str | None:
    if not record:
        return None
    auth = record["headers"].get("authorization") or ""
    marker = "sha256="
    if marker not in auth:
        return None
    return auth.split(marker, 1)[1].rstrip(")")


def stream_cut(response: Response, end: dict) -> bool:
    """The known failure of a restart: the client's stream breaks before
    message_stop and the Gateway sees the peer go away."""
    return (
        response.status == 200
        and response.gateway == "A"
        and not response.completed_stream
        and response.error is not None
        and end.get("completed") is False
        and end.get("error") in ("BrokenPipeError", "ConnectionResetError")
    )


# ------------------------------------------------------------ Claude Code


class ClaudeSession:
    """`claude -p --input-format stream-json` in the workspace profile."""

    def __init__(self, ws: Workspace, binary: str, cleanup: Cleanup) -> None:
        self.cleanup = cleanup
        self.lines: list[dict] = []
        self.log = open(ws.root / "claude-session.jsonl", "a")
        self.proc = cleanup.spawn(
            "claude session",
            [binary, "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"],
            env=ws.env(DISABLE_AUTOUPDATER="1", DISABLE_TELEMETRY="1"),
            cwd=ws.work,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self.killed = False
        self.lock = threading.Lock()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        for line in self.proc.stdout:
            self.log.write(line)
            self.log.flush()
            try:
                item = json.loads(line)
            except ValueError:
                item = {"type": "raw", "text": line.rstrip()}
            with self.lock:
                self.lines.append(item)

    def send(self, text: str) -> None:
        message = {"type": "user", "message": {"role": "user", "content": text}}
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def results(self) -> list[dict]:
        with self.lock:
            return [item for item in self.lines if item.get("type") == "result"]

    def wait_result(self, number: int, timeout: float) -> dict | None:
        """The `number`-th result (1-based) if it arrives before the deadline."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            results = self.results()
            if len(results) >= number:
                return results[number - 1]
            if leader_exited(self.proc):
                self.reader.join(2)
                results = self.results()
                return results[number - 1] if len(results) >= number else None
            time.sleep(0.2)
        return None

    def close(self) -> str:
        """End the session; returns its exit evidence ('exit 0' is clean)."""
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        if not self.cleanup.wait_exit(self.proc, 20):
            self.killed = True
        # Kills what is left in the group, then reaps the leader.
        self.cleanup.stop_group("claude session", self.proc)
        self.reader.join(2)
        self.log.close()
        return f"exit {self.proc.returncode}" + (" (killed after 20 s)" if self.killed else "")

    @property
    def clean_exit(self) -> bool:
        return not self.killed and self.proc.returncode == 0


def short_result(result: dict | None) -> str:
    if not result:
        return "no result before the deadline"
    text = str(result.get("result", ""))[:160].replace("\n", " ")
    return f"subtype={result.get('subtype')} is_error={result.get('is_error')} result={text!r}"


def answered_with(result: dict | None, text: str) -> bool:
    return (
        bool(result)
        and result.get("subtype") == "success"
        and not result.get("is_error")
        and str(result.get("result", "")).strip() == text.strip()
    )


# --------------------------------------------------------------- scenarios


def ui_open(ws: Workspace, aitp: str, cleanup: Cleanup) -> dict:
    """`aitp ui` with the opener shims, the code from the launch file (the
    shim records its path) and the session exchange with the page's Origin,
    as the page does it. Returns what `ui_use` needs."""
    opened = ws.root / "opened.log"
    opened.unlink(missing_ok=True)
    log_path = ws.root / f"ui-{uuid.uuid4().hex[:6]}.log"
    log = open(log_path, "wb")
    label = f"aitp ui in {ws.root}"
    proc = cleanup.spawn(
        label,
        [aitp, "ui"],
        env=ws.env(),
        cwd=ws.work,
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    log.close()
    try:
        deadline = time.monotonic() + 20
        port = launch = None
        while time.monotonic() < deadline and not (port and launch):
            text = log_path.read_text(errors="replace")
            if text.startswith("http://127.0.0.1:"):
                port = int(text.split("\n", 1)[0].rsplit(":", 1)[1].strip("/"))
            if opened.exists() and opened.read_text().strip():
                launch = Path(opened.read_text().strip().splitlines()[-1])
            time.sleep(0.05)
        if not (port and launch):
            raise RuntimeError(f"aitp ui did not start: {log_path.read_text(errors='replace')[:300]}")
        code = launch.read_text().split("#k=", 1)[1].split('"', 1)[0]
        origin = f"http://127.0.0.1:{port}"

        def api(method: str, path: str, body=None, session=None, timeout=30):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
            headers = {"Host": f"127.0.0.1:{port}"}
            payload = None
            if body is not None:
                payload = json.dumps(body).encode()
                headers.update({"Origin": origin, "Content-Type": "application/json"})
            if session:
                headers["X-AITP-Session"] = session
            conn.request(method, path, body=payload, headers=headers)
            response = conn.getresponse()
            data = json.loads(response.read() or b"null")
            conn.close()
            return response.status, data

        # As the page does it: a hello for a short-lived challenge, then the
        # HMAC of the challenge keyed by the normalized code (the code
        # itself is never sent). The harness does not check the ECDSA
        # signatures (the browser script does).
        import base64
        import hmac

        def b64url(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).decode().rstrip("=")

        nonce = b64url(os.urandom(32))
        status, hello = api("POST", "/api/hello", {"nonce": nonce})
        if status != 200:
            raise RuntimeError(f"hello: HTTP {status} {hello}")
        challenge = hello["challenge"]
        normalized = code.replace("-", "").upper()
        proof = b64url(hmac.new(normalized.encode(), f"aitp-ui-code\n{challenge}\n{nonce}".encode(), hashlib.sha256).digest())
        status, data = api("POST", "/api/session", {"nonce": nonce, "challenge": challenge, "proof": proof})
        if status != 200:
            raise RuntimeError(f"session exchange: HTTP {status} {data}")
        return {"api": api, "session": data["session"], "proc": proc, "label": label}
    except BaseException:
        cleanup.stop_group(label, proc)
        raise


def ui_use(prepared: dict, cleanup: Cleanup, profile_name: str) -> str:
    """`GET /api/snapshot` for the baseline, then `POST
    /api/profiles/<id>/use`; the ui process is stopped afterwards."""
    api, session = prepared["api"], prepared["session"]
    try:
        status, snap = api("GET", "/api/snapshot", session=session)
        if status != 200 or snap.get("mode") != "ok":
            raise RuntimeError(f"snapshot: HTTP {status} mode={snap.get('mode') if snap else None}")
        target = [p for p in snap["profiles"] if p["name"] == profile_name]
        if len(target) != 1:
            raise RuntimeError(f"profile {profile_name} not in the snapshot")
        status, data = api(
            "POST",
            f"/api/profiles/{target[0]['id']}/use",
            {"baseline": snap["baseline"]},
            session=session,
        )
        if status != 200 or data.get("disk") != "committed" or data.get("proxy") != "applied":
            raise RuntimeError(f"ui switch: HTTP {status} {data}")
        return (
            f"aitp ui: POST /api/profiles/<{profile_name}>/use -> disk={data['disk']} "
            f"proxy={data['proxy']} revision={data['target']['revision']}"
        )
    finally:
        cleanup.stop_group(prepared["label"], prepared["proc"])


class Run:
    def __init__(self, args: argparse.Namespace, cleanup: Cleanup) -> None:
        self.args = args
        self.results = Results()
        self.cleanup = cleanup
        # `aitp ui` sessions made ready before a stream starts (by workspace).
        self.ui_prepared: dict[str, dict] = {}
        with Signals.critical():
            self.base = Path(tempfile.mkdtemp(prefix="aitp-e2e-", dir=args.tmp_root))
            if args.keep:
                cleanup.push("kept workspace", lambda: print(f"kept: {self.base}"))
            else:
                cleanup.push("temp dir", lambda: remove_tree(cleanup, self.base))
            # Runs after every process cleanup, just before the removal.
            cleanup.push("leftover check", lambda: verify_nothing_left(cleanup, self.base))
        self.base.chmod(0o700)
        print(f"workspace: {self.base}")
        # The harness's own profile: `--version` probes run in it too.
        self.profile = self.base / "harness"
        make_profile(self.profile)
        self.evidence_dir = self.make_evidence_dir()
        self.keys = {
            "A": f"sk-e2e-A-{uuid.uuid4().hex}",
            "B": f"sk-e2e-B-{uuid.uuid4().hex}",
            "A2": f"sk-e2e-A2-{uuid.uuid4().hex}",
        }
        self.gateway_a = Gateway("A", self.base, cleanup, [self.keys["A"], self.keys["A2"]])
        self.gateway_b = Gateway("B", self.base, cleanup, [self.keys["B"]])
        version = self.version(args.aitp)
        if version is None:
            raise HarnessError(f"{args.aitp} --version failed or printed nothing")
        print(f"aitp under test: {args.aitp} ({version})")
        print(f"gateway A: {self.gateway_a.url}  gateway B: {self.gateway_b.url}")
        print(f"proxy mode: {args.mode}")

    def make_evidence_dir(self) -> Path:
        if not self.args.evidence_dir:
            path = self.base / "evidence"
        else:
            path = Path(self.args.evidence_dir)
        try:
            path.mkdir(mode=0o700)  # new, private; never an existing directory
        except FileExistsError as error:
            raise HarnessError(f"--evidence-dir {path} already exists; give a new path") from error
        except FileNotFoundError as error:
            raise HarnessError(f"--evidence-dir {path}: parent directory missing") from error
        return path

    def version(self, binary: str) -> str | None:
        """`--version` output, or None if it fails or prints nothing."""
        try:
            result = self.cleanup.run(
                "version",
                [binary, "--version"],
                10,
                env=sanitized_env(self.profile),
                cwd=self.profile / "work",
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        out = result.stdout.strip()
        return out if result.returncode == 0 and out else None

    def workspace(self, name: str) -> Workspace:
        return Workspace(self.base, name, self.cleanup, self.args.mode)

    def bring_up(self, ws: Workspace, binary: str, base_url: str, key: str) -> None:
        ws.init(binary, base_url, key)
        if ws.mode == "foreground":
            ws.start_foreground(binary)

    def send(self, ws: Workspace, tag: str, method: str, path: str, body, key, extra=None):
        headers = {**bearer(key), "x-e2e-tag": tag, **(extra or {})}
        return proxy_request(ws.listen(), ws.ca_path(), method, path, body, headers)

    # ---------------------------------------------------------- scenario 1

    def scenario_baseline(self) -> None:
        name = "1 baseline"
        ws = self.workspace("baseline")
        self.bring_up(ws, self.args.aitp, self.gateway_a.url, self.keys["A"])
        key = ws.session_key()
        # With provider profiles the settings hold the local secret
        # (aitp-local-…), which the proxy replaces with A's key.
        profiles = key.startswith("aitp-local-")
        self.results.check(
            name,
            "settings.json gives Claude Code A's key (or the local secret) and the local proxy",
            (key == self.keys["A"] or profiles)
            and ws.settings_env().get("https_proxy") == f"http://{ws.listen()}",
            f"https_proxy={ws.settings_env().get('https_proxy')} listen={ws.listen()} "
            f"token sha256={key_hash(key)} expected={key_hash(self.keys['A'])}",
        )

        def body_ok(path: str, body: bytes | None, response: Response) -> bool:
            if path == "/v1/messages" and body is not None and b'"stream":true' in body:
                return response.completed_stream and response.text == expected_text("A", 4)
            data = response.json() if response.complete else None
            if not isinstance(data, dict):
                return False
            if path == "/v1/messages":
                return data.get("content", [{}])[0].get("text") == expected_text("A", 4)
            if path == "/v1/messages/count_tokens":
                return isinstance(data.get("input_tokens"), int)
            return bool(data.get("data"))

        cases = [
            ("POST /v1/messages stream", "POST", "/v1/messages", message_body(True)),
            ("POST /v1/messages non-stream", "POST", "/v1/messages", message_body(False)),
            ("POST /v1/messages/count_tokens", "POST", "/v1/messages/count_tokens", message_body(False)),
            ("GET /v1/models", "GET", "/v1/models", None),
        ]
        for label, method, path, body in cases:
            tag = f"baseline-{uuid.uuid4().hex[:8]}"
            response = self.send(ws, tag, method, path, body, key)
            records = self.gateway_a.tagged(tag)
            record = records[0] if records else None
            expected_sha = sha256(body or b"")
            ok = (
                response.status == 200
                and response.gateway == "A"
                and body_ok(path, body, response)
                and record is not None
                and record["body_sha256"] == expected_sha
                and auth_hash_of(record) == key_hash(self.keys["A"])
                and not self.gateway_b.tagged(tag)
            )
            self.results.check(
                name,
                f"{label} reaches A with A's key and identical bytes, full response read",
                ok,
                f"client: {response.describe()} sent_sha256={expected_sha[:16]}\n{gateway_evidence(record)}",
            )
        # A client without a credential: before provider profiles the proxy
        # adds the configured key; with them it refuses (401) and forwards
        # nothing.
        tag = f"baseline-noauth-{uuid.uuid4().hex[:8]}"
        response = self.send(ws, tag, "POST", "/v1/messages", message_body(False), None)
        records = self.gateway_a.tagged(tag)
        record = records[0] if records else None
        if profiles:
            self.results.check(
                name,
                "request without Authorization is refused (401), nothing forwarded",
                response.status == 401 and not records and not self.gateway_b.tagged(tag),
                f"client: {response.describe()}\n{gateway_evidence(record)}",
            )
        else:
            self.results.check(
                name,
                "request without Authorization gets A's configured key",
                response.status == 200
                and response.complete
                and isinstance(response.json(), dict)
                and record is not None
                and auth_hash_of(record) == key_hash(self.keys["A"]),
                f"client: {response.describe()}\n{gateway_evidence(record)}",
            )
        if self.args.claude:
            self.claude_baseline(ws)
        self.results.add(
            name,
            "service manager calls (shim, always fails)",
            "INFO",
            ws.shim_log.read_text() if ws.shim_log.exists() else "none",
        )
        ws.stop_proxy()

    def claude_baseline(self, ws: Workspace) -> None:
        name = "1 baseline (Claude Code)"
        before = len(self.gateway_a.messages())
        before_b = len(self.gateway_b.records())
        session = ClaudeSession(ws, self.args.claude, self.cleanup)
        session.send("Reply with the word ok.")
        result = session.wait_result(1, 120)
        exit_evidence = session.close()
        records = self.gateway_a.messages()[before:]
        auth_ok = bool(records) and all(auth_hash_of(r) == key_hash(self.keys["A"]) for r in records)
        self.results.check(
            name,
            "claude -p turn is answered by A with A's key, session exits 0",
            answered_with(result, expected_text("A", 4))
            and auth_ok
            and len(self.gateway_b.records()) == before_b
            and session.clean_exit,
            f"claude: {short_result(result)}; {exit_evidence}\n"
            f"A received {len(records)} /v1/messages request(s); "
            f"user-agents={sorted({r['headers'].get('user-agent', '') for r in records})}\n"
            + "\n".join(gateway_evidence(r) for r in records[:4]),
        )

    # ---------------------------------------------------------- scenario 6

    def scenario_multi(self) -> None:
        name = "6 multi-environment (one service)"
        if self.args.mode != "background":
            self.results.add(name, "two environments in one background service", "SKIP", "background mode only")
            return
        ws = self.workspace("multi")
        ws.init(self.args.aitp, self.gateway_a.url, self.keys["A"])
        project = ws.work / "project" / ".claude"
        project.mkdir(parents=True, mode=0o700)
        init_b = ws.aitp(
            self.args.aitp,
            "init",
            "--base-url",
            self.gateway_b.url,
            "--api-key",
            self.keys["B"],
            CLAUDE_CONFIG_DIR=str(project),
        )
        if not self.results.check(
            name,
            "init of a project environment (CLAUDE_CONFIG_DIR) succeeds",
            init_b.returncode == 0,
            f"exit {init_b.returncode}: {(init_b.stdout + init_b.stderr).strip()[-400:]}",
        ):
            ws.stop_proxy()
            return
        ws.record_background()
        environments = ws.aitp_home / "environments"
        ids = sorted(p.name for p in environments.iterdir() if p.name.startswith("claude-")) if environments.is_dir() else []
        try:
            registry = json.loads((ws.aitp_home / "services.json").read_text())
        except (OSError, ValueError):
            registry = {}
        listed = registry.get("environments", {})
        one_service = (
            len(ids) == 1
            and listed.get("default", {}).get("enabled") is True
            and listed.get(ids[0], {}).get("enabled") is True
            and (ws.aitp_home / "service.pid").exists()
            and not (ws.aitp_home / "aitp.pid").exists()
            and not (environments / ids[0] / "aitp.pid").exists()
        )
        if not self.results.check(
            name,
            "one background service serves both environments (registry + service.pid, no per-environment proxy)",
            one_service,
            f"environments={ids} registry={json.dumps(listed)} files={sorted(p.name for p in ws.aitp_home.iterdir())}",
        ):
            ws.stop_proxy()
            return
        env_id = ids[0]
        project_config = json.loads((environments / env_id / "config.json").read_text())
        b_listen, b_ca = project_config["listen"], project_config["ca_cert_path"]
        b_key = json.loads((project / "settings.json").read_text())["env"]["CLAUDE_CODE_OAUTH_TOKEN"]
        a_listen, a_ca, a_key = ws.listen(), ws.ca_path(), ws.session_key()
        chunks, delay_ms = 12, 400
        streams = {}
        for label, listen, ca, key, gateway in (
            ("A", a_listen, a_ca, a_key, self.gateway_a),
            ("B", b_listen, b_ca, b_key, self.gateway_b),
        ):
            tag = f"multi-{label}-{uuid.uuid4().hex[:8]}"
            response = Response()

            def stream(listen=listen, ca=ca, key=key, tag=tag, response=response) -> None:
                proxy_request(
                    listen,
                    ca,
                    "POST",
                    "/v1/messages",
                    message_body(True, "slow"),
                    {
                        **bearer(key),
                        "x-e2e-tag": tag,
                        "x-e2e-chunks": str(chunks),
                        "x-e2e-delay-ms": str(delay_ms),
                    },
                    timeout=60,
                    response=response,
                )

            thread = threading.Thread(target=stream, daemon=True)
            thread.start()
            streams[label] = (thread, response, tag, gateway)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not all(
            gateway.tagged(tag, "first_chunk") and response.deltas >= 2
            for _, response, tag, gateway in streams.values()
        ):
            time.sleep(0.05)
        in_flight = all(
            gateway.tagged(tag, "first_chunk") and 2 <= response.deltas < chunks and not response.complete
            for _, response, tag, gateway in streams.values()
        )
        if not self.results.check(
            name,
            "precondition: a stream from A (default) and one from B (project) are in flight",
            in_flight,
            "; ".join(f"{label}: {response.describe()}" for label, (_, response, _, _) in streams.items()),
        ):
            for thread, *_ in streams.values():
                thread.join(chunks * delay_ms / 1000 + 10)
            ws.stop_proxy()
            return
        stop = ws.aitp(self.args.aitp, "--environment", env_id, "stop")
        closed = not wait_listening(b_listen, 1)
        self.results.check(
            name,
            "`aitp --environment <project> stop` succeeds and closes only the project listener",
            stop.returncode == 0 and closed and wait_listening(a_listen, 1),
            f"exit {stop.returncode}: {(stop.stdout + stop.stderr).strip()[:300]}; project listener closed={closed}",
        )
        thread_a, response_a, tag_a, _ = streams["A"]
        thread_a.join(chunks * delay_ms / 1000 + 20)
        self.results.check(
            name,
            "the default environment's stream completes from A while the project environment stops",
            not thread_a.is_alive()
            and response_a.status == 200
            and response_a.gateway == "A"
            and response_a.completed_stream
            and response_a.text == expected_text("A", chunks),
            f"client: {response_a.describe()}",
        )
        thread_b, response_b, _, _ = streams["B"]
        thread_b.join(chunks * delay_ms / 1000 + 20)
        self.results.add(
            name,
            "the project stream during its stop (dispatched requests get 5 s)",
            "INFO",
            f"client: {response_b.describe()}",
        )
        start = ws.aitp(self.args.aitp, "--environment", env_id, "start")
        tag = f"multi-again-{uuid.uuid4().hex[:8]}"
        again = proxy_request(
            b_listen,
            b_ca,
            "POST",
            "/v1/messages",
            message_body(False),
            {**bearer(b_key), "x-e2e-tag": tag},
        )
        records = self.gateway_b.tagged(tag)
        self.results.check(
            name,
            "started again, the project environment answers from B with B's key",
            start.returncode == 0
            and again.status == 200
            and again.gateway == "B"
            and bool(records)
            and auth_hash_of(records[0]) == key_hash(self.keys["B"])
            and not self.gateway_a.tagged(tag),
            f"start exit {start.returncode}; client: {again.describe()}\n{gateway_evidence(records[0] if records else None)}",
        )
        status = ws.aitp(self.args.aitp, "status")
        self.results.add(name, "aitp status", "INFO", (status.stdout + status.stderr).strip()[:1500])
        ws.stop_proxy()

    # ---------------------------------------------------------- scenario 2

    def profile_support(self, ws: Workspace) -> tuple[str, str]:
        """('yes'|'unknown-command'|'error', evidence) for `aitp profile list`."""
        probe = ws.aitp(self.args.aitp, "profile", "list")
        output = (probe.stderr + probe.stdout).strip()
        if probe.returncode == 0:
            return "yes", output[:200]
        if "Unknown command: profile" in output:
            return "unknown-command", output.splitlines()[0]
        # Before the first init there is no provider store yet: exit 1 with
        # "run `aitp init` first" still means the command exists.
        if probe.returncode == 1 and "init` first" in output:
            return "yes", output[:200]
        return "error", f"exit {probe.returncode}: {output[:300]}"

    def ui_prepare(self, ws: Workspace) -> dict:
        """Before A's stream starts (so the switch itself is one request):
        `aitp provider add` for B, then the page's session (`ui_open`)."""
        add = ws.aitp(
            self.args.aitp,
            "provider",
            "add",
            "--name",
            "e2e-b",
            "--base-url",
            self.gateway_b.url,
            "--api-key",
            self.keys["B"],
        )
        if add.returncode != 0:
            raise RuntimeError(f"provider add failed: {add.returncode} {add.stderr.strip()[:200]}")
        return ui_open(ws, self.args.aitp, self.cleanup)

    def ui_use(self, prepared: dict, profile_name: str) -> str:
        return ui_use(prepared, self.cleanup, profile_name)

    def switch(self, strategy: str, ws: Workspace) -> str:
        """Point Claude Code at B; returns evidence (raises on failure)."""
        if strategy == "reinit":
            before = ws.listen()
            result = ws.init(self.args.aitp, self.gateway_b.url, self.keys["B"])
            if ws.mode == "foreground":
                ws.restart_foreground(self.args.aitp)
            lines = [l for l in (result.stdout + result.stderr).splitlines() if "proxy" in l.lower()]
            return f"aitp init (B); listen {before} -> {ws.listen()}; " + " | ".join(lines)
        if strategy == "ui":
            prepared = self.ui_prepared.pop(str(ws.root), None)
            if prepared is None:
                raise RuntimeError("the ui session was not prepared")
            return "aitp provider add + aitp ui (prepared before the stream) + " + self.ui_use(prepared, "e2e-b")
        # Provisional CLI shape from the plan (`aitp provider add`,
        # `aitp profile use`); adjust when the command lands.
        add = ws.aitp(
            self.args.aitp,
            "provider",
            "add",
            "--name",
            "e2e-b",
            "--base-url",
            self.gateway_b.url,
            "--api-key",
            self.keys["B"],
        )
        use = ws.aitp(self.args.aitp, "profile", "use", "e2e-b")
        # The running proxy applies the switch itself (hot switch), also the
        # harness's own foreground proxy: `profile use` must confirm it
        # (exit 0, "已切换到"), with nothing restarted.
        if add.returncode != 0 or use.returncode != 0 or "已切换到 e2e-b" not in use.stdout:
            raise RuntimeError(
                f"profile switch failed: add={add.returncode} {add.stderr.strip()[:200]} "
                f"use={use.returncode} {(use.stdout + use.stderr).strip()[:300]}"
            )
        return f"aitp provider add + profile use (exit {use.returncode}): {use.stdout.strip()[:200]}"

    def scenario_switch(self, strategy: str) -> None:
        name = f"2 switch ({strategy}, {self.args.mode})"
        ws = self.workspace(f"switch-{strategy}")
        support, evidence = self.profile_support(ws)
        # With provider profiles a session holds the local secret, which
        # follows any switch (also a re-init): B's key is on the wire.
        profiles = support == "yes"
        if strategy in ("profile-use", "ui"):
            if support == "unknown-command":
                self.results.add(name, "switch", "SKIP", f"this build has no `aitp profile`: {evidence}")
                return
            if support == "error":
                self.results.add(name, "`aitp profile list` works", "FAIL", evidence)
                return
        self.bring_up(ws, self.args.aitp, self.gateway_a.url, self.keys["A"])
        if strategy == "ui":
            try:
                self.ui_prepared[str(ws.root)] = self.ui_prepare(ws)
            except Exception as error:
                self.results.add(name, "aitp ui session", "FAIL", f"{type(error).__name__}: {error}")
                ws.stop_proxy()
                return
        # What a session started now holds: proxy address, CA and token.
        session_listen = ws.listen()
        session_key = ws.session_key()
        session_ca = ws.ca_path()
        tag = f"inflight-{uuid.uuid4().hex[:8]}"
        chunks, delay_ms = 12, 400
        response = Response()

        def stream() -> None:
            proxy_request(
                session_listen,
                session_ca,
                "POST",
                "/v1/messages",
                message_body(True, "slow"),
                {
                    **bearer(session_key),
                    "x-e2e-tag": tag,
                    "x-e2e-chunks": str(chunks),
                    "x-e2e-delay-ms": str(delay_ms),
                },
                timeout=60,
                response=response,
            )

        thread = threading.Thread(target=stream, daemon=True)
        thread.start()
        # Precondition: A has this request, chunks are out, the stream is open.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not (
            self.gateway_a.tagged(tag, "first_chunk") and response.deltas >= 2
        ):
            time.sleep(0.05)
        in_flight = (
            bool(self.gateway_a.tagged(tag, "first_chunk"))
            and 2 <= response.deltas < chunks
            and not self.gateway_a.tagged(tag, "response_end")
            and not response.complete
        )
        precondition = f"A first_chunk logged={bool(self.gateway_a.tagged(tag, 'first_chunk'))}; client {response.describe()}"
        if not self.results.check(name, "precondition: a stream from A is in flight", in_flight, precondition):
            thread.join(chunks * delay_ms / 1000 + 10)
            ws.stop_proxy()
            return
        switch_at = time.monotonic()
        before_switch = response.deltas
        try:
            how = self.switch(strategy, ws)
        except Exception as error:
            thread.join(chunks * delay_ms / 1000 + 10)
            self.results.add(name, "switch command", "FAIL", f"{type(error).__name__}: {error}")
            ws.stop_proxy()
            return
        after_switch = response.deltas
        self.results.add(
            name,
            "switch performed",
            "INFO",
            f"{how}\nswitch took {time.monotonic() - switch_at:.2f}s; A deltas when it returned={after_switch}/{chunks}",
        )
        if strategy == "ui":
            self.results.check(
                name,
                "A was still streaming when the switch was confirmed",
                after_switch < chunks and not response.complete,
                f"deltas before={before_switch} after={after_switch}/{chunks} complete={response.complete}",
            )
        thread.join(chunks * delay_ms / 1000 + 20)
        # Gateway A notices a vanished peer only at its next write.
        deadline = time.monotonic() + delay_ms / 1000 * 3
        while time.monotonic() < deadline and not self.gateway_a.tagged(tag, "response_end"):
            time.sleep(0.05)
        ends = self.gateway_a.tagged(tag, "response_end")
        end = ends[0] if ends else {}
        # Only `reinit` restarts the proxy (the default route changes while
        # Codex has no route of its own); `profile-use` is a hot switch and
        # every one of its checks is a hard requirement.
        gap = strategy == "reinit"
        stream_gap = gap
        foreground_reinit = gap and ws.mode == "foreground"
        self.results.check(
            name,
            "stream in flight during the switch completes from A",
            not thread.is_alive()
            and response.status == 200
            and response.gateway == "A"
            and response.completed_stream
            and response.text == expected_text("A", chunks),
            f"client: {response.describe()}; deltas before switch={before_switch}/{chunks}\n"
            f"gateway A: chunks_sent={end.get('chunks_sent')} completed={end.get('completed')} "
            f"error={end.get('error')}",
            gap=stream_gap,
            known_failure=stream_cut(response, end),
        )
        listen_now = ws.listen()
        moved = listen_now != session_listen
        self.results.check(
            name,
            "proxy address unchanged (running sessions keep working)",
            not moved,
            f"session proxy={session_listen} config now={listen_now}",
            # init sees the port held by a process that is not its managed
            # service and allocates another one.
            gap=foreground_reinit,
            known_failure=moved,
        )
        # The next request of the same session: same proxy address and the
        # token the session started with.
        next_tag = f"next-{uuid.uuid4().hex[:8]}"
        nxt = proxy_request(
            session_listen,
            session_ca,
            "POST",
            "/v1/messages",
            message_body(True, "next"),
            {**bearer(session_key), "x-e2e-tag": next_tag},
        )
        b_records = self.gateway_b.tagged(next_tag)
        a_records = self.gateway_a.tagged(next_tag)
        refused = moved and nxt.status == 0 and "ConnectionRefused" in str(nxt.error)
        self.results.check(
            name,
            "next request of the same session goes to B",
            bool(b_records) and not a_records,
            f"client: {nxt.describe()}\n{gateway_evidence((b_records or a_records or [None])[0])}",
            gap=foreground_reinit,
            known_failure=refused,
        )
        stale = (
            bool(b_records)
            and auth_hash_of(b_records[0]) == key_hash(self.keys["A"])
            and nxt.status == 401
            and nxt.gateway == "B"
        )
        self.results.check(
            name,
            "next request of the same session is accepted by B (B's key on the wire)",
            nxt.status == 200
            and nxt.gateway == "B"
            and nxt.completed_stream
            and bool(b_records)
            and auth_hash_of(b_records[0]) == key_hash(self.keys["B"]),
            f"session token sha256={key_hash(session_key)} (A={key_hash(self.keys['A'])}, "
            f"B={key_hash(self.keys['B'])}); B saw "
            f"{b_records[0]['headers'].get('authorization') if b_records else None}; status={nxt.status}",
            gap=(gap and not profiles) or foreground_reinit,
            known_failure=stale or (foreground_reinit and refused),
        )
        # A new session re-reads settings.json.
        listening = wait_listening(listen_now, 5)
        fresh_tag = f"fresh-{uuid.uuid4().hex[:8]}"
        fresh = (
            self.send(ws, fresh_tag, "POST", "/v1/messages", message_body(True, "fresh"), ws.session_key())
            if listening
            else Response()
        )
        records = self.gateway_b.tagged(fresh_tag)
        self.results.check(
            name,
            "a new session (re-reads settings.json) is answered by B with B's key",
            listening
            and fresh.status == 200
            and fresh.gateway == "B"
            and fresh.completed_stream
            and bool(records)
            and auth_hash_of(records[0]) == key_hash(self.keys["B"]),
            f"proxy listening on {listen_now} within 5 s: {listening}\n"
            f"client: {fresh.describe()}\n{gateway_evidence(records[0] if records else None)}",
        )
        if self.args.claude:
            self.claude_switch(strategy)
        ws.stop_proxy()

    def claude_switch(self, strategy: str) -> None:
        name = f"2 switch ({strategy}, {self.args.mode}, Claude Code)"
        ws = self.workspace(f"switch-{strategy}-claude")
        self.bring_up(ws, self.args.aitp, self.gateway_a.url, self.keys["A"])
        if strategy == "ui":
            try:
                self.ui_prepared[str(ws.root)] = self.ui_prepare(ws)
            except Exception as error:
                self.results.add(name, "aitp ui session", "FAIL", f"{type(error).__name__}: {error}")
                return
        chunks = 12
        self.gateway_a.configure(chunk_delay=0.5, chunks=chunks)
        self.gateway_b.configure(chunk_delay=0.0, chunks=4)
        a_before = len(self.gateway_a.messages())
        b_before = len(self.gateway_b.messages())
        session = ClaudeSession(ws, self.args.claude, self.cleanup)
        turn1 = turn2 = None
        b_after_turn1 = None
        request_id = None
        try:
            session.send("First turn: reply with anything.")
            # Precondition: this turn's /v1/messages reached A, its first
            # chunk is out, and the stream has not ended.
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                new = self.gateway_a.messages()[a_before:]
                if new and self.gateway_a.by_id(new[0]["id"], "first_chunk"):
                    request_id = new[0]["id"]
                    break
                time.sleep(0.1)
            time.sleep(1.2)
            in_flight = request_id is not None and not self.gateway_a.by_id(request_id, "response_end")
            if not self.results.check(
                name,
                "precondition: turn 1 is streaming from A",
                in_flight,
                f"A request id={request_id}; response_end logged="
                f"{bool(request_id and self.gateway_a.by_id(request_id, 'response_end'))}",
            ):
                return
            try:
                how = self.switch(strategy, ws)
            except Exception as error:
                self.results.add(name, "switch command", "FAIL", f"{type(error).__name__}: {error}")
                return
            self.results.add(name, "switch performed during turn 1", "INFO", how)
            # Claude Code retries a broken stream with backoff (up to ~4 min
            # when the old proxy port refuses connections).
            turn1 = session.wait_result(1, 300)
            b_after_turn1 = len(self.gateway_b.messages())
            if turn1 is not None:
                session.send("Second turn: reply with anything.")
                turn2 = session.wait_result(2, 120)
        finally:
            exit_evidence = session.close()
            self.gateway_a.configure(chunk_delay=0.0, chunks=4)
        end = (self.gateway_a.by_id(request_id, "response_end") or [{}])[0]
        # profile-use is a hot switch: turn 1 must finish from A.
        gap = strategy == "reinit"
        # The known failure: A's stream to the proxy was cut by the restart AND
        # the client's own turn-1 result shows the known retry outcome: the
        # retry answered by B (background: same port) or ECONNREFUSED on the
        # old port (foreground: init moved the port). A timeout or any other
        # result is FAIL.
        cut = end.get("completed") is False and end.get("error") in ("BrokenPipeError", "ConnectionResetError")
        retried_to_b = answered_with(turn1, expected_text("B", 4))
        refused = bool(turn1) and bool(turn1.get("is_error")) and "ECONNREFUSED" in str(turn1.get("result"))
        known = cut and (retried_to_b if ws.mode == "background" else refused)
        self.results.check(
            name,
            "turn 1 (streaming during the switch) is A's complete answer",
            answered_with(turn1, expected_text("A", chunks)),
            f"turn 1: {short_result(turn1)}\nA stream end: {end}",
            gap=gap,
            known_failure=known,
        )
        b_all = self.gateway_b.messages()
        if b_after_turn1 is not None:
            self.results.add(
                name,
                "turn 1 requests that reached B (client retries after the cut)",
                "INFO",
                "\n".join(gateway_evidence(r) for r in b_all[b_before:b_after_turn1]) or "none",
            )
        b_records = b_all[b_after_turn1:] if b_after_turn1 is not None else []
        self.results.check(
            name,
            "turn 2 of the same session is answered by B with B's key, session exits 0",
            answered_with(turn2, expected_text("B", 4))
            and bool(b_records)
            and all(auth_hash_of(r) == key_hash(self.keys["B"]) for r in b_records)
            and session.clean_exit,
            f"turn 2: {short_result(turn2)}; session {exit_evidence}\nB received {len(b_records)} request(s)\n"
            + "\n".join(gateway_evidence(r) for r in b_records[:4]),
        )
        ws.stop_proxy()

    # ---------------------------------------------------------- scenario 3

    def scenario_rollback(self) -> None:
        name = "3 rollback drill"
        old, new = self.args.old_aitp, self.args.aitp
        if not old:
            self.results.add(name, "old -> new -> old -> new", "SKIP", "no --old-aitp given")
            return
        old_sha, new_sha = file_sha256(old), file_sha256(new)
        old_version, new_version = self.version(old), self.version(new)
        # --allow-same-version: an unreleased build that still carries the
        # last release's version (main before its "Version" commit); the
        # files must still differ.
        same_ok = self.args.allow_same_version
        if not self.results.check(
            name,
            "old and new binaries differ (sha256 and --version"
            + (", or the same --version with --allow-same-version)" if same_ok else ")"),
            old_sha != new_sha
            and old_version is not None
            and new_version is not None
            and (old_version != new_version or same_ok),
            f"old {old_version} sha256={old_sha[:16]}; new {new_version} sha256={new_sha[:16]}",
        ):
            return
        ws = self.workspace("rollback")
        steps = [
            ("1-old", old, self.keys["A"]),
            ("2-new", new, self.keys["A"]),
            ("3-old-newkey", old, self.keys["A2"]),
            ("4-new", new, self.keys["A2"]),
        ]
        snapshots = []
        previous_binary = None
        for label, binary, key in steps:
            updated = previous_binary is not None and binary != previous_binary
            if ws.mode == "foreground":
                ws.stop_foreground()  # rollback order from the plan: stop, init, start
            ws.init(binary, self.gateway_a.url, key, binary_updated=updated)
            if ws.mode == "foreground":
                ws.start_foreground(binary)
            previous_binary = binary
            exe, exe_evidence = ws.running_proxy()
            ca_path = ws.ca_path()
            snap = {
                "step": label,
                "binary": binary,
                "role": "old" if binary == old else "new",
                "version": old_version if binary == old else new_version,
                "proxy_exe": exe,
                "listen": ws.listen(),
                "ca_path": ca_path,
                # Only a CA inside this workspace counts; never read elsewhere.
                "ca_sha256": (lambda data: sha256(data) if data is not None else None)(
                    read_regular(ca_path, ws.root)
                ),
                "files": ws.snapshot(),
            }
            snapshots.append(snap)
            write_private(self.evidence_dir / f"rollback-{label}.json", json.dumps(snap, indent=2))
            tag = f"rollback-{label}-{uuid.uuid4().hex[:6]}"
            response = self.send(ws, tag, "POST", "/v1/messages", message_body(True), ws.session_key())
            records = self.gateway_a.tagged(tag)
            self.results.check(
                name,
                f"step {label} ({snap['role']} {snap['version']}): request reaches A with this step's key",
                response.status == 200
                and response.completed_stream
                and bool(records)
                and auth_hash_of(records[0]) == key_hash(key),
                f"client: {response.describe()}\n{gateway_evidence(records[0] if records else None)}",
            )
            evidence = (
                f"init binary={os.path.realpath(binary)}; running: {exe_evidence} "
                f"(AITP_BINARY_UPDATED={'1' if updated else 'unset'})"
            )
            if IS_LINUX:
                self.results.check(
                    name,
                    f"step {label}: the running proxy is the binary that ran init",
                    exe is not None and exe == os.path.realpath(binary),
                    evidence,
                )
            else:
                self.results.add(name, f"step {label}: running proxy binary", "INFO", evidence)
            self.store_hooks(label, snap)
        first = snapshots[0]
        for snap in snapshots[1:]:
            self.results.check(
                name,
                f"{snap['step']}: CA (own path + digest) and listen port unchanged since step 1",
                first["ca_sha256"] is not None
                and snap["ca_sha256"] == first["ca_sha256"]
                and snap["ca_path"] == first["ca_path"]
                and snap["listen"] == first["listen"],
                f"CA {first['ca_path']} {str(first['ca_sha256'])[:16]} -> {snap['ca_path']} "
                f"{str(snap['ca_sha256'])[:16]}; listen {first['listen']} -> {snap['listen']}",
            )
        for before, after in zip(snapshots, snapshots[1:]):
            added = sorted(set(after["files"]) - set(before["files"]))
            removed = sorted(set(before["files"]) - set(after["files"]))
            changed = sorted(
                path
                for path in set(before["files"]) & set(after["files"])
                if before["files"][path] != after["files"][path] and path != ".aitp/aitp.pid"
            )
            self.results.add(
                name,
                f"files {before['step']} -> {after['step']}",
                "INFO",
                f"added={added}\nremoved={removed}\nchanged={changed}",
            )
        self.results.add(name, "evidence", "INFO", f"snapshots in {self.evidence_dir}")
        ws.stop_proxy()

    # ---------------------------------------------------------- scenario 5

    def scenario_upgrade_session(self) -> None:
        """upgrade_with_running_session_follows_switch: a Claude Code session
        started on the old binary keeps running across the upgrade (the new
        binary re-runs init, as setup.sh does), and after `aitp profile use`
        its next turn reaches B with B's key."""
        name = "5 upgrade with a running session"
        old, new, claude = self.args.old_aitp, self.args.aitp, self.args.claude
        if not old or not claude:
            self.results.add(name, "session follows the switch", "SKIP", "needs --old-aitp and --claude")
            return
        if self.profile_support(self.workspace("upgrade-probe"))[0] != "yes":
            self.results.add(name, "session follows the switch", "SKIP", "this build has no `aitp profile`")
            return
        ws = self.workspace("upgrade-session")
        self.bring_up(ws, old, self.gateway_a.url, self.keys["A"])
        self.gateway_a.configure(chunk_delay=0.0, chunks=4)
        self.gateway_b.configure(chunk_delay=0.0, chunks=4)
        a0 = len(self.gateway_a.messages())
        b0 = len(self.gateway_b.messages())
        session = ClaudeSession(ws, claude, self.cleanup)
        turn1 = turn2 = turn3 = turn4 = None
        token = ""
        use = None
        marks = {}
        try:
            session.send("Turn 1: reply with anything.")
            turn1 = session.wait_result(1, 120)
            marks["a1"] = len(self.gateway_a.messages())
            if turn1 is not None:
                if ws.mode == "foreground":
                    ws.stop_foreground()
                ws.init(new, self.gateway_a.url, self.keys["A"], binary_updated=True)
                if ws.mode == "foreground":
                    ws.start_foreground(new)
                marks["upgraded_at"] = time.monotonic()
                token = ws.session_key()
                session.send("Turn 2: reply with anything.")
                turn2 = session.wait_result(2, 120)
                marks["a2"] = len(self.gateway_a.messages())
            if turn2 is not None:
                ws.aitp(
                    new, "provider", "add", "--name", "e2e-b", "--base-url", self.gateway_b.url,
                    "--api-key", self.keys["B"],
                )
                use = ws.aitp(new, "profile", "use", "e2e-b")
                marks["b2"] = len(self.gateway_b.messages())
                marks["a2b"] = len(self.gateway_a.messages())
                # Right after the switch (within Claude Code's settings
                # re-read moment, observed on 2.1.326): the session may
                # still send the old key. It must then reach only A, with
                # A's key, through its legacy grant; with the secret it
                # reaches B with B's key. Nothing else.
                marks["turn3_after"] = time.monotonic() - marks["upgraded_at"]
                session.send("Turn 3: reply with anything.")
                turn3 = session.wait_result(3, 120)
                marks["a3"] = len(self.gateway_a.messages())
                marks["b3"] = len(self.gateway_b.messages())
                # After the moment: the session holds the secret and
                # follows the switch.
                settle = UPGRADE_SETTLE_S - (time.monotonic() - marks["upgraded_at"])
                if settle > 0:
                    time.sleep(settle)
                marks["turn4_after"] = time.monotonic() - marks["upgraded_at"]
                session.send("Turn 4: reply with anything.")
                turn4 = session.wait_result(4, 120)
                marks["a4"] = len(self.gateway_a.messages())
        finally:
            exit_evidence = session.close()
        a_msgs, b_msgs = self.gateway_a.messages(), self.gateway_b.messages()
        turn1_records = a_msgs[a0:marks.get("a1", a0)]
        self.results.check(
            name,
            "turn 1 (old binary) is answered by A with A's key",
            answered_with(turn1, expected_text("A", 4))
            and bool(turn1_records)
            and all(auth_hash_of(r) == key_hash(self.keys["A"]) for r in turn1_records),
            f"turn 1: {short_result(turn1)}\n" + "\n".join(gateway_evidence(r) for r in turn1_records[:4]),
        )
        self.results.check(
            name,
            "after the upgrade settings.json holds the local secret",
            token.startswith("aitp-local-"),
            f"token sha256={key_hash(token) if token else None}",
        )
        turn2_records = a_msgs[marks.get("a1", a0):marks.get("a2", a0)]
        self.results.check(
            name,
            "turn 2 (same session, new binary) is answered by A with A's key",
            answered_with(turn2, expected_text("A", 4))
            and bool(turn2_records)
            and all(auth_hash_of(r) == key_hash(self.keys["A"]) for r in turn2_records),
            f"turn 2: {short_result(turn2)}\n" + "\n".join(gateway_evidence(r) for r in turn2_records[:4]),
        )
        use_text = ((use.stdout + use.stderr) if use else "").strip()
        self.results.check(
            name,
            "`aitp profile use e2e-b` is applied by the running proxy (exit 0)",
            use is not None and use.returncode == 0 and "已切换到 e2e-b" in use.stdout,
            f"exit {use.returncode if use else None}: {use_text[:300]}",
        )
        # Turn 3: sent right after the switch.
        turn3_b = b_msgs[marks.get("b2", b0):marks.get("b3", b0)]
        turn3_a = a_msgs[marks.get("a2b", a0):marks.get("a3", a0)]
        self.results.check(
            name,
            "turn 3 right after the switch: the old key reaches only A (A's key), the secret only B (B's key)",
            turn3 is not None
            and (
                answered_with(turn3, expected_text("A", 4)) or answered_with(turn3, expected_text("B", 4))
            )
            and bool(turn3_a or turn3_b)
            and all(auth_hash_of(r) == key_hash(self.keys["A"]) for r in turn3_a)
            and all(auth_hash_of(r) == key_hash(self.keys["B"]) for r in turn3_b),
            f"turn 3: {short_result(turn3)}; sent {marks.get('turn3_after', 0):.1f} s after the upgrade\n"
            f"A received {len(turn3_a)}, B received {len(turn3_b)} request(s)\n"
            + "\n".join(gateway_evidence(r) for r in (turn3_a + turn3_b)[:4]),
        )
        # Turn 4: after Claude Code's settings re-read moment.
        turn4_b = b_msgs[marks.get("b3", b0):]
        turn4_a = a_msgs[marks.get("a3", a0):marks.get("a4", a0)]
        self.results.check(
            name,
            "turn 4 (after the re-read moment) is answered by B with B's key, session exits 0",
            answered_with(turn4, expected_text("B", 4))
            and bool(turn4_b)
            and all(auth_hash_of(r) == key_hash(self.keys["B"]) for r in turn4_b)
            and not turn4_a
            and session.clean_exit,
            f"turn 4: {short_result(turn4)}; session {exit_evidence}; sent "
            f"{marks.get('turn4_after', 0):.1f} s after the upgrade\n"
            f"B received {len(turn4_b)}, A received {len(turn4_a)} request(s) during turn 4\n"
            + "\n".join(gateway_evidence(r) for r in (turn4_b + turn4_a)[:4]),
        )
        ws.stop_proxy()

    def store_hooks(self, label: str, snap: dict) -> None:
        """TODO(profiles PR): assert the provider catalogue, Codex config and
        compatibility projection (config.json api_key / providers.claude)
        survive each rollback step once the new store files exist."""
        return None

    # ------------------------------------------------------------------ main

    def run(self) -> int:
        if "1" in self.args.scenarios:
            self.scenario_baseline()
        if "2" in self.args.scenarios:
            strategies = ["reinit", "profile-use", "ui"] if self.args.switch == "all" else [self.args.switch]
            for strategy in strategies:
                self.scenario_switch(strategy)
        if "3" in self.args.scenarios:
            self.scenario_rollback()
        if "5" in self.args.scenarios:
            self.scenario_upgrade_session()
        if "6" in self.args.scenarios:
            self.scenario_multi()
        counts = self.results.summary()
        print("\nsummary: " + " ".join(f"{k}={v}" for k, v in counts.items()))
        checks = sum(counts[s] for s in ("PASS", "FAIL", "XFAIL", "XPASS"))
        if checks == 0:
            print("no check ran", file=sys.stderr)
            return 1
        failed = counts["FAIL"] + (counts["XFAIL"] if self.args.strict else 0)
        return 1 if failed else 0


def parse_scenarios(value: str) -> list[str]:
    items = [item.strip() for item in value.split(",") if item.strip()]
    unknown = [item for item in items if item not in SCENARIOS]
    if not items or unknown:
        raise argparse.ArgumentTypeError(
            f"choose from {','.join(SCENARIOS)} (scenario 4 is the manual procedure in README.md); got {value!r}"
        )
    return items


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--aitp", required=True, help="aitp binary under test")
    parser.add_argument("--old-aitp", help="older aitp binary for the rollback drill (scenario 3)")
    parser.add_argument("--claude", help="real Claude Code binary as a second driver (optional)")
    parser.add_argument(
        "--mode",
        choices=("background", "foreground"),
        default="background" if IS_LINUX else "foreground",
        help="background: aitp starts its own background proxy (Linux only); "
        "foreground: AITP_SKIP_START=1 and the harness runs `aitp` itself",
    )
    parser.add_argument("--switch", choices=("reinit", "profile-use", "ui", "all"), default="all")
    parser.add_argument("--scenarios", type=parse_scenarios, default=list(SCENARIOS), help="comma list of 1,2,3,5,6")
    parser.add_argument("--strict", action="store_true", help="XFAIL (known gaps) also fail the run")
    parser.add_argument(
        "--allow-same-version",
        action="store_true",
        help="scenario 3: accept a new binary with the old --version (an unreleased build)",
    )
    parser.add_argument("--keep", action="store_true", help="keep the temp workspace")
    parser.add_argument("--evidence-dir", help="new directory for rollback snapshots (kept; must not exist)")
    parser.add_argument("--tmp-root", help="where to create the workspace (exec-capable filesystem)")
    args = parser.parse_args(argv)
    for attr in ("aitp", "old_aitp", "claude"):
        value = getattr(args, attr)
        if value:
            value = os.path.abspath(value)
            if not (os.path.isfile(value) and os.access(value, os.X_OK)):
                parser.error(f"--{attr.replace('_', '-')}: not an executable file: {value}")
            setattr(args, attr, value)
    if args.mode == "background" and not IS_LINUX:
        parser.error("background mode needs Linux (elsewhere aitp would start a launchd/Windows service)")

    Signals.install()
    cleanup = Cleanup()
    status = 0
    try:
        status = Run(args, cleanup).run()
    except KeyboardInterrupt:
        print("interrupted; cleaning up", file=sys.stderr)
        status = 130
    except HarnessError as error:
        print(f"harness: {error}", file=sys.stderr)
        status = 2
    finally:
        cleanup.run_all()
    if cleanup.failures:
        print(f"cleanup failed ({len(cleanup.failures)}): see CLEANUP FAILED lines", file=sys.stderr)
        return 3 if status in (0, 1) else status
    if cleanup.unverified and status == 0:
        for item in dict.fromkeys(cleanup.unverified):
            print(f"CLEANUP UNVERIFIED: {item}", file=sys.stderr)
        return 4
    return status


if __name__ == "__main__":
    sys.exit(main())
