#!/usr/bin/env python3
"""Container side of the 0.2.1 legacy-layout harness (see README.md).

Runs as root inside the disposable container that ``harness.py run``
starts. It creates one ordinary OS user, installs the real 0.2.1 program
in that user's home, creates environments with it, lets its services run,
then puts the candidate program in place and runs one scenario, writing
evidence under /evidence. Never run it on a workstation: it creates users
and starts and stops services. It refuses to run outside a container that
``harness.py`` started.

Standard library only; run with ``python3 -I``.

Adding a scenario (PR3b, rev 6.1 migration matrix #1-#13): write a function
``def scenario_xxx(ctx: Ctx) -> None`` that drives the building blocks of
``Ctx`` (``prepare``, ``install``, ``init_env``, ``stop_env``,
``observe``, ``expect_serving``, ``expect_same_services``, ``reboot``,
``aitp``, ``aitp_background``) and records checks with ``ctx.check``;
register it in ``SCENARIOS`` with its matrix number and modes.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import pwd
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

USER = "legacyuser"
GATEWAY_PORT = 18080
KIT = Path("/kit")
RELEASE = Path("/opt/aitp/release-0.2.1")  # published v0.2.1 files (harness.py fetch)
LEGACY = RELEASE / "aitp-linux-x86_64"
CANDIDATE = Path("/opt/aitp/candidate")
SETUP_SCRIPT = Path("/kit/scripts/setup.sh")  # this branch's one-liner script
EVIDENCE = Path("/evidence")
GATEWAY_LOG = EVIDENCE / "gateway.jsonl"
UNIT_PREFIX = "aitp"
SUPERVISOR_UNIT = "aitp-service.service"
ONLINE_BASE = "https://github.com/2742zdz/AITP/releases/download/v0.2.1"
LOCAL_SECRET = re.compile(r"aitp-local-[A-Za-z0-9_\-]+")


class Pending(Exception):
    """The scenario needs code that does not exist yet (PR3b)."""


class Failed(Exception):
    """A precondition failed; the scenario cannot go on."""


@dataclass(frozen=True)
class EnvSpec:
    """One environment as the user creates it with 0.2.1."""

    name: str  # harness name: default, claude, codex
    family: str  # claude | codex
    variable: str | None  # product variable that selects it, None = default
    product: str  # product directory relative to HOME
    init: str  # init | init-codex
    key: str  # Gateway key given to init


ENVIRONMENTS = {
    "default": EnvSpec("default", "claude", None, ".claude", "init", "sk-" + "legacy-default-0001"),
    "claude": EnvSpec("claude", "claude", "CLAUDE_CONFIG_DIR", "projects/claude-a", "init", "sk-" + "legacy-claude-0002"),
    "codex": EnvSpec("codex", "codex", "CODEX_HOME", "projects/codex-a", "init-codex", "sk-" + "legacy-codex-0003"),
}

# Files the migration must never change, per environment family.
PROTECTED = {
    "claude": ["settings.json", ".claude.json"],
    "codex": ["config.toml", "auth.json", ".env"],
}


def sha256_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return None


def digest24(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:24]


# ------------------------------------------------------------ probe (as user)


def probe() -> dict:
    """Runs as the test user (root in the container cannot read another
    user's /proc/<pid>/exe, environ or fd without CAP_SYS_PTRACE): every
    aitp process of this user, its running image, and the listening
    sockets it holds."""
    uid = os.getuid()
    processes = []
    inode_owner: dict[str, int] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        base = Path("/proc") / entry
        try:
            if base.stat().st_uid != uid:
                continue
            argv = [a.decode(errors="replace") for a in (base / "cmdline").read_bytes().split(b"\0") if a]
            exe = os.readlink(base / "exe")
            stat = (base / "stat").read_text()
        except OSError:
            continue
        for fd in (base / "fd").iterdir() if (base / "fd").exists() else []:
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith("socket:["):
                inode_owner.setdefault(target[8:-1], pid)
        if not argv or not (Path(argv[0]).name.startswith("aitp") or Path(exe.removesuffix(" (deleted)")).name.startswith("aitp")):
            continue
        fields = stat[stat.rfind(")") + 2:].split()
        try:
            environ = (base / "environ").read_bytes().split(b"\0")
        except OSError:
            environ = []
        env = {}
        for item in environ:
            key, _, value = item.decode(errors="replace").partition("=")
            if key in ("AITP_HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "INVOCATION_ID"):
                env[key] = value
        try:
            image_sha256 = hashlib.sha256((base / "exe").read_bytes()).hexdigest()
        except OSError:
            image_sha256 = None
        processes.append({
            "pid": pid,
            "ppid": int(fields[1]),
            "state": fields[0],
            "start_ticks": int(fields[19]),
            "argv": argv,
            "exe": exe,
            "image_sha256": image_sha256,
            "env": env,
        })
    listeners = []
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(table).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if parts[3] != "0A":  # LISTEN
                continue
            address, port = parts[1].rsplit(":", 1)
            listeners.append({
                "port": int(port, 16),
                "address_hex": address,
                "inode": parts[9],
                "pid": inode_owner.get(parts[9]),
            })
    return {"uid": uid, "processes": sorted(processes, key=lambda p: p["pid"]), "listeners": listeners}


# ---------------------------------------------------------------- context


@dataclass
class Ctx:
    mode: str  # systemd | plain
    scenario: str
    user: pwd.struct_passwd | None = None
    results: list = field(default_factory=list)
    snapshots: int = 0
    gateway: subprocess.Popen | None = None
    created: list = field(default_factory=list)  # environment names
    known_units: set = field(default_factory=set)  # every unit name seen so far

    # ------------------------------------------------------------ paths
    @property
    def home(self) -> Path:
        assert self.user is not None
        return Path(self.user.pw_dir)

    @property
    def root(self) -> Path:
        return self.home / ".aitp"

    @property
    def program(self) -> Path:
        return self.home / ".local" / "bin" / "aitp"

    def product_dir(self, name: str) -> Path:
        return self.home / ENVIRONMENTS[name].product

    def env_dir(self, name: str) -> Path:
        """0.2.1 `product_directory` (environment_scope.rs:182-201): the
        default environment is the root; a product variable that names
        another directory selects `environments/<family>-<24hex>`, the hex
        being sha256 of the normalized product directory."""
        spec = ENVIRONMENTS[name]
        if spec.variable is None:
            return self.root
        return self.root / "environments" / f"{spec.family}-{digest24(str(self.product_dir(name)))}"

    def unit_name(self, name: str) -> str:
        """0.2.1 `service_name` + `service_suffix_for` (environment_scope.rs:
        407-414, 529-535): the suffix is sha256 of the environment
        directory (not of the product directory)."""
        directory = self.env_dir(name)
        suffix = "" if directory == self.root else f"-{digest24(str(directory))}"
        return f"{UNIT_PREFIX}{suffix}.service"

    def selector_env(self, name: str) -> dict:
        spec = ENVIRONMENTS[name]
        return {} if spec.variable is None else {spec.variable: str(self.product_dir(name))}

    def config(self, name: str) -> dict:
        return json.loads((self.env_dir(name) / "config.json").read_text())

    # ------------------------------------------------------------ recording
    def log(self, text: str) -> None:
        print(text, flush=True)

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        status = "PASS" if ok else "FAIL"
        self.results.append({"check": name, "status": status, "detail": detail})
        self.log(f"[{status}] {name}" + (f": {detail}" if detail else ""))
        return ok

    def info(self, name: str, detail: str) -> None:
        self.results.append({"check": name, "status": "INFO", "detail": detail})
        self.log(f"[INFO] {name}: {detail}")

    def redact(self, text: str) -> str:
        for spec in ENVIRONMENTS.values():
            text = text.replace(spec.key, f"<key:{spec.name}>")
        return LOCAL_SECRET.sub("aitp-local-<redacted>", text)

    # ------------------------------------------------------------ processes
    def user_env(self, extra: dict | None = None) -> dict:
        assert self.user is not None
        env = {
            "HOME": str(self.home),
            "USER": self.user.pw_name,
            "LOGNAME": self.user.pw_name,
            "PATH": f"{self.home}/.local/bin:/usr/local/bin:/usr/bin:/bin",
            "LANG": "C.UTF-8",
        }
        if self.mode == "systemd":
            runtime = f"/run/user/{self.user.pw_uid}"
            env["XDG_RUNTIME_DIR"] = runtime
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={runtime}/bus"
        env.update(extra or {})
        return env

    def user_command(self, argv: list[str], extra: dict | None = None) -> list[str]:
        assert self.user is not None
        pairs = [f"{k}={v}" for k, v in self.user_env(extra).items()]
        return ["runuser", "-u", self.user.pw_name, "--", "env", "-i", *pairs, *argv]

    def run_user(self, argv: list[str], extra: dict | None = None, timeout: float = 90,
                 label: str | None = None) -> subprocess.CompletedProcess:
        started = time.time()
        try:
            result = subprocess.run(self.user_command(argv, extra), capture_output=True, text=True,
                                    timeout=timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as error:
            text = lambda value: value.decode(errors="replace") if isinstance(value, bytes) else (value or "")  # noqa: E731
            result = subprocess.CompletedProcess(argv, 124, text(error.stdout), text(error.stderr) + "\n<timeout>")
        record = {
            "label": self.redact(label or ""),
            "argv": [self.redact(arg) for arg in argv],
            "env": {k: v for k, v in (extra or {}).items()},
            "rc": result.returncode,
            "seconds": round(time.time() - started, 2),
            "stdout": self.redact(result.stdout)[-6000:],
            "stderr": self.redact(result.stderr)[-6000:],
        }
        with (EVIDENCE / "commands.jsonl").open("a") as stream:
            stream.write(json.dumps(record) + "\n")
        return result

    def aitp(self, name: str | None, *args: str, extra: dict | None = None, timeout: float = 90,
             program: Path | None = None) -> subprocess.CompletedProcess:
        """Runs the installed program (or `program`) as the user, with the
        product variable that selects environment `name` (None: none)."""
        env = dict(self.selector_env(name)) if name else {}
        env.update(extra or {})
        argv = [str(program or self.program), *args]
        return self.run_user(argv, env, timeout, label=f"{name or '-'}: aitp {' '.join(args)}")

    def aitp_background(self, name: str | None, *args: str, extra: dict | None = None) -> subprocess.Popen:
        """Starts the installed program without waiting (fault injection:
        the caller kills it at the point under test with `kill_tree`)."""
        env = dict(self.selector_env(name)) if name else {}
        env.update(extra or {})
        return subprocess.Popen(self.user_command([str(self.program), *args], env),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                start_new_session=True)

    @staticmethod
    def kill_tree(process: subprocess.Popen, sig: int = signal.SIGKILL) -> None:
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            pass
        process.wait(timeout=10)

    def systemctl_user(self, *args: str) -> subprocess.CompletedProcess:
        return self.run_user(["systemctl", "--user", *args], label=f"systemctl --user {' '.join(args)}")

    # ------------------------------------------------------------ setup
    def prepare(self) -> None:
        """User, fake Claude Code, mock Gateway; with systemd, the user's
        service manager (linger, as on a desktop login)."""
        subprocess.run(["useradd", "-m", "-s", "/bin/bash", USER], check=True)
        self.user = pwd.getpwnam(USER)
        bin_dir = self.home / ".local" / "bin"
        bin_dir.mkdir(parents=True)
        fake = bin_dir / "claude"
        fake.write_text(
            "#!/usr/bin/python3 -I\n"
            "import json, os, sys\n"
            "keys = ('https_proxy', 'HTTPS_PROXY', 'CLAUDE_CONFIG_DIR', 'NODE_EXTRA_CA_CERTS', 'ANTHROPIC_BASE_URL')\n"
            "record = {'argv': sys.argv[1:], 'env': {k: os.environ.get(k) for k in keys}}\n"
            "with open(os.path.expanduser('~/fake-claude.jsonl'), 'a') as f:\n"
            "    f.write(json.dumps(record) + '\\n')\n"
            "print('FAKE-CLAUDE ' + json.dumps(record))\n"
        )
        fake.chmod(0o755)
        for name in ENVIRONMENTS:
            self.product_dir(name).mkdir(parents=True, exist_ok=True)
        subprocess.run(["chown", "-R", f"{USER}:{USER}", str(self.home)], check=True)

        command = ["python3", "-I", str(KIT / "scripts/e2e/mock_gateway.py"), "--id", "A",
                   "--port", str(GATEWAY_PORT), "--log", str(GATEWAY_LOG)]
        for spec in ENVIRONMENTS.values():
            command += ["--accept-key", spec.key]
        self.gateway = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        line = self.gateway.stdout.readline() if self.gateway.stdout else ""
        if not line.startswith("READY"):
            raise Failed(f"mock Gateway did not start: {line!r}")

        if self.mode == "systemd":
            subprocess.run(["loginctl", "enable-linger", USER], check=True)
            deadline = time.time() + 60
            while True:
                if self.run_user(["systemctl", "--user", "show-environment"], label="wait for user manager").returncode == 0:
                    break
                if time.time() > deadline:
                    raise Failed("the user's systemd manager did not come up")
                time.sleep(0.5)
        self.info("prepare", f"mode={self.mode} user={USER} home={self.home}")

    def install(self, which: str) -> str:
        """Puts the legacy or candidate program at ~/.local/bin/aitp the way
        `update` and the one-liner do: a new file renamed over the old path
        (running services keep the old image; /proc/<pid>/exe then reads
        "<path> (deleted)")."""
        source = {"legacy": LEGACY, "candidate": CANDIDATE}[which]
        staged = self.program.with_name(".aitp.harness-new")
        shutil.copyfile(source, staged)
        staged.chmod(0o755)
        assert self.user is not None
        os.chown(staged, self.user.pw_uid, self.user.pw_gid)
        os.replace(staged, self.program)
        digest = sha256_file(self.program) or ""
        version = self.aitp(None, "--version").stdout.strip()
        self.info(f"install {which}", f"{version} sha256={digest[:16]}")
        return digest

    def legacy_oneliner(self, *args: str, label: str = "0.2.1 one-liner") -> subprocess.CompletedProcess:
        """The 0.2.1 one-liner pinned to the v0.2.1 release: its own setup.sh
        with `--download-base` naming the release directory (the emergency
        way back to 0.2.x, rev 6.1 §7). Offline: a loopback HTTP server
        serves the published manifest and program (setup.sh allows plain
        http to 127.0.0.1); the URL layout is the same as
        https://github.com/2742zdz/AITP/releases/download/v0.2.1, which a
        run with `harness.py run --online` uses itself."""
        if os.environ.get("AITP_LEGACY_ONLINE") == "1":
            return self.run_user(["bash", str(RELEASE / "setup.sh"), "--download-base", ONLINE_BASE, *args],
                                 timeout=300, label=label + " (online)")
        return self.serve_oneliner(RELEASE, RELEASE / "setup.sh", *args, label=label)

    def serve_oneliner(self, release: Path, script: Path, *args: str, label: str,
                       timeout: float = 180) -> subprocess.CompletedProcess:
        """`bash <script> --download-base http://127.0.0.1:18181 <args>` as
        the user, a loopback HTTP server serving the flat release directory
        `release` (manifest and program)."""
        server = subprocess.Popen(["python3", "-I", "-m", "http.server", "--bind", "127.0.0.1", "--directory",
                                   str(release), "18181"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    socket.create_connection(("127.0.0.1", 18181), timeout=0.5).close()
                    break
                except OSError:
                    time.sleep(0.1)
            return self.run_user(["bash", str(script), "--download-base", "http://127.0.0.1:18181", *args],
                                 timeout=timeout, label=label)
        finally:
            server.terminate()
            server.wait(timeout=10)

    def init_env(self, name: str) -> None:
        spec = ENVIRONMENTS[name]
        result = self.aitp(name, spec.init, "--base-url", f"http://127.0.0.1:{GATEWAY_PORT}", "--api-key", spec.key,
                           timeout=120)
        if not self.check(f"{name}: {spec.init} (exit {result.returncode})", result.returncode == 0,
                          self.redact(result.stderr.strip().splitlines()[-1]) if result.returncode and result.stderr.strip() else ""):
            raise Failed(f"init of {name} failed")
        self.created.append(name)
        self.check(f"{name}: environment directory {self.env_dir(name)}", (self.env_dir(name) / "config.json").is_file())

    def stop_env(self, name: str) -> None:
        result = self.aitp(name, "stop")
        self.check(f"{name}: aitp stop (exit {result.returncode})", result.returncode == 0)

    def reboot(self) -> None:
        """What a reboot does to the user's services: systemd restarts the
        user manager (enabled units start again); without systemd every
        process of the user is gone and nothing starts by itself."""
        assert self.user is not None
        if self.mode == "systemd":
            subprocess.run(["systemctl", "restart", f"user@{self.user.pw_uid}.service"], check=True)
            time.sleep(2)
        else:
            subprocess.run(["pkill", "-KILL", "-u", USER], check=False)
            time.sleep(1)
        self.info("reboot", "user manager restarted" if self.mode == "systemd" else "all user processes killed")

    # ------------------------------------------------------------ observation
    def services(self) -> dict:
        """What the service manager knows, per environment and in total."""
        out: dict = {"units": {}, "unit_files": {}, "pid_files": {}, "query_errors": []}
        unit_dir = self.home / ".config/systemd/user"
        for path in sorted(unit_dir.glob("aitp*.service")) if unit_dir.is_dir() else []:
            out["unit_files"][path.name] = {"sha256": sha256_file(path), "text": path.read_text()}
        wants = unit_dir / "default.target.wants"
        out["wants"] = sorted(p.name for p in wants.glob("aitp*")) if wants.is_dir() else []
        if self.mode == "systemd":
            # Every unit ever seen (and the supervisor's) is asked for
            # explicitly; a failed query is recorded, never read as "gone".
            names = (set(out["unit_files"]) | {self.unit_name(n) for n in self.created}
                     | self.known_units | {SUPERVISOR_UNIT})
            listed = self.systemctl_user("list-units", "--all", "--no-legend", "--plain", "aitp*")
            if listed.returncode != 0:
                out["query_errors"].append(f"list-units exit {listed.returncode}: {listed.stderr.strip()[-200:]}")
            for line in listed.stdout.splitlines():
                if line.split():
                    names.add(line.split()[0])
            for name in sorted(names):
                shown = self.systemctl_user("show", name, "-p",
                                            "Id,LoadState,ActiveState,SubState,UnitFileState,MainPID,"
                                            "NeedDaemonReload,FragmentPath,ExecStart,Environment")
                unit = dict(line.split("=", 1) for line in shown.stdout.splitlines() if "=" in line)
                if shown.returncode != 0 or "LoadState" not in unit:
                    out["query_errors"].append(f"show {name} exit {shown.returncode}: {shown.stderr.strip()[-200:]}")
                out["units"][name] = unit
            self.known_units |= names
        for directory in [self.root, *sorted((self.root / "environments").glob("*"))] if self.root.is_dir() else []:
            pid_file = directory / "aitp.pid"
            if pid_file.exists():
                out["pid_files"][str(directory)] = pid_file.read_text()
        for extra in ("services.json", "services.state.json", "migrate-intent.json", "service.pid"):
            path = self.root / extra
            if path.exists():
                out[extra] = self.redact(path.read_text())
        return out

    def protected_hashes(self) -> dict:
        hashes = {}
        for name in ENVIRONMENTS:
            spec = ENVIRONMENTS[name]
            base = self.product_dir(name)
            for rel in PROTECTED[spec.family]:
                path = (self.home / ".claude.json") if (name == "default" and rel == ".claude.json") else base / rel
                hashes[str(path)] = sha256_file(path)
        return hashes

    def tree(self) -> list:
        rows = []
        if not self.root.exists():
            return rows
        for path in sorted(self.root.rglob("*")):
            info = path.lstat()
            kind = "link" if path.is_symlink() else "dir" if path.is_dir() else "file"
            rows.append([str(path.relative_to(self.root)), kind, oct(info.st_mode & 0o7777)])
        return rows

    def probe(self) -> dict:
        result = self.run_user(["python3", "-I", str(KIT / "tests/legacy/inside.py"), "probe"], label="probe")
        if result.returncode != 0:
            raise Failed(f"probe failed: {result.stderr[-400:]}")
        return json.loads(result.stdout)

    def observe(self, label: str) -> dict:
        """Snapshot: processes and running images, listeners and owners,
        service manager state, unit and pid files, registry / intent files
        (when present), protected product files' sha256, tree of the root."""
        self.snapshots += 1
        snapshot = {
            "label": label,
            "time": time.time(),
            "probe": self.probe(),
            "services": self.services(),
            "protected_sha256": self.protected_hashes(),
            "root_tree": self.tree(),
            "listens": {n: self.config(n).get("listen") for n in self.created
                        if (self.env_dir(n) / "config.json").exists()},
        }
        path = EVIDENCE / f"{self.snapshots:02d}-{re.sub(r'[^a-z0-9]+', '-', label.lower()).strip('-')}.json"
        path.write_text(json.dumps(snapshot, indent=2, sort_keys=True))
        self.info("snapshot", f"{label} -> {path.name}")
        return snapshot

    # ------------------------------------------------------------ expectations
    def service_pid(self, name: str, snapshot: dict) -> int | None:
        if self.mode == "systemd":
            unit = snapshot["services"]["units"].get(self.unit_name(name), {})
            pid = int(unit.get("MainPID") or 0)
            return pid or None
        raw = snapshot["services"]["pid_files"].get(str(self.env_dir(name)))
        if raw is None:
            return None
        try:
            return int(json.loads(raw)["pid"])
        except (ValueError, KeyError, TypeError):
            return None

    def gateway_request(self, tag: str) -> dict | None:
        for line in GATEWAY_LOG.read_text().splitlines() if GATEWAY_LOG.exists() else []:
            record = json.loads(line)
            if record.get("event") == "request" and record.get("tag") == tag:
                return record
        return None

    def roundtrip(self, name: str, label: str) -> tuple[bool, str]:
        """A Claude Code request through the environment's listener: CONNECT
        api.anthropic.com, TLS trusting only this environment's CA, the
        local secret from its settings.json. The mock Gateway accepts only
        the configured keys, so 200 + the expected key's digest shows the
        listener belongs to this environment."""
        cfg = self.config(name)
        host, port = cfg["listen"].rsplit(":", 1)
        spec = ENVIRONMENTS[name]
        context = ssl.create_default_context(cafile=cfg["ca_cert_path"])
        target = "api.anthropic.com" if spec.family == "claude" else "chatgpt.com"
        connection = http.client.HTTPSConnection(host, int(port), context=context, timeout=15)
        connection.set_tunnel(target, 443)
        try:
            connection.connect()
        except (OSError, ssl.SSLError) as error:
            return False, f"TLS via {cfg['listen']} to {target}: {error}"
        if spec.family != "claude":
            connection.close()
            return True, f"TLS to {target} via {cfg['listen']} trusted by this environment's CA"
        settings = json.loads((self.product_dir(name) / "settings.json").read_text())
        token = settings["env"]["CLAUDE_CODE_OAUTH_TOKEN"]
        tag = f"{name}-{label}-{time.time_ns()}"
        body = json.dumps({"model": "claude-sonnet-4-5", "max_tokens": 16,
                           "messages": [{"role": "user", "content": "legacy harness"}]})
        try:
            connection.request("POST", "/v1/messages", body=body, headers={
                "authorization": f"Bearer {token}", "content-type": "application/json",
                "anthropic-version": "2023-06-01", "x-e2e-tag": tag})
            response = connection.getresponse()
            response.read()
        except (OSError, http.client.HTTPException) as error:
            return False, f"request via {cfg['listen']}: {error}"
        finally:
            connection.close()
        record = self.gateway_request(tag)
        expected = hashlib.sha256(spec.key.encode()).hexdigest()[:12]
        seen = (record or {}).get("headers", {}).get("authorization", "")
        ok = response.status == 200 and expected in seen
        return ok, f"HTTP {response.status} via {cfg['listen']}, Gateway saw key {seen or 'nothing'} (expected sha256={expected})"

    def wait_listening(self, names: list[str], timeout: float = 30) -> None:
        """Services start asynchronously (a reboot, systemd restarts)."""
        deadline = time.time() + timeout
        for name in names:
            host, port = self.config(name)["listen"].rsplit(":", 1)
            while time.time() < deadline:
                try:
                    socket.create_connection((host, int(port)), timeout=0.5).close()
                    break
                except OSError:
                    time.sleep(0.2)

    def expect_serving(self, names: list[str], label: str, image: str | None = None) -> dict:
        """Each environment's service runs, holds its listener, answers
        `aitp status`, and forwards with its own key; `image`: the sha256
        its running program must have."""
        self.wait_listening(names)
        snapshot = self.observe(label)
        processes = {p["pid"]: p for p in snapshot["probe"]["processes"]}
        for name in names:
            listen = self.config(name)["listen"]
            port = int(listen.rsplit(":", 1)[1])
            pid = self.service_pid(name, snapshot)
            owners = {l["pid"] for l in snapshot["probe"]["listeners"] if l["port"] == port}
            self.check(f"{label}: {name} service pid known", pid is not None, f"pid={pid}")
            self.check(f"{label}: {name} listener {listen} held by its service", pid in owners,
                       f"owners={sorted(o for o in owners if o)}")
            if image is not None and pid in processes:
                self.check(f"{label}: {name} service runs the expected program",
                           processes[pid]["image_sha256"] == image,
                           f"exe={processes[pid]['exe']} image={str(processes[pid]['image_sha256'])[:16]}")
            status = self.aitp(name, "status")
            active = re.search(r"^service active: (\S+)", status.stdout, re.M)
            self.check(f"{label}: {name} `aitp status` exit 0 and active",
                       status.returncode == 0 and bool(active) and active.group(1) in ("yes", "active"),
                       f"exit={status.returncode} active={active.group(1) if active else None}")
            ok, detail = self.roundtrip(name, label)
            self.check(f"{label}: {name} forwards through its own listener", ok, detail)
        return snapshot

    def expect_same_services(self, before: dict, after: dict, label: str) -> None:
        """Nothing restarted or rewrote a service, and the product files
        are byte-identical."""
        def identity(snapshot):
            return sorted((p["pid"], p["start_ticks"], p["image_sha256"]) for p in snapshot["probe"]["processes"]
                          if "__run-background-proxy" in p["argv"] or "--instance-dir" in p["argv"])
        self.check(f"{label}: the same service processes run (pid, start time, image)",
                   identity(before) == identity(after), f"before={identity(before)} after={identity(after)}")
        units = lambda s: {k: v["sha256"] for k, v in s["services"]["unit_files"].items()}  # noqa: E731
        self.check(f"{label}: unit files unchanged", units(before) == units(after))
        self.check(f"{label}: pid files unchanged", before["services"]["pid_files"] == after["services"]["pid_files"])
        changed = [p for p, h in after["protected_sha256"].items() if before["protected_sha256"].get(p) != h]
        self.check(f"{label}: protected product files unchanged", not changed, ", ".join(changed))


# --------------------------------------------------------------- scenarios


def legacy_layout(ctx: Ctx, names: list[str]) -> tuple[str, dict]:
    """The common start of every scenario: 0.2.1 installed, `names`
    initialized with it, their services running and verified."""
    ctx.prepare()
    legacy = ctx.install("legacy")
    for name in names:
        ctx.init_env(name)
    return legacy, ctx.expect_serving(names, "legacy 0.2.1", image=legacy)


def scenario_baseline(ctx: Ctx) -> None:
    """Today's behavior (no `aitp migrate` yet): the candidate program in a
    0.2.1 layout reads status and launches Claude Code without touching
    the old services (rev 5 matrix #6), then serves the old layout itself
    after a restart (rev 6 §2: old layout = 0.2.1 behavior)."""
    names = ["default", "claude", "codex"]
    legacy, before = legacy_layout(ctx, names)
    candidate = ctx.install("candidate")
    ctx.check("candidate differs from 0.2.1", candidate != legacy)
    for name in names:
        result = ctx.aitp(name, "status")
        ctx.check(f"candidate status: {name} exit 0", result.returncode == 0, f"exit={result.returncode}")
    for name in ("default", "claude"):
        result = ctx.aitp(name, "claude", "--", "--version")
        fake = next((json.loads(line[len("FAKE-CLAUDE "):]) for line in result.stdout.splitlines()
                     if line.startswith("FAKE-CLAUDE ")), None)
        expected = f"http://{ctx.config(name)['listen']}"
        ctx.check(f"candidate launcher: {name} starts Claude Code on its listener",
                  result.returncode == 0 and fake is not None and fake["env"].get("https_proxy") == expected,
                  f"exit={result.returncode} https_proxy={(fake or {}).get('env', {}).get('https_proxy')} expected={expected}")
    after = ctx.observe("after candidate status and launcher")
    ctx.expect_same_services(before, after, "candidate status + launcher")
    ctx.check("no registry written in the old layout", "services.json" not in after["services"])
    for name in names:
        result = ctx.aitp(name, "restart")
        ctx.check(f"candidate restart: {name} exit 0", result.returncode == 0, f"exit={result.returncode}")
    restarted = ctx.expect_serving(names, "old layout served by the candidate", image=candidate)
    changed = [p for p, h in restarted["protected_sha256"].items() if before["protected_sha256"].get(p) != h]
    ctx.check("candidate restart: protected product files unchanged", not changed, ", ".join(changed))
    ctx.reboot()
    if ctx.mode == "systemd":
        ctx.expect_serving(names, "after reboot (enabled units)", image=candidate)
    else:
        rebooted = ctx.observe("after reboot (no services)")
        ctx.check("after reboot without systemd nothing runs", not rebooted["probe"]["processes"])
        result = ctx.aitp("claude", "claude", "--", "--version")
        ctx.check("launcher after reboot starts its environment again", result.returncode == 0,
                  f"exit={result.returncode}")
        ctx.expect_serving(["claude"], "launcher restarted claude env", image=candidate)


def scenario_legacy_oneliner(ctx: Ctx) -> None:
    """The pinned 0.2.1 one-liner (the documented way back, matrix #6's
    second half): on a clean account it installs exactly 0.2.1, configures
    Claude Code and starts the service; over a program that reports a newer
    version it keeps that program (so `aitp uninstall` must have removed the
    new program first)."""
    ctx.prepare()
    spec = ENVIRONMENTS["default"]
    result = ctx.legacy_oneliner("--base-url", f"http://127.0.0.1:{GATEWAY_PORT}", "--api-key", spec.key)
    ctx.check(f"0.2.1 one-liner exit {result.returncode}", result.returncode == 0,
              ctx.redact(result.stderr.strip().splitlines()[-1]) if result.returncode and result.stderr.strip() else "")
    ctx.check("installed program is the published 0.2.1", sha256_file(ctx.program) == sha256_file(LEGACY))
    ctx.created.append("default")
    ctx.expect_serving(["default"], "0.2.1 one-liner", image=sha256_file(LEGACY))
    stopped = ctx.aitp("default", "stop")
    ctx.check("aitp stop", stopped.returncode == 0)
    ctx.program.write_text("#!/bin/sh\necho aitp 9.0.0\n")
    ctx.program.chmod(0o755)
    assert ctx.user is not None
    os.chown(ctx.program, ctx.user.pw_uid, ctx.user.pw_gid)
    result = ctx.legacy_oneliner("--install-only", label="0.2.1 one-liner over a newer program")
    kept = ctx.program.read_text().startswith("#!/bin/sh")
    ctx.check("0.2.1 one-liner keeps a program that reports a newer version (exit 0)",
              result.returncode == 0 and kept,
              "uninstall must remove the new program before the way back works")


def migrate_probe(ctx: Ctx, *args: str) -> tuple[int, dict]:
    """The hidden `__migrate-probe` command of the candidate (discovery,
    stop and port steps of `aitp migrate`, one JSON report on stdout)."""
    result = ctx.aitp(None, "__migrate-probe", *args, timeout=120)
    try:
        report = json.loads(result.stdout)
    except ValueError:
        report = {}
    if result.returncode != 0:
        ctx.info(f"__migrate-probe {' '.join(args)} stderr", ctx.redact(result.stderr.strip())[-600:])
    return result.returncode, report


def scenario_migrate_probe(ctx: Ctx) -> None:
    """PR3b part 1 (rev 6.1 §3 steps 1-4) on real 0.2.1 services:
    discovery finds every old service with its owner and running state and
    changes nothing; the port check sees every held listen; a damaged
    intent file refuses before anything stops; stop records the running
    set, stops and deletes every old definition. Plain mode also deletes
    one worker's `aitp.pid` first (spawn-then-record window, matrix #10):
    the port check must catch that worker and name its pid."""
    names = ["default", "claude", "codex"]
    _, before = legacy_layout(ctx, names)
    ctx.install("candidate")
    ids = {name: ("default" if name == "default" else ctx.env_dir(name).name) for name in names}
    pids = {name: ctx.service_pid(name, before) for name in names}

    rc, report = migrate_probe(ctx, "discover")
    ctx.check("discover: exit 0, no blockers", rc == 0 and report.get("blockers") == [],
              f"exit={rc} blockers={report.get('blockers')}")
    ctx.check("discover: running set = the three environments",
              sorted(report.get("running", [])) == sorted(ids.values()), f"running={report.get('running')}")
    definitions = report.get("discovery", {}).get("definitions", [])
    kind = "systemd_unit" if ctx.mode == "systemd" else "linux_worker"
    ctx.check("discover: one definition per environment", len(definitions) == len(names),
              f"definitions={len(definitions)}")
    # Environment by environment: its one definition, of the expected
    # kind, running with that environment's service pid.
    for name in names:
        mine = [d for d in definitions if d["owner"].get("id") == ids[name]]
        d = mine[0] if len(mine) == 1 else {}
        ok = (len(mine) == 1 and d["kind"]["type"] == kind
              and d["process"].get("state") == "running" and d["process"].get("pid") == pids[name]
              and (ctx.mode != "systemd" or d["manager"]["state"] == "loaded"))
        ctx.check(f"discover: {name} = one running {kind} with its service pid", ok,
                  f"definitions={[(x['kind']['type'], x['process'], x['manager']) for x in mine]} service pid={pids[name]}")
    ctx.expect_same_services(before, ctx.observe("after discover"), "discover changes nothing")

    rc, report = migrate_probe(ctx, "ports")
    held = {p["environment"]: p for p in report.get("ports", []) if p["role"] == "main"}
    ctx.check("ports: exit 1 while the old services listen", rc == 1, f"exit={rc}")
    for name in names:
        entry = held.get(ids[name], {})
        holders = [h["pid"] for h in entry.get("outcome", {}).get("holders", [])]
        ctx.check(f"ports: {name} listen held by its service pid", entry.get("outcome", {}).get("state") == "held"
                  and pids[name] in holders, f"outcome={entry.get('outcome')} service pid={pids[name]}")

    intent = ctx.root / "migrate-intent.json"
    intent.write_text("{")
    rc, report = migrate_probe(ctx, "stop")
    ctx.check("stop with a damaged intent file: exit 1, nothing changed",
              rc == 1 and report.get("changed") is False, f"exit={rc} changed={report.get('changed')}")
    ctx.expect_same_services(before, ctx.observe("after refused stop"), "refused stop changes nothing")
    intent.unlink()

    expected_intent = sorted(ids.values())
    orphan = None
    if ctx.mode == "plain":
        # The codex worker keeps running without its record.
        (ctx.env_dir("codex") / "aitp.pid").unlink()
        orphan = pids["codex"]
        expected_intent = sorted([ids["default"], ids["claude"]])
    rc, report = migrate_probe(ctx, "stop")
    recorded = json.loads(intent.read_text()).get("running") if intent.exists() else None
    ctx.check("stop: intent file = environments running at discovery", recorded == expected_intent,
              f"intent={recorded} expected={expected_intent}")
    stopped = sorted("default" if Path(d) == ctx.root else Path(d).name for d in report.get("stopped", []))
    ctx.check("stop: `stopped` = environments whose service this run stopped", stopped == expected_intent,
              f"stopped={report.get('stopped')} expected={expected_intent}")
    if orphan is not None:
        port = int(ctx.config("codex")["listen"].rsplit(":", 1)[1])
        failed = [p for p in report.get("ports", []) if p["outcome"]["state"] != "free"]
        ctx.check("stop: exit 1, the record-less worker's listen is caught with its pid",
                  rc == 1 and len(failed) == 1 and failed[0]["address"].endswith(f":{port}")
                  and orphan in [h["pid"] for h in failed[0]["outcome"].get("holders", [])],
                  f"exit={rc} failed={failed} worker pid={orphan}")
        os.kill(orphan, signal.SIGTERM)
        time.sleep(1.5)
        rc, report = migrate_probe(ctx, "stop")
        recorded = json.loads(intent.read_text()).get("running") if intent.exists() else None
        ctx.check("stop after ending that worker: exit 0, intent kept", rc == 0 and recorded == expected_intent,
                  f"exit={rc} intent={recorded}")
    else:
        ctx.check("stop: exit 0", rc == 0, f"exit={rc}")

    after = ctx.observe("after stop")
    ctx.check("no old service process left", not after["probe"]["processes"],
              str([p["argv"] for p in after["probe"]["processes"]]))
    ctx.check("no unit file or pid file left",
              not after["services"]["unit_files"] and not after["services"]["pid_files"] and not after["services"]["wants"],
              f"units={list(after['services']['unit_files'])} pids={list(after['services']['pid_files'])}")
    if ctx.mode == "systemd":
        states = {name: after["services"]["units"].get(ctx.unit_name(name), {}).get("LoadState") for name in names}
        ctx.check("the manager no longer knows the units", all(s == "not-found" for s in states.values()), str(states))
    rc, report = migrate_probe(ctx, "ports")
    ctx.check("ports: every listen free after stop", rc == 0, f"exit={rc}")
    changed = [p for p, h in after["protected_sha256"].items() if before["protected_sha256"].get(p) != h]
    ctx.check("protected product files unchanged", not changed, ", ".join(changed))
    rc, report = migrate_probe(ctx, "stop")
    ctx.check("stop again: exit 0, nothing to do",
              rc == 0 and report.get("environments") == [] and report.get("stopped") == [],
              f"exit={rc} environments={report.get('environments')} stopped={report.get('stopped')}")


# ------------------------------------------------------------ matrix #6


def expect_uninstalled(ctx: Ctx, label: str, before: dict) -> None:
    """After the candidate's `aitp uninstall --yes`: the root, every
    service (old per-environment units / workers and the single service),
    every listener and the program are gone."""
    after = ctx.observe(f"{label}: after uninstall")
    ctx.check(f"{label}: {ctx.root} is gone", not ctx.root.exists(), json.dumps(after["root_tree"])[:600])
    ctx.check(f"{label}: no {USER} aitp process runs", not after["probe"]["processes"],
              json.dumps([p["argv"] for p in after["probe"]["processes"]]))
    ports = {int(listen.rsplit(":", 1)[1]) for listen in before["listens"].values() if listen}
    held = sorted({l["port"] for l in after["probe"]["listeners"] if l["port"] in ports})
    ctx.check(f"{label}: no environment listener is left", not held, f"held={held}")
    services = after["services"]
    ctx.check(f"{label}: every service-manager query answered", not services["query_errors"],
              "; ".join(services["query_errors"]))
    ctx.check(f"{label}: no unit file or wants link is left", not services["unit_files"] and not services["wants"],
              f"{sorted(services['unit_files'])} {services['wants']}")
    if ctx.mode == "systemd":
        loaded = sorted(name for name, unit in services["units"].items()
                        if unit.get("LoadState") not in (None, "not-found"))
        ctx.check(f"{label}: the user manager knows no aitp unit", not loaded, f"loaded={loaded}")
    ctx.check(f"{label}: the program is gone", not ctx.program.exists())


def back_to_legacy(ctx: Ctx, label: str) -> None:
    """The documented way back: the pinned 0.2.1 one-liner installs exactly
    0.2.1 and serves the default environment."""
    spec = ENVIRONMENTS["default"]
    result = ctx.legacy_oneliner("--base-url", f"http://127.0.0.1:{GATEWAY_PORT}", "--api-key", spec.key,
                                 label=f"{label}: pinned 0.2.1 one-liner")
    ctx.check(f"{label}: pinned 0.2.1 one-liner exit {result.returncode}", result.returncode == 0,
              ctx.redact(result.stderr.strip().splitlines()[-1]) if result.returncode and result.stderr.strip() else "")
    version = ctx.aitp(None, "--version").stdout.strip()
    ctx.check(f"{label}: installed program is the published 0.2.1", sha256_file(ctx.program) == sha256_file(LEGACY),
              version)
    ctx.created = ["default"]
    ctx.expect_serving(["default"], f"{label}: 0.2.1 again", image=sha256_file(LEGACY))


def uninstall(ctx: Ctx, label: str) -> None:
    result = ctx.aitp(None, "uninstall", "--yes", timeout=180)
    ctx.check(f"{label}: candidate `aitp uninstall --yes` exit {result.returncode}", result.returncode == 0,
              ctx.redact((result.stdout + result.stderr).strip()[-1500:]) if result.returncode else "")


def write_user_file(ctx: Ctx, path: Path, text: str, mode: int = 0o600) -> None:
    assert ctx.user is not None
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)
    os.chown(path, ctx.user.pw_uid, ctx.user.pw_gid)


def scenario_m6_old_layout(ctx: Ctx) -> None:
    """Matrix #6, old layout: three environments served by 0.2.1, the
    candidate installed over it (update emulation), `aitp uninstall`, then
    the pinned 0.2.1 one-liner."""
    names = ["default", "claude", "codex"]
    _legacy, before = legacy_layout(ctx, names)
    ctx.install("candidate")
    uninstall(ctx, "old layout")
    expect_uninstalled(ctx, "old layout", before)
    back_to_legacy(ctx, "old layout")


def scenario_m6_new_layout(ctx: Ctx) -> None:
    """Matrix #6, new layout: environments created by the candidate, a
    registry, and the single service running (systemd: a user unit
    `aitp-service.service` with `AITP_HOME`; plain: the detached
    `__service` with `service.pid`); `aitp uninstall`, then the pinned
    0.2.1 one-liner."""
    ctx.prepare()
    ctx.install("candidate")
    names = ["default", "claude"]
    for name in names:
        spec = ENVIRONMENTS[name]
        result = ctx.aitp(name, spec.init, "--base-url", f"http://127.0.0.1:{GATEWAY_PORT}", "--api-key", spec.key,
                          extra={"AITP_SKIP_START": "1"}, timeout=120)
        if not ctx.check(f"{name}: candidate {spec.init} (exit {result.returncode})", result.returncode == 0):
            raise Failed(f"init of {name} failed")
        ctx.created.append(name)
    ids = {name: ("default" if name == "default" else ctx.env_dir(name).name) for name in names}
    registry = {"schema": 1, "instance": "harness", "revision": 1,
                "environments": {ids[n]: {"enabled": True, "restart": 0} for n in names}}
    write_user_file(ctx, ctx.root / "services.json", json.dumps(registry))
    supervisor = None
    if ctx.mode == "systemd":
        unit = ("[Unit]\nDescription=AITP single service (harness)\n\n[Service]\nType=simple\n"
                f"Environment=\"AITP_HOME={ctx.root}\"\nExecStart={ctx.program} __service\n"
                "Restart=on-failure\n\n[Install]\nWantedBy=default.target\n")
        write_user_file(ctx, ctx.home / ".config/systemd/user" / SUPERVISOR_UNIT, unit, 0o644)
        subprocess.run(["chown", "-R", f"{USER}:{USER}", str(ctx.home / ".config")], check=True)
        ctx.systemctl_user("daemon-reload")
        started = ctx.systemctl_user("enable", "--now", SUPERVISOR_UNIT)
        ctx.check("supervisor unit enabled and started", started.returncode == 0, started.stderr.strip()[-300:])
    else:
        supervisor = ctx.aitp_background(None, "__service", "--detached")
    deadline = time.time() + 60
    receipt: dict = {}
    while time.time() < deadline:
        try:
            receipt = json.loads((ctx.root / "services.state.json").read_text())
        except (OSError, ValueError):
            receipt = {}
        if all(receipt.get("environments", {}).get(ids[n], {}).get("state") == "running" for n in names):
            break
        time.sleep(0.5)
    ctx.check("the single service runs every registered environment",
              all(receipt.get("environments", {}).get(ids[n], {}).get("state") == "running" for n in names),
              json.dumps(receipt)[:600])
    ctx.check("plain: service.pid written" if ctx.mode == "plain" else "systemd: unit active",
              (ctx.root / "service.pid").exists() if ctx.mode == "plain"
              else ctx.systemctl_user("is-active", SUPERVISOR_UNIT).stdout.strip() == "active")
    before = ctx.observe("new layout: single service running")
    uninstall(ctx, "new layout")
    if supervisor is not None:
        try:
            supervisor.wait(timeout=15)
        except subprocess.TimeoutExpired:
            pass
        ctx.check("plain: the detached service exited", supervisor.poll() is not None)
        if supervisor.poll() is None:
            Ctx.kill_tree(supervisor)
    expect_uninstalled(ctx, "new layout", before)
    back_to_legacy(ctx, "new layout")


def scenario_m6_mid_migration(ctx: Ctx) -> None:
    """Matrix #6, a migration interrupted in step 3 (emulated, the
    migration itself comes later): the intent file recorded, one
    environment's old service already stopped and its definition deleted,
    no registry yet; `aitp uninstall`, then the pinned 0.2.1 one-liner."""
    names = ["default", "claude", "codex"]
    _legacy, before = legacy_layout(ctx, names)
    ctx.install("candidate")
    ids = ["default"] + [ctx.env_dir(n).name for n in names if n != "default"]
    write_user_file(ctx, ctx.root / "migrate-intent.json", json.dumps({"schema": 1, "running": sorted(ids)}))
    if ctx.mode == "systemd":
        unit = ctx.unit_name("claude")
        ctx.systemctl_user("disable", "--now", unit)
        (ctx.home / ".config/systemd/user" / unit).unlink()
        ctx.systemctl_user("daemon-reload")
    else:
        ctx.stop_env("claude")
    ctx.observe("mid-migration: claude's old service stopped and deleted, intent recorded")
    uninstall(ctx, "mid-migration")
    expect_uninstalled(ctx, "mid-migration", before)
    back_to_legacy(ctx, "mid-migration")


def scenario_m6_leftover_intent(ctx: Ctx) -> None:
    """Matrix #6, a leftover intent file in an old layout (and a temporary
    file of an interrupted registry write); `aitp uninstall`, then the
    pinned 0.2.1 one-liner."""
    _legacy, before = legacy_layout(ctx, ["default", "claude"])
    ctx.install("candidate")
    write_user_file(ctx, ctx.root / "migrate-intent.json", json.dumps({"schema": 1, "running": ["default"]}))
    write_user_file(ctx, ctx.root / ".services.json.aitp-tmp-1-0123456789abcdef0123456789abcdef", "{")
    uninstall(ctx, "leftover intent")
    expect_uninstalled(ctx, "leftover intent", before)
    back_to_legacy(ctx, "leftover intent")


OLD_UNIT = re.compile(r"^aitp(-[0-9a-f]{24})?\.service$")


def ca_hashes(ctx: Ctx, names: list[str]) -> dict:
    """sha256 of every CA file each environment's config.json names (the
    default environment's lives in ~/.claude, rev 6.2 field facts)."""
    hashes = {}
    for name in names:
        cfg = ctx.config(name)
        for key in ("ca_cert_path", "ca_key_path"):
            if cfg.get(key):
                hashes[cfg[key]] = sha256_file(Path(cfg[key]))
    return hashes


def supervisors(snapshot: dict) -> list[dict]:
    return [p for p in snapshot["probe"]["processes"] if "__service" in p["argv"]]


def old_services(snapshot: dict) -> list[dict]:
    return [p for p in snapshot["probe"]["processes"]
            if "__run-background-proxy" in p["argv"] or "--instance-dir" in p["argv"]]


def run_migrate(ctx: Ctx, label: str) -> subprocess.CompletedProcess:
    """`aitp migrate`, which switches the layout and starts the supervisor
    itself (step 6)."""
    result = ctx.aitp(None, "migrate", timeout=180)
    ctx.info(f"{label}: aitp migrate exit {result.returncode}", ctx.redact(result.stdout.strip())[-1500:])
    if result.returncode != 0:
        ctx.info(f"{label}: aitp migrate stderr", ctx.redact(result.stderr.strip())[-1500:])
    return result


def check_started_by_migrate(ctx: Ctx, label: str, snapshot: dict) -> None:
    """The supervisor runs the way `aitp migrate` starts it: under the user
    manager's single unit (systemd) or detached with `service.pid`."""
    if ctx.mode == "systemd":
        unit = snapshot["services"]["units"].get(SUPERVISOR_UNIT, {})
        ctx.check(f"{label}: {SUPERVISOR_UNIT} is active", unit.get("ActiveState") == "active", str(unit))
    else:
        ctx.check(f"{label}: service.pid records the detached supervisor", (ctx.root / "service.pid").exists())


def scenario_migrate(ctx: Ctx) -> None:
    """`aitp migrate` from real 0.2.1 services (rev 6.1 §9 #1 and #3):
    default + two isolated environments, codex stopped. After it: the
    registry enables exactly the ones that ran (codex `migrated-unknown`),
    no old unit, pid file or worker is left, one supervisor serves the same
    listen addresses with the same CA, settings and product files are
    byte-identical, and a second `aitp migrate` changes nothing."""
    names = ["default", "claude", "codex"]
    _, before = legacy_layout(ctx, names)
    ctx.stop_env("codex")
    candidate = ctx.install("candidate")
    ids = {name: ("default" if name == "default" else ctx.env_dir(name).name) for name in names}
    running = ["default", "claude"]
    listens = {name: ctx.config(name)["listen"] for name in names}
    cas = ca_hashes(ctx, names)
    protected = before["protected_sha256"]

    result = run_migrate(ctx, "first run")
    ctx.check("aitp migrate: exit 0", result.returncode == 0, f"exit={result.returncode}")
    stopped = sorted(line[len("stopped: "):] for line in result.stdout.splitlines() if line.startswith("stopped: "))
    ctx.check("aitp migrate: `stopped:` names each environment that ran",
              stopped == sorted(str(ctx.env_dir(n)) for n in running), f"stopped={stopped}")
    ctx.wait_listening(running)
    after = ctx.observe("after migrate")

    registry = json.loads((ctx.root / "services.json").read_text()) if (ctx.root / "services.json").exists() else {}
    entries = registry.get("environments", {})
    enabled = sorted(n for n in names if entries.get(ids[n], {}).get("enabled") is True)
    ctx.check("services.json: the environments that ran are enabled", enabled == sorted(running),
              f"enabled={enabled}")
    codex = entries.get(ids["codex"], {})
    ctx.check("services.json: the stopped environment is registered, not enabled, migrated-unknown",
              codex.get("enabled") is False and codex.get("origin") == "migrated-unknown", f"codex={codex}")
    ctx.check("migrate-intent.json is gone", not (ctx.root / "migrate-intent.json").exists())
    ctx.check("no old service process left", not old_services(after),
              str([p["argv"] for p in old_services(after)]))
    old_units = [u for u in after["services"]["unit_files"] if OLD_UNIT.match(u)]
    old_wants = [u for u in after["services"]["wants"] if OLD_UNIT.match(u)]
    ctx.check("no old unit file, wants link or pid file left",
              not old_units and not old_wants and not after["services"]["pid_files"],
              f"units={old_units} wants={old_wants} pids={list(after['services']['pid_files'])}")
    if ctx.mode == "systemd":
        states = {n: after["services"]["units"].get(ctx.unit_name(n), {}).get("LoadState") for n in names}
        ctx.check("the user manager no longer knows the old units",
                  all(s in (None, "not-found") for s in states.values()), str(states))
    sups = supervisors(after)
    ctx.check("exactly one supervisor runs", len(sups) == 1, str([(p["pid"], p["argv"]) for p in sups]))
    check_started_by_migrate(ctx, "after migrate", after)
    sup = sups[0]["pid"] if len(sups) == 1 else None
    if sup is not None:
        ctx.check("the supervisor runs the candidate", sups[0]["image_sha256"] == candidate,
                  f"exe={sups[0]['exe']}")
    for name in names:
        ctx.check(f"{name}: listen address unchanged", ctx.config(name)["listen"] == listens[name],
                  f"{listens[name]} -> {ctx.config(name)['listen']}")
    for name in running:
        port = int(listens[name].rsplit(":", 1)[1])
        owners = {l["pid"] for l in after["probe"]["listeners"] if l["port"] == port}
        ctx.check(f"{name}: listener {listens[name]} held by the supervisor", sup is not None and owners == {sup},
                  f"owners={sorted(o for o in owners if o)} supervisor={sup}")
        ok, detail = ctx.roundtrip(name, "after migrate")
        ctx.check(f"{name}: forwards through its own listener with its own CA and key", ok, detail)
    codex_port = int(listens["codex"].rsplit(":", 1)[1])
    ctx.check("codex (not enabled): its address is free",
              not [l for l in after["probe"]["listeners"] if l["port"] == codex_port])
    ctx.check("CA files unchanged", ca_hashes(ctx, names) == cas,
              ", ".join(p for p, h in ca_hashes(ctx, names).items() if cas.get(p) != h))
    changed = [p for p, h in after["protected_sha256"].items() if protected.get(p) != h]
    ctx.check("settings and product files unchanged", not changed, ", ".join(changed))

    registry_bytes = (ctx.root / "services.json").read_bytes() if (ctx.root / "services.json").exists() else b""
    again = ctx.aitp(None, "migrate", timeout=180)
    ctx.info("second run: aitp migrate", ctx.redact(again.stdout.strip())[-800:] + ctx.redact(again.stderr.strip())[-800:])
    ctx.check("second aitp migrate: exit 0", again.returncode == 0, f"exit={again.returncode}")
    ctx.check("second aitp migrate: nothing stopped", "stopped: " not in again.stdout)
    final = ctx.observe("after second migrate")
    ctx.check("second aitp migrate: services.json byte-identical",
              (ctx.root / "services.json").read_bytes() == registry_bytes)
    ctx.check("second aitp migrate: the same supervisor runs",
              [p["pid"] for p in supervisors(final)] == ([sup] if sup is not None else []),
              str([p["pid"] for p in supervisors(final)]))
    ctx.check("second aitp migrate: no intent file", not (ctx.root / "migrate-intent.json").exists())
    changed = [p for p, h in final["protected_sha256"].items() if protected.get(p) != h]
    ctx.check("second aitp migrate: settings and product files unchanged", not changed, ", ".join(changed))
    ctx.check("second aitp migrate: CA files unchanged", ca_hashes(ctx, names) == cas)


def migrate_killed_at(ctx: Ctx, point: str) -> str:
    """Starts `aitp migrate` with the test pause point `point` (see
    src/service_migration/pause.rs), waits until it pauses there, kills
    it. Returns what it printed."""
    process = ctx.aitp_background(None, "migrate", extra={"AITP_TEST_MIGRATE_PAUSE": point})
    seen = []
    assert process.stdout is not None
    for line in process.stdout:
        seen.append(line.rstrip("\n"))
        if line.startswith("paused at "):
            break
    paused = bool(seen) and seen[-1] == f"paused at {point}"
    Ctx.kill_tree(process)
    ctx.check(f"migrate paused at {point}, then killed", paused, ctx.redact(" | ".join(seen))[-600:])
    return "\n".join(seen)


def scenario_migrate_killed(ctx: Ctx) -> None:
    """Matrix #4: `aitp migrate` killed between two side effects of step 3
    (after the first old service was stopped, before its definition was
    deleted), run again and killed right after the switch point (registry
    written, intent not yet deleted), then run to the end: the environments
    that ran before the first attempt are enabled, the stopped one is not,
    nothing old is left."""
    names = ["default", "claude", "codex"]
    _, before = legacy_layout(ctx, names)
    ctx.stop_env("codex")
    ctx.install("candidate")
    ids = {name: ("default" if name == "default" else ctx.env_dir(name).name) for name in names}
    running = ["default", "claude"]

    migrate_killed_at(ctx, "before-remove#1")
    first = ctx.observe("killed before the first removal")
    intent = ctx.root / "migrate-intent.json"
    recorded = json.loads(intent.read_text()).get("running") if intent.exists() else None
    ctx.check("killed run 1: the intent holds what ran", recorded == sorted(ids[n] for n in running),
              f"intent={recorded}")
    ctx.check("killed run 1: still the old layout", "services.json" not in first["services"])

    migrate_killed_at(ctx, "registry")
    second = ctx.observe("killed after the switch point")
    ctx.check("killed run 2: services.json written, intent still there",
              "services.json" in second["services"] and intent.exists())
    ctx.check("killed run 2: no old service process left", not old_services(second),
              str([p["argv"] for p in old_services(second)]))

    result = run_migrate(ctx, "third run")
    ctx.check("third run: exit 0", result.returncode == 0, f"exit={result.returncode}")
    ctx.wait_listening(running)
    after = ctx.observe("after the third run")
    entries = json.loads((ctx.root / "services.json").read_text()).get("environments", {})
    enabled = sorted(n for n in names if entries.get(ids[n], {}).get("enabled") is True)
    ctx.check("the environments that ran before the first attempt are enabled", enabled == sorted(running),
              f"enabled={enabled}")
    ctx.check("the stopped one is not, migrated-unknown",
              entries.get(ids["codex"], {}).get("origin") == "migrated-unknown"
              and entries.get(ids["codex"], {}).get("enabled") is False, str(entries.get(ids["codex"])))
    ctx.check("no intent file", not intent.exists())
    old_units = [u for u in after["services"]["unit_files"] if OLD_UNIT.match(u)]
    ctx.check("no old unit, pid file or process left",
              not old_units and not after["services"]["pid_files"] and not old_services(after),
              f"units={old_units} pids={list(after['services']['pid_files'])}")
    ctx.check("exactly one supervisor runs", len(supervisors(after)) == 1)
    check_started_by_migrate(ctx, "after the third run", after)
    for name in running:
        ok, detail = ctx.roundtrip(name, "after the third run")
        ctx.check(f"{name}: forwards through its own listener", ok, detail)
    changed = [p for p, h in after["protected_sha256"].items() if before["protected_sha256"].get(p) != h]
    ctx.check("settings and product files unchanged", not changed, ", ".join(changed))

def candidate_release() -> Path:
    """A flat release directory for this branch's setup.sh: the candidate
    as aitp-linux-x86_64 and a schema-1 manifest naming it (the canonical
    one-line form the release writes)."""
    release = Path("/tmp/candidate-release")
    shutil.rmtree(release, ignore_errors=True)
    release.mkdir(mode=0o755)
    asset = release / "aitp-linux-x86_64"
    shutil.copyfile(CANDIDATE, asset)
    asset.chmod(0o755)
    version = subprocess.run([str(asset), "--version"], capture_output=True, text=True, check=True,
                             env={"PATH": "/usr/bin:/bin", "HOME": "/tmp"}).stdout.split()[-1]
    manifest = {"assets": {asset.name: {"sha256": sha256_file(asset), "size": asset.stat().st_size}},
                "distribution": "aitp", "manifest_schema": 1, "version": version}
    (release / "aitp-manifest.json").write_text(json.dumps(manifest, separators=(",", ":")) + "\n")
    return release


def scenario_m7_setup_script(ctx: Ctx) -> None:
    """Matrix #7: this branch's scripts/setup.sh (the real one-liner flow)
    over a 0.2.1 layout: default + isolated Claude + isolated Codex, Codex
    stopped. The script installs the candidate from a loopback download
    base, runs `aitp init` and then `aitp migrate`: exit 0, the layout is
    migrated (the environments that ran enabled, Codex `migrated-unknown`),
    one supervisor started by migrate, nothing old left, listen addresses,
    CA files and protected files unchanged."""
    names = ["default", "claude", "codex"]
    _, before = legacy_layout(ctx, names)
    ctx.stop_env("codex")
    ids = {name: ("default" if name == "default" else ctx.env_dir(name).name) for name in names}
    running = ["default", "claude"]
    listens = {name: ctx.config(name)["listen"] for name in names}
    cas = ca_hashes(ctx, names)
    protected = before["protected_sha256"]
    release = candidate_release()
    spec = ENVIRONMENTS["default"]

    result = ctx.serve_oneliner(release, SETUP_SCRIPT, "--base-url", f"http://127.0.0.1:{GATEWAY_PORT}",
                                "--api-key", spec.key, label="branch setup.sh over 0.2.1", timeout=300)
    ctx.info("setup.sh output", ctx.redact((result.stdout + result.stderr).strip())[-2500:])
    ctx.check(f"setup.sh exit {result.returncode}", result.returncode == 0)
    ctx.check("setup.sh ran aitp migrate (its report is in the output)",
              "uses the single" in result.stdout and "service: running (pid " in result.stdout)
    ctx.check("the installed program is the candidate", sha256_file(ctx.program) == sha256_file(CANDIDATE))
    ctx.wait_listening(running)
    after = ctx.observe("after setup.sh")

    services = ctx.root / "services.json"
    entries = json.loads(services.read_text()).get("environments", {}) if services.exists() else {}
    enabled = sorted(n for n in names if entries.get(ids[n], {}).get("enabled") is True)
    ctx.check("services.json: the environments that ran are enabled", enabled == sorted(running),
              f"enabled={enabled}")
    codex = entries.get(ids["codex"], {})
    ctx.check("services.json: codex registered, not enabled, migrated-unknown",
              codex.get("enabled") is False and codex.get("origin") == "migrated-unknown", f"codex={codex}")
    ctx.check("migrate-intent.json is gone", not (ctx.root / "migrate-intent.json").exists())
    old_units = [u for u in after["services"]["unit_files"] if OLD_UNIT.match(u)]
    ctx.check("no old unit, pid file or process left",
              not old_units and not after["services"]["pid_files"] and not old_services(after),
              f"units={old_units} pids={list(after['services']['pid_files'])}")
    sups = supervisors(after)
    ctx.check("exactly one supervisor runs", len(sups) == 1, str([(p["pid"], p["argv"]) for p in sups]))
    check_started_by_migrate(ctx, "after setup.sh", after)
    sup = sups[0]["pid"] if len(sups) == 1 else None
    for name in names:
        ctx.check(f"{name}: listen address unchanged", ctx.config(name)["listen"] == listens[name],
                  f"{listens[name]} -> {ctx.config(name)['listen']}")
    for name in running:
        port = int(listens[name].rsplit(":", 1)[1])
        owners = {l["pid"] for l in after["probe"]["listeners"] if l["port"] == port}
        ctx.check(f"{name}: listener held by the supervisor", sup is not None and owners == {sup},
                  f"owners={sorted(o for o in owners if o)} supervisor={sup}")
        ok, detail = ctx.roundtrip(name, "after setup.sh")
        ctx.check(f"{name}: forwards through its own listener with its own CA and key", ok, detail)
    ctx.check("CA files unchanged", ca_hashes(ctx, names) == cas,
              ", ".join(p for p, h in ca_hashes(ctx, names).items() if cas.get(p) != h))
    changed = [p for p, h in after["protected_sha256"].items() if protected.get(p) != h]
    ctx.check("settings and product files unchanged", not changed, ", ".join(changed))


def pending(text: str) -> Callable[[Ctx], None]:
    def run(ctx: Ctx) -> None:
        raise Pending(text)
    return run


@dataclass(frozen=True)
class Scenario:
    run: Callable[[Ctx], None]
    matrix: str  # rev 6.1 §9 number, "-" for none
    modes: tuple[str, ...]  # () = real machine only
    title: str


LINUX = ("systemd", "plain")

# Matrix numbers: rev 6.1 §9 (replaces rev 5 §4). Pending entries say what
# PR3b adds; README.md "Matrix hooks" has the details.
SCENARIOS: dict[str, Scenario] = {
    "baseline": Scenario(scenario_baseline, "-", LINUX,
                         "0.2.1 layout + candidate status/launcher/restart/reboot (today's behavior)"),
    "legacy-oneliner": Scenario(scenario_legacy_oneliner, "6", LINUX,
                                "pinned 0.2.1 one-liner reinstalls 0.2.1; keeps a newer program"),
    "migrate-probe": Scenario(scenario_migrate_probe, "10", LINUX,
                              "PR3b steps 1-4 (discover / intent / stop / port check) via __migrate-probe"),
    "migrate": Scenario(scenario_migrate, "1, 3", LINUX,
                        "`aitp migrate` from 0.2.1 (default + 2 isolated, one stopped); rerun is a no-op"),
    "m1-update-migrate": Scenario(pending(
        "default + claude + codex with 0.2.1; install candidate (update emulation); old layout keeps serving; "
        "`aitp migrate` -> 0, only the supervisor runs, same listens, protected files unchanged"),
        "1", LINUX, "update to 0.3, then migrate"),
    "m2-isolated-only": Scenario(pending(
        "claude + codex only (no default config.json); migrate -> 0; default not in services.json"),
        "2", LINUX, "only isolated environments"),
    "m3-partly-running": Scenario(pending(
        "three environments, `aitp stop` one; migrate -> running ones enabled, the stopped one "
        "enabled=false origin=migrated-unknown"), "3", LINUX, "some running, some stopped"),
    "migrate-killed": Scenario(scenario_migrate_killed, "4", LINUX,
                               "`aitp migrate` killed inside step 3 and after the switch point, then run again"),
    "m4-kill-and-rerun": Scenario(pending(
        "kill `aitp migrate` before/after each step-3 side effect and after step 5 (test-only pause points); "
        "rerun -> 0; the running set is not lost"), "4", LINUX, "interrupted migrate converges"),
    "m5-stale-unit": Scenario(pending(
        "after migrate put back the default and one isolated old unit (systemd) / start old workers (plain), "
        "reboot; they exit non-zero with the log line; `aitp migrate` removes them"),
        "5", LINUX, "leftover old definitions after migration"),
    "m6-old-layout": Scenario(scenario_m6_old_layout, "6", LINUX,
                              "old layout: candidate uninstall, then the pinned 0.2.1 one-liner"),
    "m6-new-layout": Scenario(scenario_m6_new_layout, "6", LINUX,
                              "single service running: candidate uninstall, then the pinned 0.2.1 one-liner"),
    "m6-mid-migration": Scenario(scenario_m6_mid_migration, "6", LINUX,
                                 "migration step 3 interrupted (emulated): uninstall, then 0.2.1"),
    "m6-leftover-intent": Scenario(scenario_m6_leftover_intent, "6", LINUX,
                                   "leftover migrate-intent.json: uninstall, then 0.2.1"),
    "m7-setup-script": Scenario(scenario_m7_setup_script, "7", LINUX,
                                "this branch's setup.sh (loopback download base) over 0.2.1: installs, init, migrate"),
    "m8-macos": Scenario(pending("real Mac only, see README"), "8", (), "macOS: bootout / bootstrap interrupted"),
    "m9-windows-setup": Scenario(pending("real Windows only, see README"), "9", (),
                                 "Windows one-liner stops every holder of aitp.exe"),
    "m10-respawned-old-proxy": Scenario(pending(
        "systemd: start the old unit between discovery and step 4 (pause point); plain: start a 0.2.1 worker, "
        "delete its aitp.pid; migrate -> 1 naming the address; rerun after killing it -> 0"),
        "10", LINUX, "old proxy alive without a record"),
    "m11-windows-stopped-default": Scenario(pending("real Windows only, see README"), "11", (),
                                            "Windows: default configured but stopped, one-liner"),
    "m12-install-only": Scenario(pending(
        "0.3 setup.sh --install-only and --no-start over a 0.2.1 layout: no migrate, no intent file, old "
        "services untouched (Windows part on the real machine)"), "12", LINUX, "--install-only / --no-start"),
    "m13-probe-errors": Scenario(pending(
        "unreadable services.json (chmod 000), corrupt migrate-intent.json, a listen held by a foreign "
        "process, systemctl failing (PATH shim); migrate -> 1, nothing stopped"), "13", LINUX,
        "probe / manager / intent errors refuse"),
}


# ---------------------------------------------------------------- main


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("probe")
    sub.add_parser("list")
    run = sub.add_parser("run")
    run.add_argument("--scenario", required=True, choices=sorted(SCENARIOS))
    run.add_argument("--mode", required=True, choices=("systemd", "plain"))
    args = parser.parse_args()

    if args.command == "probe":
        print(json.dumps(probe()))
        return 0
    if args.command == "list":
        for name, item in SCENARIOS.items():
            print(json.dumps({"name": name, "matrix": item.matrix, "modes": item.modes, "title": item.title}))
        return 0

    if os.environ.get("AITP_LEGACY_CONTAINER") != "1" or not Path("/.dockerenv").exists() or os.getuid() != 0:
        print("refusing: run only inside a container started by tests/legacy/harness.py", file=sys.stderr)
        return 2
    scenario = SCENARIOS[args.scenario]
    if args.mode not in scenario.modes:
        print(f"[SKIP] {args.scenario} does not run in mode {args.mode} (modes: {scenario.modes or 'real machine'})")
        return 5
    EVIDENCE.mkdir(exist_ok=True)
    ctx = Ctx(mode=args.mode, scenario=args.scenario)
    outcome = "done"
    try:
        scenario.run(ctx)
    except Pending as error:
        outcome = "pending"
        ctx.log(f"[PENDING] {args.scenario}: {error}")
    except Failed as error:
        outcome = "aborted"
        ctx.check("scenario precondition", False, str(error))
    finally:
        if ctx.user is not None:
            try:
                ctx.observe("final")
            except Exception as error:  # evidence is best effort at the end
                ctx.info("final snapshot", f"failed: {error}")
        if ctx.gateway is not None:
            ctx.gateway.terminate()
    failed = [r for r in ctx.results if r["status"] == "FAIL"]
    summary = {"scenario": args.scenario, "mode": args.mode, "outcome": outcome,
               "passed": sum(r["status"] == "PASS" for r in ctx.results), "failed": len(failed),
               "results": ctx.results}
    (EVIDENCE / "summary.json").write_text(json.dumps(summary, indent=2))
    print(f"SUMMARY scenario={args.scenario} mode={args.mode} outcome={outcome} "
          f"passed={summary['passed']} failed={summary['failed']}", flush=True)
    if failed:
        return 1
    if outcome == "pending":
        return 5
    return 0


if __name__ == "__main__":
    sys.exit(main())
