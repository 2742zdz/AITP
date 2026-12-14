#!/usr/bin/env python3
"""End-to-end acceptance run of an ``aitp`` binary against two mock Gateways.

Standard library only; run with ``python3 -I``. Builds nothing: pass the
binary under test with ``--aitp``. Everything happens in a temporary HOME
(``HOME``, ``AITP_HOME=$HOME/.aitp``, ``CLAUDE_CONFIG_DIR=$HOME/.claude``);
the real ``~/.claude`` / ``~/.aitp`` are never read or written, no system
service is installed (a ``systemctl``/``launchctl`` shim that always fails is
first on ``PATH``), and every process and directory is removed on exit,
failure or Ctrl-C (``--keep`` keeps the directory for inspection).

Scenarios (see README.md):

1. baseline: requests through the proxy reach Gateway A with A's key and the
   exact request bytes;
2. switch while a stream is in flight (``--switch reinit|profile-use|all``);
3. rollback drill old -> new -> old (new key) -> new (needs ``--old-aitp``);

``--claude <path>`` adds the real Claude Code binary as a second driver for
scenarios 1 and 2. Exit status: 1 if any check FAILs (with ``--strict`` also
when a known gap of the current release, XFAIL, remains).
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import ssl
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

# A body that a re-serializing proxy would change: odd spacing, key order,
# escaped and raw non-ASCII text.
def message_body(stream: bool, text: str = "e2e") -> bytes:
    return (
        '{"model":"claude-e2e-model",  "max_tokens":32,"stream":%s,'
        '"messages":[{"role":"user","content":"%s h\\u00e9llo  ünïcode"}],'
        '"metadata":{"user_id":"e2e"}}' % ("true" if stream else "false", text)
    ).encode()


def sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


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


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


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

    def check(self, scenario: str, name: str, ok: bool, evidence: str, known_gap: bool = False):
        """known_gap: a requirement the current release is known to miss."""
        if known_gap:
            self.add(scenario, name, "XPASS" if ok else "XFAIL", evidence)
        else:
            self.add(scenario, name, "PASS" if ok else "FAIL", evidence)
        return ok

    def summary(self) -> dict:
        counts = {status: 0 for status in self.ORDER}
        for row in self.rows:
            counts[row[2]] += 1
        return counts


# --------------------------------------------------------------- processes


class Cleanup:
    """Undo stack run on exit, failure, Ctrl-C and SIGTERM."""

    def __init__(self) -> None:
        self.actions: list[tuple[str, callable]] = []

    def push(self, label: str, action) -> None:
        self.actions.append((label, action))

    def run(self) -> None:
        # A second Ctrl-C must not abandon processes half way.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        while self.actions:
            label, action = self.actions.pop()
            try:
                action()
            except Exception as error:  # keep cleaning
                print(f"cleanup: {label}: {error}", file=sys.stderr)


def stop_process(proc: subprocess.Popen, timeout: float = 5) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=timeout)


class Gateway:
    def __init__(self, gateway_id: str, root: Path, cleanup: Cleanup, accept_keys) -> None:
        self.id = gateway_id
        self.log_path = root / f"gateway-{gateway_id}.jsonl"
        self.stderr_path = root / f"gateway-{gateway_id}.stderr"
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
        self.proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=open(self.stderr_path, "wb"),
            text=True,
            start_new_session=True,
        )
        cleanup.push(f"gateway {gateway_id}", lambda: stop_process(self.proc))
        line = self.proc.stdout.readline()
        if not line.startswith("READY port="):
            raise RuntimeError(f"gateway {gateway_id} did not start: {line!r}")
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

    def count(self, path: str) -> int:
        return sum(
            1 for r in self.records() if r["event"] == "request" and r["path"].startswith(path)
        )


class Workspace:
    """A temporary user profile with its own AITP and Claude directories."""

    def __init__(self, base: Path, name: str, cleanup: Cleanup, mode: str) -> None:
        self.cleanup = cleanup
        self.mode = mode
        self.root = base / name
        self.home = self.root / "home"
        self.aitp_home = self.home / ".aitp"
        self.claude_dir = self.home / ".claude"
        self.shim = self.root / "shim"
        self.work = self.root / "work"
        for path in (self.home, self.shim, self.work):
            path.mkdir(parents=True)
        self.shim_log = self.root / "service-manager-shim.log"
        for tool in ("systemctl", "launchctl"):
            script = self.shim / tool
            script.write_text(
                "#!/bin/sh\n"
                f"echo \"$0 $*\" >> '{self.shim_log}'\n"
                "echo 'e2e harness: service managers are disabled' >&2\n"
                "exit 1\n"
            )
            script.chmod(0o755)
        self.foreground: subprocess.Popen | None = None
        self.last_binary: str | None = None
        cleanup.push(f"proxy in {self.root}", self.stop_proxy)

    def env(self, **extra) -> dict:
        env = {
            key: value
            for key, value in os.environ.items()
            if key in ("LANG", "LC_ALL", "TERM", "TMPDIR", "SYSTEMROOT")
        }
        env.update(
            PATH=os.pathsep.join([str(self.shim), "/usr/bin", "/bin", "/usr/sbin", "/sbin"]),
            HOME=str(self.home),
            USERPROFILE=str(self.home),
            AITP_HOME=str(self.aitp_home),
            CLAUDE_CONFIG_DIR=str(self.claude_dir),
            XDG_CONFIG_HOME=str(self.home / ".config"),
            XDG_DATA_HOME=str(self.home / ".local" / "share"),
            XDG_CACHE_HOME=str(self.home / ".cache"),
        )
        for name in PROXY_ENV:
            env.pop(name, None)
        env.update({k: v for k, v in extra.items() if v is not None})
        return env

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
        result = subprocess.run(
            [binary, *args],
            env=self.env(**env),
            cwd=self.work,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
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
        if self.mode == "background" and not wait_listening(self.listen(), 15):
            raise RuntimeError(f"proxy not listening on {self.listen()} after init")
        return result

    def start_foreground(self, binary: str) -> None:
        log = open(self.root / "foreground-proxy.log", "ab")
        self.foreground = subprocess.Popen(
            [binary],
            env=self.env(),
            cwd=self.work,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self.last_binary = binary
        if not wait_listening(self.listen(), 15):
            raise RuntimeError(f"foreground proxy not listening on {self.listen()}")

    def proxy_pid(self) -> int | None:
        if self.foreground is not None and self.foreground.poll() is None:
            return self.foreground.pid
        try:
            return int(json.loads((self.aitp_home / "aitp.pid").read_text())["pid"])
        except (OSError, ValueError, KeyError):
            return None

    def proxy_binary(self) -> str | None:
        pid = self.proxy_pid()
        if pid is None:
            return None
        try:
            return os.readlink(f"/proc/{pid}/exe")
        except OSError:
            return None

    def restart_proxy(self, binary: str) -> None:
        """Foreground mode: what a user does after `init` (stop, start again)."""
        if self.foreground is not None:
            stop_process(self.foreground)
        self.start_foreground(binary)

    def stop_proxy(self) -> None:
        if self.foreground is not None:
            stop_process(self.foreground)
            self.foreground = None
        if self.mode != "background" or not (self.aitp_home / "config.json").exists():
            return
        if self.last_binary and os.path.exists(self.last_binary):
            try:
                self.aitp(self.last_binary, "stop", timeout=30)
            except subprocess.TimeoutExpired:
                pass
        # Fallback: only a process whose environment names this workspace.
        pid = self.proxy_pid()
        if pid is None or not IS_LINUX:
            return
        try:
            environ = Path(f"/proc/{pid}/environ").read_bytes()
        except OSError:
            return
        if str(self.aitp_home).encode() in environ:
            os.kill(pid, signal.SIGKILL)

    def snapshot(self) -> dict:
        """Every file under HOME: mode, size, sha256; JSON files redacted."""
        files = {}
        for path in sorted(self.home.rglob("*")):
            if not path.is_file() or path.name.endswith(".lock") or path.suffix == ".log":
                continue
            data = path.read_bytes()
            entry = {
                "mode": oct(path.stat().st_mode & 0o777),
                "size": len(data),
                "sha256": sha256(data),
            }
            if path.suffix == ".json" and path.name != "aitp.pid":
                try:
                    entry["json"] = redact(json.loads(data))
                except ValueError:
                    pass
            files[str(path.relative_to(self.home))] = entry
        return files


# ------------------------------------------------------------------ driver


class Response:
    def __init__(self) -> None:
        self.status = 0
        self.headers: dict[str, str] = {}
        self.body = b""
        self.events: list[tuple[float, str]] = []  # (time, event name)
        self.error: str | None = None
        self.first_byte = threading.Event()

    @property
    def gateway(self) -> str | None:
        return self.headers.get("x-e2e-gateway")

    @property
    def completed_stream(self) -> bool:
        return any(name == "message_stop" for _, name in self.events) and self.error is None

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
        chunks = sum(1 for _, name in self.events if name == "content_block_delta")
        return (
            f"status={self.status} gateway={self.gateway} deltas={chunks} "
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
) -> Response:
    """One request to https://api.anthropic.com through the AITP proxy
    (HTTP CONNECT), trusting only the AITP installation CA."""
    response = Response()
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
        response.first_byte.set()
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
                        response.first_byte.set()
    except Exception as error:  # evidence, not a crash
        response.error = f"{type(error).__name__}: {error}"
    finally:
        response.first_byte.set()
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


def auth_hash_of(record: dict) -> str | None:
    auth = record["headers"].get("authorization") or ""
    marker = "sha256="
    if marker not in auth:
        return None
    return auth.split(marker, 1)[1].rstrip(")")


# ------------------------------------------------------------ Claude Code


class ClaudeSession:
    """`claude -p --input-format stream-json` in the workspace profile; the
    session reads its proxy, CA and token from settings.json at start."""

    def __init__(self, ws: Workspace, binary: str, cleanup: Cleanup) -> None:
        self.lines: list[dict] = []
        self.log = open(ws.root / "claude-session.jsonl", "a")
        self.proc = subprocess.Popen(
            [
                binary,
                "-p",
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json",
                "--verbose",
            ],
            env=ws.env(DISABLE_AUTOUPDATER="1", DISABLE_TELEMETRY="1"),
            cwd=ws.work,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        cleanup.push("claude session", lambda: stop_process(self.proc))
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

    def wait_results(self, count: int, timeout: float) -> list[dict]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and len(self.results()) < count:
            if self.proc.poll() is not None:
                self.reader.join(2)
                break
            time.sleep(0.2)
        return self.results()

    def close(self) -> None:
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            stop_process(self.proc)
        self.reader.join(2)


def short_result(result: dict | None) -> str:
    if not result:
        return "no result"
    text = str(result.get("result", ""))[:160].replace("\n", " ")
    return f"subtype={result.get('subtype')} is_error={result.get('is_error')} result={text!r}"


# --------------------------------------------------------------- scenarios


class Run:
    def __init__(self, args: argparse.Namespace, cleanup: Cleanup) -> None:
        self.args = args
        self.results = Results()
        self.cleanup = cleanup
        self.base = Path(tempfile.mkdtemp(prefix="aitp-e2e-"))
        self.base.chmod(0o700)
        if args.keep:
            cleanup.push("kept workspace", lambda: print(f"kept: {self.base}"))
        else:
            self.cleanup.push("temp dir", lambda: shutil.rmtree(self.base, ignore_errors=True))
        self.keys = {
            "A": f"sk-e2e-A-{uuid.uuid4().hex}",
            "B": f"sk-e2e-B-{uuid.uuid4().hex}",
            "A2": f"sk-e2e-A2-{uuid.uuid4().hex}",
        }
        self.gateway_a = Gateway("A", self.base, self.cleanup, [self.keys["A"], self.keys["A2"]])
        self.gateway_b = Gateway("B", self.base, self.cleanup, [self.keys["B"]])
        self.evidence_dir = Path(args.evidence_dir) if args.evidence_dir else self.base / "evidence"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        print(f"workspace: {self.base}")
        print(f"aitp under test: {args.aitp} ({self.version(args.aitp)})")
        print(f"gateway A: {self.gateway_a.url}  gateway B: {self.gateway_b.url}")
        print(f"proxy mode: {args.mode}")

    @staticmethod
    def version(binary: str) -> str:
        try:
            return subprocess.run(
                [binary, "--version"], capture_output=True, text=True, timeout=10
            ).stdout.strip()
        except OSError as error:
            return f"unavailable: {error}"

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
        self.results.check(
            name,
            "settings.json gives Claude Code A's key and the local proxy",
            key == self.keys["A"]
            and ws.settings_env().get("https_proxy") == f"http://{ws.listen()}",
            f"https_proxy={ws.settings_env().get('https_proxy')} listen={ws.listen()} "
            f"token sha256={key_hash(key)} expected={key_hash(self.keys['A'])}",
        )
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
                and record is not None
                and record["body_sha256"] == expected_sha
                and auth_hash_of(record) == key_hash(self.keys["A"])
                and not self.gateway_b.tagged(tag)
                and (path != "/v1/messages" or body is None or b'"stream":false' in body or response.completed_stream)
            )
            self.results.check(
                name,
                f"{label} reaches A with A's key and identical bytes",
                ok,
                f"client: {response.describe()} sent_sha256={expected_sha[:16]}\n"
                f"{gateway_evidence(record)}",
            )
        # Claude Code without a client credential (e.g. a client that relies
        # on the proxy): the proxy adds the configured key.
        tag = f"baseline-noauth-{uuid.uuid4().hex[:8]}"
        response = self.send(ws, tag, "POST", "/v1/messages", message_body(False), None)
        records = self.gateway_a.tagged(tag)
        record = records[0] if records else None
        self.results.check(
            name,
            "request without Authorization gets A's configured key",
            response.status == 200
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
        before = self.gateway_a.count("/v1/messages")
        before_b = self.gateway_b.count("/v1")
        session = ClaudeSession(ws, self.args.claude, self.cleanup)
        session.send("Reply with the word ok.")
        results = session.wait_results(1, 120)
        session.close()
        result = results[0] if results else None
        records = [
            r
            for r in self.gateway_a.records()
            if r["event"] == "request" and r["path"].startswith("/v1/messages")
        ][before:]
        auth_ok = bool(records) and all(auth_hash_of(r) == key_hash(self.keys["A"]) for r in records)
        self.results.check(
            name,
            "claude -p turn is answered by A with A's key",
            bool(result)
            and not result.get("is_error")
            and "gateway A" in str(result.get("result"))
            and auth_ok
            and self.gateway_b.count("/v1") == before_b,
            f"claude: {short_result(result)}\n"
            f"A received {len(records)} /v1/messages* request(s); "
            f"user-agents={sorted({r['headers'].get('user-agent', '') for r in records})}\n"
            + "\n".join(gateway_evidence(r) for r in records[:4]),
        )

    # ---------------------------------------------------------- scenario 2

    def switch(self, strategy: str, ws: Workspace) -> tuple[bool, str]:
        """Point Claude Code at B. Returns (performed, evidence)."""
        if strategy == "reinit":
            before = ws.listen()
            result = ws.init(self.args.aitp, self.gateway_b.url, self.keys["B"])
            if ws.mode == "foreground":
                ws.restart_proxy(self.args.aitp)
            lines = [l for l in (result.stdout + result.stderr).splitlines() if "proxy" in l.lower()]
            return True, f"aitp init (B); listen {before} -> {ws.listen()}; " + " | ".join(lines)
        if strategy == "profile-use":
            probe = ws.aitp(self.args.aitp, "profile", "list")
            if probe.returncode != 0:
                first = (probe.stderr or probe.stdout).strip().splitlines()[:1]
                return False, f"`aitp profile list` unavailable: {first}"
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
            if add.returncode != 0 or use.returncode != 0:
                raise RuntimeError(
                    f"profile switch failed: add={add.returncode} {add.stderr.strip()} "
                    f"use={use.returncode} {use.stderr.strip()}"
                )
            return True, f"aitp provider add + profile use: {use.stdout.strip()[:200]}"
        raise ValueError(strategy)

    def scenario_switch(self, strategy: str) -> None:
        name = f"2 switch ({strategy}, {self.args.mode})"
        ws = self.workspace(f"switch-{strategy}")
        if strategy == "profile-use":
            probe = ws.aitp(self.args.aitp, "profile", "list")
            if probe.returncode != 0:
                first = (probe.stderr or probe.stdout).strip().splitlines()[:1]
                self.results.add(
                    name,
                    "switch",
                    "SKIP",
                    f"`aitp profile list` is not available in this build: {first}",
                )
                return
        self.bring_up(ws, self.args.aitp, self.gateway_a.url, self.keys["A"])
        # What a Claude Code session started now holds for its lifetime.
        session_listen = ws.listen()
        session_key = ws.session_key()
        session_ca = ws.ca_path()
        tag = f"inflight-{uuid.uuid4().hex[:8]}"
        chunks, delay_ms = 12, 400
        holder: dict = {}

        def stream() -> None:
            holder["response"] = proxy_request(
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
            )

        thread = threading.Thread(target=stream, daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not self.gateway_a.tagged(tag):
            time.sleep(0.05)
        time.sleep(delay_ms / 1000 * 2)  # a few chunks are out
        switch_at = time.monotonic()
        try:
            performed, how = self.switch(strategy, ws)
        except Exception as error:
            thread.join(chunks * delay_ms / 1000 + 10)
            self.results.add(name, "switch command", "FAIL", f"{type(error).__name__}: {error}")
            ws.stop_proxy()
            return
        if not performed:
            thread.join(chunks * delay_ms / 1000 + 10)
            self.results.add(name, "switch", "SKIP", how)
            ws.stop_proxy()
            return
        self.results.add(
            name, "switch performed", "INFO", f"{how}\nswitch took {time.monotonic() - switch_at:.2f}s"
        )
        thread.join(chunks * delay_ms / 1000 + 20)
        response: Response = holder.get("response") or Response()
        # Gateway A notices a vanished peer only at its next write.
        deadline = time.monotonic() + delay_ms / 1000 * 3
        while time.monotonic() < deadline and not self.gateway_a.tagged(tag, "response_end"):
            time.sleep(0.05)
        ends = self.gateway_a.tagged(tag, "response_end")
        end = ends[0] if ends else {}
        before_switch = sum(1 for t, n in response.events if n == "content_block_delta" and t < switch_at)
        known_gap = strategy == "reinit"
        foreground_reinit = known_gap and ws.mode == "foreground"
        self.results.check(
            name,
            "stream in flight during the switch completes from A",
            response.status == 200
            and response.gateway == "A"
            and response.completed_stream
            and response.text.count("[gateway A") == chunks,
            f"client: {response.describe()}; deltas before switch={before_switch}/{chunks}\n"
            f"gateway A: chunks_sent={end.get('chunks_sent')} completed={end.get('completed')} "
            f"error={end.get('error')}",
            known_gap=known_gap,
        )
        # The next request of the same session: same proxy address and the
        # token the session started with. (Claude Code 2.1.326 re-reads the
        # token from settings.json after a 401; the Claude driver shows it.)
        listen_now = ws.listen()
        self.results.check(
            name,
            "proxy address unchanged (running sessions keep working)",
            listen_now == session_listen,
            f"session proxy={session_listen} config now={listen_now}",
            # init sees the port held by a process that is not its managed
            # service and allocates another one.
            known_gap=foreground_reinit,
        )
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
        reached = (b_records or a_records or [None])[0]
        self.results.check(
            name,
            "next request of the same session goes to B",
            bool(b_records) and not a_records,
            f"client: {nxt.describe()}\n{gateway_evidence(reached)}",
            known_gap=foreground_reinit,
        )
        self.results.check(
            name,
            "next request of the same session is accepted by B (B's key on the wire)",
            nxt.status == 200
            and nxt.gateway == "B"
            and bool(b_records)
            and auth_hash_of(b_records[0]) == key_hash(self.keys["B"]),
            f"session token sha256={key_hash(session_key)} (A={key_hash(self.keys['A'])}, "
            f"B={key_hash(self.keys['B'])}); B saw "
            f"{b_records[0]['headers'].get('authorization') if b_records else None}; status={nxt.status}",
            known_gap=known_gap,
        )
        # A new session re-reads settings.json.
        if listen_now and wait_listening(listen_now, 5):
            fresh_tag = f"fresh-{uuid.uuid4().hex[:8]}"
            fresh = self.send(ws, fresh_tag, "POST", "/v1/messages", message_body(True, "fresh"), ws.session_key())
            records = self.gateway_b.tagged(fresh_tag)
            self.results.check(
                name,
                "a new session (re-reads settings.json) is answered by B with B's key",
                fresh.status == 200
                and fresh.gateway == "B"
                and bool(records)
                and auth_hash_of(records[0]) == key_hash(self.keys["B"]),
                f"client: {fresh.describe()}\n{gateway_evidence(records[0] if records else None)}",
            )
        if self.args.claude:
            self.claude_switch(strategy)
        ws.stop_proxy()

    def claude_switch(self, strategy: str) -> None:
        name = f"2 switch ({strategy}, {self.args.mode}, Claude Code)"
        ws = self.workspace(f"switch-{strategy}-claude")
        b_after_turn1 = None
        self.bring_up(ws, self.args.aitp, self.gateway_a.url, self.keys["A"])
        chunks = 12
        self.gateway_a.configure(chunk_delay=0.5, chunks=chunks)
        self.gateway_b.configure(chunk_delay=0.0, chunks=4)
        a_before = self.gateway_a.count("/v1/messages")
        b_before = self.gateway_b.count("/v1/messages")
        session = ClaudeSession(ws, self.args.claude, self.cleanup)
        try:
            session.send("First turn: reply with anything.")
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and self.gateway_a.count("/v1/messages") == a_before:
                time.sleep(0.1)
            time.sleep(1.2)
            performed, how = self.switch(strategy, ws)
            if not performed:
                self.results.add(name, "switch", "SKIP", how)
                return
            self.results.add(name, "switch performed during turn 1", "INFO", how)
            session.wait_results(1, 120)
            b_after_turn1 = self.gateway_b.count("/v1/messages")
            session.send("Second turn: reply with anything.")
            results = session.wait_results(2, 120)
        finally:
            session.close()
            self.gateway_a.configure(chunk_delay=0.0, chunks=4)
        turn1 = results[0] if results else None
        turn2 = results[1] if len(results) > 1 else None
        a_ends = [
            r for r in self.gateway_a.records() if r["event"] == "response_end"
        ]
        known_gap = strategy == "reinit"
        self.results.check(
            name,
            "turn 1 (streaming during the switch) completes from A",
            bool(turn1)
            and not turn1.get("is_error")
            and f"chunk {chunks}/{chunks}" in str(turn1.get("result")),
            f"turn 1: {short_result(turn1)}\n"
            f"A /v1/messages requests this session: {self.gateway_a.count('/v1/messages') - a_before}; "
            f"last A stream end: {a_ends[-1] if a_ends else None}",
            known_gap=known_gap,
        )
        b_all = [
            r
            for r in self.gateway_b.records()
            if r["event"] == "request" and r["path"].startswith("/v1/messages")
        ]
        self.results.add(
            name,
            "turn 1 requests that reached B (client retries after the cut)",
            "INFO",
            "\n".join(gateway_evidence(r) for r in b_all[b_before:b_after_turn1]) or "none",
        )
        b_records = b_all[b_after_turn1:]
        self.results.check(
            name,
            "turn 2 of the same session is answered by B with B's key",
            bool(turn2)
            and not turn2.get("is_error")
            and "gateway B" in str(turn2.get("result"))
            and bool(b_records)
            and all(auth_hash_of(r) == key_hash(self.keys["B"]) for r in b_records),
            f"turn 2: {short_result(turn2)}\nB received {len(b_records)} request(s)\n"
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
                # Rollback order from the plan: stop, init, start again.
                ws.stop_proxy()
            ws.init(binary, self.gateway_a.url, key, binary_updated=updated)
            if ws.mode == "foreground":
                ws.start_foreground(binary)
            previous_binary = binary
            snap = {
                "step": label,
                "binary": binary,
                "version": self.version(binary),
                "proxy_binary": ws.proxy_binary(),
                "listen": ws.listen(),
                "files": ws.snapshot(),
            }
            snapshots.append(snap)
            (self.evidence_dir / f"rollback-{label}.json").write_text(json.dumps(snap, indent=2))
            tag = f"rollback-{label}-{uuid.uuid4().hex[:6]}"
            response = self.send(ws, tag, "POST", "/v1/messages", message_body(True), ws.session_key())
            records = self.gateway_a.tagged(tag)
            self.results.check(
                name,
                f"step {label} ({snap['version']}): request reaches A with this step's key",
                response.status == 200
                and bool(records)
                and auth_hash_of(records[0]) == key_hash(key)
                and response.completed_stream,
                f"client: {response.describe()} running proxy={snap['proxy_binary']}\n"
                f"{gateway_evidence(records[0] if records else None)}",
            )
            self.results.check(
                name,
                f"step {label}: the running proxy is the binary that ran init",
                snap["proxy_binary"] is None or os.path.realpath(binary) == snap["proxy_binary"],
                f"init binary={os.path.realpath(binary)} proxy exe={snap['proxy_binary']} "
                f"(AITP_BINARY_UPDATED={'1' if updated else 'unset'})",
            )
            self.store_hooks(label, snap)
        first = snapshots[0]
        ca_rel = str(Path(ws.ca_path()).relative_to(ws.home))
        for snap in snapshots[1:]:
            self.results.check(
                name,
                f"{snap['step']}: CA and listen port unchanged since step 1",
                snap["files"].get(ca_rel, {}).get("sha256") == first["files"].get(ca_rel, {}).get("sha256")
                and snap["listen"] == first["listen"],
                f"CA {ca_rel} sha256 {first['files'].get(ca_rel, {}).get('sha256', '')[:16]} -> "
                f"{snap['files'].get(ca_rel, {}).get('sha256', '')[:16]}; listen {first['listen']} -> {snap['listen']}",
            )
        for before, after in zip(snapshots, snapshots[1:]):
            added = sorted(set(after["files"]) - set(before["files"]))
            removed = sorted(set(before["files"]) - set(after["files"]))
            changed = sorted(
                path
                for path in set(before["files"]) & set(after["files"])
                if before["files"][path]["sha256"] != after["files"][path]["sha256"]
                or before["files"][path]["mode"] != after["files"][path]["mode"]
            )
            self.results.add(
                name,
                f"files {before['step']} -> {after['step']}",
                "INFO",
                f"added={added}\nremoved={removed}\nchanged={changed}",
            )
        self.results.add(name, "evidence", "INFO", f"snapshots in {self.evidence_dir}")
        ws.stop_proxy()

    def store_hooks(self, label: str, snap: dict) -> None:
        """TODO(profiles PR): assert the provider catalogue, Codex config and
        compatibility projection (config.json api_key / providers.claude)
        survive each rollback step once the new store files exist."""
        return None

    # ------------------------------------------------------------------ main

    def run(self) -> int:
        scenarios = set(self.args.scenarios.split(","))
        if "1" in scenarios:
            self.scenario_baseline()
        if "2" in scenarios:
            strategies = ["reinit", "profile-use"] if self.args.switch == "all" else [self.args.switch]
            for strategy in strategies:
                self.scenario_switch(strategy)
        if "3" in scenarios:
            self.scenario_rollback()
        counts = self.results.summary()
        print("\nsummary: " + " ".join(f"{k}={v}" for k, v in counts.items()))
        failed = counts["FAIL"] + (counts["XFAIL"] if self.args.strict else 0)
        return 1 if failed else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--aitp", required=True, help="aitp binary under test")
    parser.add_argument("--old-aitp", help="older aitp binary for the rollback drill (scenario 3)")
    parser.add_argument("--claude", help="real Claude Code binary as a second driver (optional)")
    parser.add_argument(
        "--mode",
        choices=("background", "foreground"),
        default="background" if IS_LINUX else "foreground",
        help="background: aitp starts its own background proxy (Linux, no systemd); "
        "foreground: AITP_SKIP_START=1 and the harness runs `aitp` itself",
    )
    parser.add_argument("--switch", choices=("reinit", "profile-use", "all"), default="all")
    parser.add_argument("--scenarios", default="1,2,3", help="comma list of 1,2,3")
    parser.add_argument("--strict", action="store_true", help="XFAIL (known gaps) also fail the run")
    parser.add_argument("--keep", action="store_true", help="keep the temp workspace")
    parser.add_argument("--evidence-dir", help="write rollback snapshots here (kept)")
    args = parser.parse_args(argv)
    for attr in ("aitp", "old_aitp", "claude"):
        value = getattr(args, attr)
        if value:
            value = os.path.abspath(value)
            if not os.access(value, os.X_OK):
                parser.error(f"--{attr.replace('_', '-')}: not an executable file: {value}")
            setattr(args, attr, value)
    if args.mode == "background" and not IS_LINUX:
        parser.error("background mode needs Linux (elsewhere aitp would install a launchd/Windows service)")

    def on_term(signum, _frame):
        raise KeyboardInterrupt(f"signal {signum}")

    signal.signal(signal.SIGTERM, on_term)
    # A shell may start background jobs with SIGINT ignored; clean up anyway.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    cleanup = Cleanup()
    try:
        return Run(args, cleanup).run()
    except KeyboardInterrupt:
        print("interrupted; cleaning up", file=sys.stderr)
        return 130
    finally:
        cleanup.run()


if __name__ == "__main__":
    sys.exit(main())
