#!/usr/bin/env python3
"""Field gate 3: switch providers in the middle of a session, against a
real Anthropic-compatible Gateway.

Standard library only; run with ``python3 -I``. Reuses the isolation,
cleanup and drivers of ``scripts/e2e/run_acceptance.py`` (one sanitized
environment in a temporary workspace, the ``systemctl`` shim on Linux,
process-group cleanup), but the two providers are real:

* provider A = ``relay.py --id A`` in front of the real Gateway. AITP holds a
  synthetic key for A; the relay accepts only that key and replaces it with
  the real key upstream. It also slows the stream down (``--event-delay``)
  so the answer is still streaming when the switch happens.
* provider B = ``relay.py --id B`` in front of the same Gateway. AITP holds
  the real key for B (given on standard input, never on a command line); the
  relay forwards only that key.

The relays' logs prove which provider served which request and with which
credential. Neither the key nor the Gateway URL is printed or written
outside the workspace (the workspace copy is 0600 and removed at the end).

With ``--claude`` the driver is a real Claude Code session
(``claude -p --input-format stream-json``):

1. turn 1 asks for a long answer; it streams from A;
2. while it streams: ``aitp profile use field-b`` (must confirm ``已切换到``),
   or with ``--switch ui`` the page's API (``POST /api/profiles/<id>/use``
   in an ``aitp ui`` session opened before the stream; must answer
   ``disk=committed proxy=applied``);
3. turn 1 must finish from A (complete stream, Claude Code's result is the
   whole answer), and nothing of turn 1 may reach B;
4. turn 2 of the same session (sent after ``--settle`` seconds) must be
   answered by B with B's key, and no request may start at A after the
   switch;
5. a new session must be answered by B.

Without ``--claude`` the same with raw requests through the proxy (a
streaming ``/v1/messages`` on A during the switch; then ``/v1/messages``,
``count_tokens`` and ``/v1/models`` on B).

Exit status as run_acceptance.py: 0 every check passed and cleanup was
verified; 1 a check failed; 2 bad arguments or an unsafe environment; 3
cleanup failed; 4 passed, but this platform cannot verify cleanup; 130
interrupted.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # nothing written into the repository
sys.path.insert(0, str(HERE.parent / "e2e"))

import run_acceptance as e2e  # noqa: E402

SWITCH_TO = "field-b"
TURN1 = "Field turn 1: count from 1 to 40, one number per line, nothing else."
TURN2 = "Field turn 2: reply with the single word pong and nothing else."
TURN3 = "Field turn 3: reply with the single word ping and nothing else."
RAW1 = "Field raw 1: count from 1 to 40, one number per line, nothing else."
RAW2 = "Field raw 2: reply with the single word pong and nothing else."
MODEL = "claude-sonnet-4-5"
# Variables Claude Code may need from the caller's environment; nothing that
# sanitized_env() sets (HOME, PATH, AITP_HOME, ...) can be passed through.
PASS_ENV_ALLOWED = ("CLAUDE_CODE_GIT_BASH_PATH",)


class RedactingResults(e2e.Results):
    """Results whose evidence never shows the real key or the Gateway URL,
    whatever a failing program printed."""

    def __init__(self, secrets: list[str]) -> None:
        super().__init__()
        self.secrets = [value for value in secrets if value]

    def add(self, scenario: str, name: str, status: str, evidence: str = "") -> None:
        for value in self.secrets:
            evidence = evidence.replace(value, "<redacted>")
        super().add(scenario, name, status, evidence)


def numbers_in(text: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", text)]


def word_answer(result: dict | None) -> str:
    return re.sub(r"[^a-z]", "", result_text(result).lower())


class Relay:
    def __init__(self, relay_id: str, base: Path, cleanup: e2e.Cleanup, args: list[str]) -> None:
        self.id = relay_id
        self.log_path = base / f"relay-{relay_id}.jsonl"
        profile = base / f"relay-{relay_id}"
        e2e.make_profile(profile)
        stderr = open(profile / "stderr.log", "wb")
        self.proc = cleanup.spawn(
            f"relay {relay_id}",
            [sys.executable, "-I", str(HERE / "relay.py"), "--id", relay_id, "--log", str(self.log_path), *args],
            env=e2e.sanitized_env(profile),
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
            raise e2e.HarnessError(
                f"relay {relay_id} did not start: {line!r} (see {profile / 'stderr.log'})"
            )
        self.url = f"http://127.0.0.1:{int(line.strip().split('=', 1)[1])}"

    def records(self, event: str = "request") -> list[dict]:
        if not self.log_path.exists():
            return []
        rows = [json.loads(line) for line in self.log_path.read_text(encoding="utf-8").splitlines() if line]
        return [row for row in rows if row["event"] == event]

    def by_prompt(self, prefix: str) -> list[dict]:
        return [r for r in self.records() if r["path"] == "/v1/messages" and (r.get("prompt") or "").startswith(prefix)]

    def end_of(self, request_id: int) -> dict | None:
        ends = [r for r in self.records("response_end") if r["id"] == request_id]
        return ends[0] if ends else None

    def first_chunk(self, request_id: int) -> bool:
        return any(r["id"] == request_id for r in self.records("first_chunk"))

    def started_after(self, ts: float) -> list[dict]:
        return [r for r in self.records() if r["ts"] > ts]


def describe(rows: list[dict], relay: Relay) -> str:
    out = []
    for row in rows[:6]:
        end = relay.end_of(row["id"]) or {}
        out.append(
            f"relay {row['relay']} #{row['id']} {row['method']} {row['path']} model={row.get('model')} "
            f"credential_matched={row['credential_matched']} prompt={row.get('prompt')!r} -> "
            f"status={end.get('status')} completed={end.get('completed')} message_stop={end.get('message_stop')} "
            f"events={end.get('sse_events')} error={end.get('error') or end.get('local')}"
        )
    return "\n".join(out) or "none"


class FieldClaude(e2e.ClaudeSession):
    """ClaudeSession with extra environment variables for Claude Code."""

    def __init__(self, ws: e2e.Workspace, binary: str, cleanup: e2e.Cleanup, extra_env: dict) -> None:
        self.cleanup = cleanup
        self.lines = []
        self.log = open(ws.root / "claude-session.jsonl", "a", encoding="utf-8")
        self.proc = cleanup.spawn(
            "claude session",
            [binary, "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"],
            env=ws.env(DISABLE_AUTOUPDATER="1", DISABLE_TELEMETRY="1", **extra_env),
            cwd=ws.work,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.killed = False
        self.lock = threading.Lock()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()


def result_text(result: dict | None) -> str:
    return str((result or {}).get("result", ""))


def succeeded(result: dict | None) -> bool:
    return bool(result) and result.get("subtype") == "success" and not result.get("is_error")


class FieldRun:
    def __init__(self, args: argparse.Namespace, cleanup: e2e.Cleanup) -> None:
        self.args = args
        self.cleanup = cleanup
        self.results = e2e.Results()  # replaced once the secrets are read
        self.ui: dict | None = None
        with e2e.Signals.critical():
            self.base = Path(tempfile.mkdtemp(prefix="aitp-field-", dir=args.tmp_root))
            if args.keep:
                cleanup.push("kept workspace", lambda: print(f"kept: {self.base}"))
            else:
                cleanup.push("temp dir", lambda: e2e.remove_tree(cleanup, self.base))
            cleanup.push("leftover check", lambda: e2e.verify_nothing_left(cleanup, self.base))
        self.base.chmod(0o700)
        print(f"workspace: {self.base}")
        secrets = self.base / "secrets"
        secrets.mkdir(mode=0o700)
        self.real_key_file = secrets / "real.key"
        self.upstream_file = secrets / "upstream.url"
        self.a_key_file = secrets / "a.key"
        with open(args.key_file, encoding="utf-8") as handle:
            self.real_key = handle.read().strip()
        with open(args.base_url_file, encoding="utf-8") as handle:
            upstream = handle.read().strip()
        if not self.real_key or not upstream:
            raise e2e.HarnessError("--key-file and --base-url-file must not be empty")
        self.results = RedactingResults([self.real_key, upstream, upstream.rstrip("/")])
        self.a_key = f"sk-field-A-{uuid.uuid4().hex}"
        e2e.write_private(self.real_key_file, self.real_key)
        e2e.write_private(self.upstream_file, upstream)
        e2e.write_private(self.a_key_file, self.a_key)
        common = ["--upstream-file", str(self.upstream_file)]
        self.relay_a = Relay(
            "A",
            self.base,
            cleanup,
            common
            + [
                "--accept-key-file",
                str(self.a_key_file),
                "--upstream-key-file",
                str(self.real_key_file),
                "--event-delay",
                str(args.event_delay),
            ],
        )
        self.relay_b = Relay("B", self.base, cleanup, common + ["--accept-key-file", str(self.real_key_file)])
        self.ws = e2e.Workspace(self.base, "field", cleanup, args.mode)
        found = shutil.which("aitp", path=self.ws.env()["PATH"])
        if found:
            raise e2e.HarnessError(f"an aitp is on the sanitized PATH ({found}); refusing to run")
        print(f"provider A: {self.relay_a.url} (synthetic key)  provider B: {self.relay_b.url} (real key)")
        print(f"proxy mode: {args.mode}")

    # -- aitp

    def version_of(self, binary: str) -> str:
        """`--version` in the workspace environment (not through ws.aitp, which
        would remember the binary for `stop` at cleanup)."""
        try:
            result = self.cleanup.run("version", [binary, "--version"], 60, env=self.ws.env(), cwd=self.ws.work)
        except (OSError, subprocess.TimeoutExpired) as error:
            return f"--version failed: {type(error).__name__}"
        return (result.stdout or result.stderr).strip().splitlines()[0] if (result.stdout or result.stderr).strip() else f"exit {result.returncode}"

    def provider_add_b(self) -> subprocess.CompletedProcess:
        """`aitp provider add` with the real key on standard input."""
        argv = [
            self.args.aitp, "provider", "add", "--name", SWITCH_TO, "--base-url", self.relay_b.url,
            "--api-key-stdin",
        ]
        proc = self.cleanup.spawn(
            "aitp provider add",
            argv,
            env=self.ws.env(),
            cwd=self.ws.work,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        try:
            out, err = proc.communicate(self.real_key + "\n", timeout=60)
        finally:
            self.cleanup.stop_group("aitp provider add", proc)
        return subprocess.CompletedProcess(argv, proc.returncode, out, err)

    def setup(self) -> bool:
        name = "setup"
        self.results.add(name, "aitp under test", "INFO", f"{self.args.aitp}: {self.version_of(self.args.aitp)}")
        self.ws.init(self.args.aitp, self.relay_a.url, self.a_key)
        if self.ws.mode == "foreground":
            self.ws.start_foreground(self.args.aitp)
        token = self.ws.session_key()
        if not self.results.check(
            name,
            "settings.json holds the local secret, not a provider key",
            token.startswith("aitp-local-") and token not in (self.a_key, self.real_key),
            f"token is a local secret: {token.startswith('aitp-local-')}; len={len(token)}",
        ):
            return False
        add = self.provider_add_b()
        listing = self.ws.aitp(self.args.aitp, "provider", "list")
        text = add.stdout + add.stderr + listing.stdout + listing.stderr
        if not self.results.check(
            name,
            f"provider {SWITCH_TO} saved from standard input; no key in the CLI output",
            add.returncode == 0 and listing.returncode == 0 and self.real_key not in text and self.a_key not in text,
            f"add exit {add.returncode}; list exit {listing.returncode}:\n{listing.stdout.strip()[:600]}",
        ):
            return False
        if self.args.switch == "ui":
            # Before the stream: no ui start or code exchange during the switch.
            try:
                self.ui = e2e.ui_open(self.ws, self.args.aitp, self.cleanup)
            except RuntimeError as error:
                self.results.add(name, "aitp ui: page session opened (launch file, code exchange)", "FAIL", str(error))
                return False
            self.results.add(name, "aitp ui: page session opened (launch file, code exchange)", "PASS")
        return True

    def switch(self) -> tuple[tuple[bool, str], float, float]:
        """((confirmed, evidence), time the switch started, time it returned)."""
        started = time.time()
        if self.args.switch == "ui":
            try:
                result = (True, e2e.ui_use(self.ui, self.cleanup, SWITCH_TO))
            except RuntimeError as error:
                result = (False, str(error))
            return result, started, time.time()
        use = self.ws.aitp(self.args.aitp, "profile", "use", SWITCH_TO)
        return (
            (use.returncode == 0 and f"已切换到 {SWITCH_TO}" in use.stdout,
             f"exit {use.returncode}: {(use.stdout + use.stderr).strip()[:300]}"),
            started,
            time.time(),
        )

    def check_switch(self, name: str, use: tuple[bool, str], request_id: int, confirmed: float) -> None:
        """Confirmed while A still streamed: A forwarded content after the
        confirmation (its last delta is later), and ended with message_stop."""
        end = self.relay_a.end_of(request_id) or {}
        last = end.get("last_delta_ts") or 0
        how = (
            f"the page's API switch to {SWITCH_TO} confirmed (disk=committed proxy=applied)"
            if self.args.switch == "ui"
            else f"`aitp profile use {SWITCH_TO}` confirmed (exit 0, 已切换到)"
        )
        self.results.check(
            name,
            f"{how} while A was still streaming",
            use[0] and last > confirmed,
            f"{use[1]}\n"
            f"A request #{request_id}: last content delta {last - confirmed:+.2f} s after the confirmation",
        )

    def wait_streaming(self, prefix: str, timeout: float = 90) -> int | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for row in self.relay_a.by_prompt(prefix):
                if self.relay_a.first_chunk(row["id"]) and not self.relay_a.end_of(row["id"]):
                    return row["id"]
            time.sleep(0.1)
        return None

    # -- Claude Code driver

    def claude_extra_env(self) -> dict:
        extra = {}
        for name in self.args.pass_env:
            if name in os.environ:
                extra[name] = os.environ[name]
        return extra

    def run_claude(self) -> None:
        name = "3 mid-session switch (Claude Code)"
        self.results.add(name, "Claude Code", "INFO", f"{self.args.claude}: {self.version_of(self.args.claude)}")
        session = FieldClaude(self.ws, self.args.claude, self.cleanup, self.claude_extra_env())
        turn1 = turn2 = None
        request_id = None
        switch_ts = None
        try:
            session.send(TURN1)
            request_id = self.wait_streaming("Field turn 1")
            time.sleep(1.0)
            in_flight = request_id is not None and not self.relay_a.end_of(request_id)
            if not self.results.check(
                name,
                "precondition: turn 1 is streaming from A (first event out, not finished)",
                in_flight,
                f"A requests for turn 1:\n{describe(self.relay_a.by_prompt('Field turn 1'), self.relay_a)}\n"
                f"claude output so far: {len(session.lines)} lines",
            ):
                return
            use, switch_ts, confirmed = self.switch()
            turn1 = session.wait_result(1, 300)
            self.check_switch(name, use, request_id, confirmed)
            settle = self.args.settle - (time.time() - confirmed)
            if settle > 0:
                time.sleep(settle)
            if turn1 is not None:
                session.send(TURN2)
                turn2 = session.wait_result(2, 180)
        finally:
            exit_evidence = session.close()
        end = self.relay_a.end_of(request_id) or {}
        self.results.check(
            name,
            "turn 1 (streaming during the switch) finishes from A: complete stream, whole answer 1..40",
            succeeded(turn1)
            and end.get("status") == 200
            and end.get("completed") is True
            and end.get("message_stop") is True
            and numbers_in(result_text(turn1)) == list(range(1, 41)),
            f"turn 1: {e2e.short_result(turn1)}\n{describe([r for r in self.relay_a.records() if r['id'] == request_id], self.relay_a)}",
        )
        b_turn1 = self.relay_b.by_prompt("Field turn 1")
        self.results.check(
            name,
            "no request of turn 1 reached B (no retry, no re-send)",
            not b_turn1,
            describe(b_turn1, self.relay_b),
        )
        b_turn2 = self.relay_b.by_prompt("Field turn 2")
        a_after = self.relay_a.started_after(switch_ts) if switch_ts else []
        self.results.check(
            name,
            "turn 2 of the same session is answered by B with B's key; nothing starts at A after the switch",
            succeeded(turn2)
            and word_answer(turn2) == "pong"
            and not self.relay_a.by_prompt("Field turn 2")
            and bool(b_turn2)
            and all(r["credential_matched"] for r in b_turn2)
            and all((self.relay_b.end_of(r["id"]) or {}).get("status") == 200 for r in b_turn2)
            and all((self.relay_b.end_of(r["id"]) or {}).get("completed") is True for r in b_turn2)
            and not a_after,
            f"turn 2: {e2e.short_result(turn2)}; session {exit_evidence}\n"
            f"B:\n{describe(b_turn2, self.relay_b)}\nA after the switch:\n{describe(a_after, self.relay_a)}",
        )
        self.results.check(name, "the session exits 0", session.clean_exit, exit_evidence)
        if switch_ts is None:
            return
        fresh = FieldClaude(self.ws, self.args.claude, self.cleanup, self.claude_extra_env())
        try:
            fresh.send(TURN3)
            turn3 = fresh.wait_result(1, 180)
        finally:
            fresh_exit = fresh.close()
        b_turn3 = self.relay_b.by_prompt("Field turn 3")
        a_after = self.relay_a.started_after(switch_ts)
        self.results.check(
            name,
            "a new session is answered by B; A receives nothing",
            succeeded(turn3)
            and word_answer(turn3) == "ping"
            and bool(b_turn3)
            and all(r["credential_matched"] for r in b_turn3)
            and all((self.relay_b.end_of(r["id"]) or {}).get("status") == 200 for r in b_turn3)
            and all((self.relay_b.end_of(r["id"]) or {}).get("completed") is True for r in b_turn3)
            and not a_after
            and fresh.clean_exit,
            f"new session: {e2e.short_result(turn3)}; {fresh_exit}\nB:\n{describe(b_turn3, self.relay_b)}",
        )

    # -- raw driver

    def run_raw(self) -> None:
        name = "3 mid-session switch (raw requests)"
        listen, ca, token = self.ws.listen(), self.ws.ca_path(), self.ws.session_key()
        headers = {**e2e.bearer(token)}
        body = json.dumps(
            {"model": MODEL, "max_tokens": 400, "stream": True, "messages": [{"role": "user", "content": RAW1}]}
        ).encode()
        response = e2e.Response()
        worker = threading.Thread(
            target=lambda: e2e.proxy_request(listen, ca, "POST", "/v1/messages", body, headers, 180, response),
            daemon=True,
        )
        worker.start()
        request_id = self.wait_streaming("Field raw 1")
        time.sleep(1.0)
        if not self.results.check(
            name,
            "precondition: the stream is in flight from A",
            request_id is not None and not self.relay_a.end_of(request_id) and response.deltas >= 2,
            f"client: {response.describe()}\n{describe(self.relay_a.by_prompt('Field raw 1'), self.relay_a)}",
        ):
            worker.join(180)
            return
        use, switch_ts, confirmed = self.switch()
        worker.join(180)
        if worker.is_alive():
            self.results.add(name, "the stream in flight ends within 180 s", "FAIL", f"client: {response.describe()}")
            return
        self.check_switch(name, use, request_id, confirmed)
        end = self.relay_a.end_of(request_id) or {}
        self.results.check(
            name,
            "the stream in flight finishes from A (message_stop, complete, served by A)",
            response.status == 200
            and response.completed_stream
            and response.headers.get("x-field-relay") == "A"
            and end.get("completed") is True
            and numbers_in(response.text) == list(range(1, 41)),
            f"client: {response.describe()} x-field-relay={response.headers.get('x-field-relay')}\n"
            f"{describe([r for r in self.relay_a.records() if r['id'] == request_id], self.relay_a)}",
        )
        time.sleep(max(0.0, self.args.settle - (time.time() - confirmed)))
        body2 = json.dumps(
            {"model": MODEL, "max_tokens": 20, "stream": False, "messages": [{"role": "user", "content": RAW2}]}
        ).encode()
        second = e2e.proxy_request(listen, ca, "POST", "/v1/messages", body2, headers, 120)
        count = e2e.proxy_request(
            listen,
            ca,
            "POST",
            "/v1/messages/count_tokens",
            json.dumps({"model": MODEL, "messages": [{"role": "user", "content": RAW2}]}).encode(),
            headers,
            60,
        )
        models = e2e.proxy_request(listen, ca, "GET", "/v1/models", None, headers, 60)
        b_rows = [r for r in self.relay_b.records() if r["ts"] > switch_ts]
        a_after = self.relay_a.started_after(switch_ts)

        def shape(response: e2e.Response, path: str) -> bool:
            data = response.json()
            if not isinstance(data, dict):
                return False
            if path == "/v1/messages":
                text = "".join(
                    part.get("text", "") for part in data.get("content") or [] if isinstance(part, dict)
                )
                return data.get("type") == "message" and re.sub(r"[^a-z]", "", text.lower()) == "pong"
            if path == "/v1/messages/count_tokens":
                return isinstance(data.get("input_tokens"), int)
            return isinstance(data.get("data"), list)

        for response, path in (
            (second, "/v1/messages"),
            (count, "/v1/messages/count_tokens"),
            (models, "/v1/models"),
        ):
            rows = [r for r in b_rows if r["path"] == path]
            ends = [self.relay_b.end_of(r["id"]) or {} for r in rows]
            self.results.check(
                name,
                f"after the switch {path}: complete 200 with a valid answer, served by B with B's key",
                response.status == 200
                and response.complete
                and response.error is None
                and response.headers.get("x-field-relay") == "B"
                and shape(response, path)
                and len(rows) == 1
                and rows[0]["credential_matched"]
                and ends[0].get("status") == 200
                and ends[0].get("completed") is True,
                f"client: {response.describe()} json_ok={shape(response, path)}\nB:\n{describe(rows, self.relay_b)}",
            )
        self.results.check(
            name,
            "after the switch A receives nothing",
            not a_after,
            f"A after the switch:\n{describe(a_after, self.relay_a)}",
        )
        before = len(self.relay_a.records()) + len(self.relay_b.records())
        wrong = e2e.proxy_request(listen, ca, "POST", "/v1/messages", body2, e2e.bearer("aitp-local-wrong"), 30)
        after = len(self.relay_a.records()) + len(self.relay_b.records())
        self.results.check(
            name,
            "a wrong local secret is refused by the proxy (401) and reaches no provider",
            wrong.status == 401 and after == before,
            f"client: status={wrong.status}; provider requests {before} -> {after}",
        )

    def run(self) -> int:
        if self.setup():
            if self.args.claude:
                self.run_claude()
            else:
                self.run_raw()
        total = len(self.relay_a.records()) + len(self.relay_b.records())
        self.results.add("totals", "requests received by the relays (A + B; Claude Code may add side requests)", "INFO", str(total))
        self.ws.stop_proxy()
        counts = self.results.summary()
        print("\nsummary: " + " ".join(f"{k}={v}" for k, v in counts.items()))
        if counts["PASS"] + counts["FAIL"] == 0:
            return 1
        return 1 if counts["FAIL"] else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--aitp", required=True, help="aitp binary under test")
    parser.add_argument("--key-file", required=True, help="file holding the real Gateway key (read, never printed)")
    parser.add_argument("--base-url-file", required=True, help="file holding the real Gateway base URL")
    parser.add_argument("--claude", help="real Claude Code binary (without it: raw requests)")
    parser.add_argument(
        "--mode",
        choices=("background", "foreground"),
        default="background" if e2e.IS_LINUX else "foreground",
    )
    parser.add_argument(
        "--switch",
        choices=("cli", "ui"),
        default="cli",
        help="switch with `aitp profile use` (cli) or the page's API in an `aitp ui` session (ui)",
    )
    parser.add_argument("--event-delay", type=float, default=0.12, help="provider A: seconds after each SSE event")
    parser.add_argument(
        "--settle", type=float, default=3.0, help="turn 2 waits until at least this long after the switch"
    )
    parser.add_argument(
        "--pass-env",
        action="append",
        default=[],
        help="pass this variable through to Claude Code (allowed: CLAUDE_CODE_GIT_BASH_PATH, Windows)",
    )
    parser.add_argument("--keep", action="store_true", help="keep the workspace (holds a copy of the key: delete it)")
    parser.add_argument("--tmp-root", help="where to create the workspace (exec-capable filesystem)")
    args = parser.parse_args(argv)
    for attr in ("aitp", "claude"):
        value = getattr(args, attr)
        if value:
            value = os.path.abspath(value)
            if not os.path.isfile(value):
                parser.error(f"--{attr}: not a file: {value}")
            setattr(args, attr, value)
    if args.switch == "ui" and e2e.IS_WINDOWS:
        parser.error("--switch ui: the Windows opener cannot be intercepted (a real browser would open)")
    if args.mode == "background" and not e2e.IS_LINUX:
        parser.error("background mode needs Linux")
    for name in args.pass_env:
        if name not in PASS_ENV_ALLOWED:
            parser.error(f"--pass-env {name}: only {', '.join(PASS_ENV_ALLOWED)} may be passed through")
    e2e.Signals.install()
    cleanup = e2e.Cleanup()
    status = 0
    try:
        status = FieldRun(args, cleanup).run()
    except KeyboardInterrupt:
        print("interrupted; cleaning up", file=sys.stderr)
        status = 130
    except e2e.HarnessError as error:
        print(f"harness: {error}", file=sys.stderr)
        status = 2
    finally:
        cleanup.run_all()
    if cleanup.failures:
        return 3 if status in (0, 1) else status
    if cleanup.unverified and status == 0:
        for item in dict.fromkeys(cleanup.unverified):
            print(f"CLEANUP UNVERIFIED: {item}", file=sys.stderr)
        return 4
    return status


if __name__ == "__main__":
    sys.exit(main())
