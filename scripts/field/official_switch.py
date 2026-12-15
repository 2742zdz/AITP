#!/usr/bin/env python3
"""Field gate 5, SIMULATED: the official template (setup-token) <-> custom,
mid-session, with real Claude Code and a mock of the official API.

Standard library + the ``openssl`` command line (test certificates). No
real setup-token and no real Anthropic endpoint: the "official" provider is
the mock Gateway of ``scripts/e2e`` behind a TLS-terminating HTTP proxy.

How the official destination is reached without changing aitp: the official
template's address is fixed (``https://api.anthropic.com``) and needs an
explicit egress; this script gives it ``--egress http://127.0.0.1:<port>``,
an HTTP proxy started here. For ``CONNECT api.anthropic.com:443`` that proxy
answers with a certificate for ``api.anthropic.com`` from a throwaway test
CA and hands the decrypted requests to the mock; any other CONNECT target is
refused and logged. aitp trusts the test CA only because the foreground
proxy process is started with ``SSL_CERT_FILE`` pointing at it (aitp adds
those roots to the platform's, as for a company CA; see
``src/upstream_tls.rs``). Claude Code never gets that variable. A control
step first shows that, without it, the mock certificate is refused and
nothing reaches the mock. Nothing here is a production override.

Sequence (one Claude Code session, ``-p --input-format stream-json``):

1. ``aitp init`` (custom provider C, a synthetic key), ``aitp provider add
   --template official --name official --api-key-stdin --egress
   http://127.0.0.1:<egress>`` (a synthetic ``sk-ant-oat01-...`` token),
   ``aitp profile use official``;
2. turn 1 streams from the official mock; ``aitp profile use <C>`` while it
   streams: turn 1 finishes from the official mock, turn 2 is answered by C
   with C's key;
3. turn 3 streams from C; ``aitp profile use official`` while it streams:
   turn 3 finishes from C, turn 4 is answered by the official mock with the
   token as ``Authorization: Bearer`` and ``anthropic-beta`` carrying
   ``oauth-2025-04-20``;
4. raw ``count_tokens`` and ``/v1/models`` through the proxy reach the
   official mock with the token;
5. a wrong token (``official-bad``): the mock answers 401; a raw request
   gets 401 and a new Claude Code session shows the authentication error,
   counted ``api_retry`` events and time are reported; nothing reaches C;
6. credentials: the official mock saw only the token(s), C only its key,
   neither the local secret; the egress proxy saw only
   ``api.anthropic.com:443``.

Usage: official_switch.py --aitp PATH --claude PATH [--keep] [--tmp-root DIR]
Exit status as scripts/e2e/run_acceptance.py (0 passed, 1 a check failed,
2 setup error, 3 cleanup failed, 4 passed but cleanup not verifiable).
"""

from __future__ import annotations

import argparse
import json
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "e2e"))
import run_acceptance as e2e  # noqa: E402

OFFICIAL_HOST = "api.anthropic.com"
OAUTH_BETA = "oauth-2025-04-20"


def make_certs(directory: Path) -> tuple[Path, Path, Path]:
    """A throwaway CA and a leaf for api.anthropic.com (2 days)."""
    directory.mkdir(mode=0o700)

    def openssl(*args: str) -> None:
        result = subprocess.run(["openssl", *args], cwd=directory, capture_output=True, text=True)
        if result.returncode != 0:
            raise e2e.HarnessError(f"openssl {args[0]} failed: {result.stderr.strip()[:300]}")

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
            "-subj", "/CN=AITP field official-mock CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", f"/CN={OFFICIAL_HOST}")
    (directory / "leaf.ext").write_text(
        f"subjectAltName=DNS:{OFFICIAL_HOST}\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-out", "leaf.pem", "-days", "2", "-extfile", "leaf.ext")
    return directory / "ca.pem", directory / "leaf.pem", directory / "leaf.key"


class Egress:
    """An HTTP proxy that terminates TLS for CONNECT api.anthropic.com:443
    and forwards the plaintext to the official mock; refuses the rest."""

    def __init__(self, upstream_port: int, cert: Path, key: Path, log: Path) -> None:
        self.upstream_port = upstream_port
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(cert), str(key))
        self.context.set_alpn_protocols(["http/1.1"])
        self.log_path = log
        self.lock = threading.Lock()
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(64)
        self.port = self.server.getsockname()[1]
        self.stopped = False
        threading.Thread(target=self._accept, daemon=True).start()

    def log(self, record: dict) -> None:
        with self.lock, open(self.log_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"ts": round(time.time(), 3), **record}) + "\n")

    def records(self) -> list[dict]:
        if not self.log_path.exists():
            return []
        return [json.loads(line) for line in self.log_path.read_text().splitlines() if line]

    def stop(self) -> None:
        self.stopped = True
        self.server.close()

    def _accept(self) -> None:
        while not self.stopped:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _serve(self, client: socket.socket) -> None:
        try:
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 16384:
                chunk = client.recv(4096)
                if not chunk:
                    return
                head += chunk
            line = head.split(b"\r\n", 1)[0].decode("latin-1")
            parts = line.split()
            # Only the request line and header names are logged (a proxy
            # credential, if any, would be in a header value).
            names = sorted({h.split(b":", 1)[0].decode("latin-1").lower() for h in head.split(b"\r\n")[1:] if b":" in h})
            if len(parts) < 2 or parts[0] != "CONNECT" or parts[1] != f"{OFFICIAL_HOST}:443":
                self.log({"event": "refused", "request_line": " ".join(parts[:1] + parts[1:2]), "header_names": names})
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            self.log({"event": "connect", "target": parts[1], "header_names": names})
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            try:
                tls = self.context.wrap_socket(client, server_side=True)
            except (ssl.SSLError, OSError) as error:
                # The client refused the certificate (the control step).
                self.log({"event": "tls_failed", "error": f"{type(error).__name__}: {str(error)[:120]}"})
                return
            self.log({"event": "tls_ok"})
            upstream = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=10)
            self._pump(tls, upstream)
        except Exception as error:  # noqa: BLE001 - logged, the client sees EOF
            self.log({"event": "error", "error": f"{type(error).__name__}: {str(error)[:120]}"})
        finally:
            try:
                client.close()
            except OSError:
                pass

    @staticmethod
    def _pump(a, b) -> None:
        a.setblocking(True)
        b.settimeout(None)
        sockets = [a, b]
        while True:
            # Data already decrypted in the TLS object counts as readable.
            ready = [a] if a.pending() else select.select(sockets, [], [], 300)[0]
            if not ready:
                return
            for sock in ready:
                other = b if sock is a else a
                try:
                    data = sock.recv(65536)
                except ssl.SSLWantReadError:
                    continue
                if not data:
                    return
                other.sendall(data)


class Results(e2e.Results):
    """Evidence is printed with every known credential replaced (a leak
    found by a check must not be repeated by the report)."""

    secrets: dict[str, str] = {}

    def add(self, scenario: str, name: str, status: str, evidence: str = "") -> None:
        for secret, label in self.secrets.items():
            evidence = evidence.replace(secret, f"<{label} sha256={e2e.key_hash(secret)}>")
        super().add(scenario, name, status, evidence)


def beta_tokens(record: dict) -> set[str]:
    return {token.strip() for token in record["headers"].get("anthropic-beta", "").split(",") if token.strip()}


def bearer_with(record: dict, digest: str) -> bool:
    """Authorization is exactly Bearer <credential with that hash>, and no
    second credential header (x-api-key) came along."""
    auth = record["headers"].get("authorization") or ""
    return auth.startswith("Bearer (") and e2e.auth_hash_of(record) == digest and "x-api-key" not in record["headers"]


def run(args, cleanup: e2e.Cleanup, base: Path, results: Results) -> None:
    name = "5 official <-> custom (simulated)"
    token = f"sk-ant-oat01-field-{uuid.uuid4().hex}{uuid.uuid4().hex}"
    bad_token = f"sk-ant-oat01-field-wrong-{uuid.uuid4().hex}"
    key_c = f"sk-field-C-{uuid.uuid4().hex}"
    results.secrets.update({token: "token", bad_token: "wrong token", key_c: "C key"})
    ca, leaf, leaf_key = make_certs(base / "tls")
    official = e2e.Gateway("O", base, cleanup, [token])
    custom = e2e.Gateway("C", base, cleanup, [key_c])
    egress = Egress(official.port, leaf, leaf_key, base / "egress.jsonl")
    cleanup.push("egress proxy", egress.stop)
    ws = e2e.Workspace(base, "official", cleanup, "foreground")
    aitp = args.aitp
    print(f"aitp: {aitp} ({e2e.file_sha256(aitp)[:16]}…)  claude: {args.claude}")
    print(f"official mock (behind the egress proxy :{egress.port}): {official.url}  custom C: {custom.url}")

    def aitp_in(*argv: str, stdin: str | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
        return subprocess.run([aitp, *argv], env=ws.env(AITP_SKIP_START="1"), cwd=ws.work, input=stdin,
                              capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)

    ws.init(aitp, custom.url, key_c)
    custom_name = json.loads(aitp_in("provider", "list", "--json").stdout)["providers"][0]["name"]
    add = aitp_in("provider", "add", "--template", "official", "--name", "official", "--api-key-stdin",
                  "--egress", f"http://127.0.0.1:{egress.port}", stdin=token + "\n")
    listed = aitp_in("provider", "list")
    results.check(name, "official provider saved from standard input; the list shows only **** and 4 characters",
                  add.returncode == 0 and listed.returncode == 0 and token not in add.stdout + add.stderr + listed.stdout
                  and f"****{token[-4:]}" in listed.stdout,
                  f"add exit {add.returncode}; list: {' | '.join(l.strip() for l in listed.stdout.splitlines() if 'official' in l)[:200]}")
    use = aitp_in("profile", "use", "official")
    if use.returncode != 0:
        raise e2e.HarnessError(f"profile use official failed: {(use.stdout + use.stderr).strip()[:300]}")

    def proxy_env(**extra) -> dict:
        return ws.env(AITP_SKIP_START="1", **extra)

    def start_proxy(with_ca: bool) -> None:
        log = open(ws.root / "foreground-proxy.log", "ab")
        ws.foreground = cleanup.spawn("foreground proxy", [aitp], env=proxy_env(SSL_CERT_FILE=str(ca) if with_ca else None),
                                      cwd=ws.work, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        log.close()
        if not e2e.wait_listening(ws.listen(), 15):
            raise e2e.HarnessError("foreground proxy not listening")

    def raw(path: str, method: str = "GET", body: bytes | None = None, tag: str = "raw"):
        return e2e.proxy_request(ws.listen(), ws.ca_path(), method, path, body,
                                 {**e2e.bearer(ws.session_key()), "x-e2e-tag": tag, "anthropic-beta": OAUTH_BETA})

    # Control: without the test CA the mock's certificate is refused.
    start_proxy(with_ca=False)
    before = len(official.records())
    response = raw("/v1/models", tag="control")
    deadline = time.monotonic() + 5  # the egress thread logs the handshake result a moment later
    while not (tls := [r for r in egress.records() if r["event"] in ("tls_failed", "tls_ok")]) and time.monotonic() < deadline:
        time.sleep(0.1)
    results.check(name, "control: without SSL_CERT_FILE aitp refuses the mock certificate; nothing reaches the official mock",
                  response.status != 200 and len(official.records()) == before and bool(tls) and tls[-1]["event"] == "tls_failed"
                  and "UNKNOWN_CA" in tls[-1].get("error", ""),
                  f"{response.describe()}; egress: {tls[-1] if tls else 'no TLS attempt'}")
    ws.stop_foreground()
    start_proxy(with_ca=True)

    official_hash, bad_hash, custom_hash = e2e.key_hash(token), e2e.key_hash(bad_token), e2e.key_hash(key_c)
    secret_hash = e2e.key_hash(ws.session_key())
    results.secrets[ws.session_key()] = "local secret"

    def stream_in_flight(gateway: e2e.Gateway, before: int) -> int | None:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            new = gateway.messages()[before:]
            if new and gateway.by_id(new[0]["id"], "first_chunk"):
                time.sleep(1.2)
                rid = new[0]["id"]
                return None if gateway.by_id(rid, "response_end") else rid
            time.sleep(0.1)
        return None

    def wait_end(gateway: e2e.Gateway, rid: int) -> dict:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            end = gateway.by_id(rid, "response_end")
            if end:
                return end[0]
            time.sleep(0.1)
        return {}

    def complete(end: dict) -> bool:
        return end.get("completed") is True and end.get("status") == 200 and end.get("chunks_sent") == chunks

    def switch_to(profile: str) -> str:
        result = aitp_in("profile", "use", profile)
        if result.returncode != 0 or f"已切换到 {profile}" not in result.stdout:
            raise RuntimeError(f"profile use {profile}: exit {result.returncode} {(result.stdout + result.stderr).strip()[:200]}")
        return result.stdout.strip()

    session = e2e.ClaudeSession(ws, args.claude, cleanup)
    exit_evidence = "not closed"
    try:
        # ---- official -> custom while official streams
        chunks = 12
        official.configure(chunk_delay=0.5, chunks=chunks)
        custom.configure(chunk_delay=0.0, chunks=4)
        o_before, c_before = len(official.messages()), len(custom.messages())
        session.send("Turn 1: reply with anything.")
        rid = stream_in_flight(official, o_before)
        if not results.check(name, "precondition: turn 1 is streaming from the official mock", rid is not None, f"request id={rid}"):
            return
        how = switch_to(custom_name)
        overlap = not official.by_id(rid, "response_end")
        results.check(name, "the switch to C was confirmed while turn 1 was still streaming", overlap, how)
        turn1 = session.wait_result(1, 120)
        c_after_turn1 = len(custom.messages())
        end = wait_end(official, rid)
        o_turn1 = official.messages()[o_before:]
        results.check(name, "turn 1 finishes from the official mock (one complete stream, nothing of it at C)",
                      e2e.answered_with(turn1, e2e.expected_text("O", chunks)) and complete(end) and len(o_turn1) == 1
                      and c_after_turn1 == c_before,
                      f"turn 1: {e2e.short_result(turn1)}; stream end {end}; official requests in turn 1: {len(o_turn1)}; "
                      f"C requests during turn 1: {c_after_turn1 - c_before}")
        results.check(name, "turn 1 reached the official mock with the token as Bearer and the OAuth beta",
                      bool(o_turn1) and all(bearer_with(r, official_hash) and OAUTH_BETA in beta_tokens(r) for r in o_turn1),
                      "\n".join(f"{e2e.gateway_evidence(r)} beta={r['headers'].get('anthropic-beta')}" for r in o_turn1[:2]))
        time.sleep(3)
        o_mark = len(official.messages())
        session.send("Turn 2: reply with anything.")
        turn2 = session.wait_result(2, 120)
        c_turn2 = custom.messages()[c_after_turn1:]
        results.check(name, "turn 2 is answered by C with C's key; nothing new at the official mock",
                      e2e.answered_with(turn2, e2e.expected_text("C", 4)) and bool(c_turn2)
                      and all(bearer_with(r, custom_hash) for r in c_turn2) and len(official.messages()) == o_mark,
                      f"turn 2: {e2e.short_result(turn2)}\n" + "\n".join(e2e.gateway_evidence(r) for r in c_turn2[:2]))
        results.add(name, "anthropic-beta sent to the custom provider", "INFO",
                    ", ".join(sorted({str(r["headers"].get("anthropic-beta")) for r in c_turn2})) or "none")

        # ---- custom -> official while custom streams
        official.configure(chunk_delay=0.0, chunks=4)
        custom.configure(chunk_delay=0.5, chunks=chunks)
        o_before, c_before = len(official.messages()), len(custom.messages())
        session.send("Turn 3: reply with anything.")
        rid = stream_in_flight(custom, c_before)
        if not results.check(name, "precondition: turn 3 is streaming from C", rid is not None, f"request id={rid}"):
            return
        how = switch_to("official")
        overlap = not custom.by_id(rid, "response_end")
        results.check(name, "the switch to official was confirmed while turn 3 was still streaming", overlap, how)
        turn3 = session.wait_result(3, 120)
        o_after_turn3 = len(official.messages())
        end = wait_end(custom, rid)
        c_turn3 = custom.messages()[c_before:]
        results.check(name, "turn 3 finishes from C (one complete stream, nothing of it at the official mock)",
                      e2e.answered_with(turn3, e2e.expected_text("C", chunks)) and complete(end) and len(c_turn3) == 1
                      and o_after_turn3 == o_before,
                      f"turn 3: {e2e.short_result(turn3)}; stream end {end}")
        time.sleep(3)
        c_mark = len(custom.messages())
        session.send("Turn 4: reply with anything.")
        turn4 = session.wait_result(4, 120)
        o_turn4 = official.messages()[o_after_turn3:]
        results.check(name, "turn 4 is answered by the official mock: token as Bearer, OAuth beta; nothing new at C",
                      e2e.answered_with(turn4, e2e.expected_text("O", 4)) and bool(o_turn4)
                      and all(bearer_with(r, official_hash) and OAUTH_BETA in beta_tokens(r) for r in o_turn4)
                      and len(custom.messages()) == c_mark,
                      f"turn 4: {e2e.short_result(turn4)}\n" + "\n".join(
                          f"{e2e.gateway_evidence(r)} beta={r['headers'].get('anthropic-beta')}" for r in o_turn4[:2]))
    finally:
        exit_evidence = session.close()
        official.configure(chunk_delay=0.0, chunks=4)
        custom.configure(chunk_delay=0.0, chunks=4)
    results.check(name, "the session exits 0", session.clean_exit, exit_evidence)

    # ---- raw count_tokens and models on official
    o_mark = len(official.records())
    counted = raw("/v1/messages/count_tokens", "POST", e2e.message_body(False), tag="count")
    models = raw("/v1/models", tag="models")
    new = [r for r in official.records()[o_mark:] if r["event"] == "request"]
    paths = sorted((r["method"], r["path"], r.get("tag")) for r in new)
    results.check(name, "count_tokens and /v1/models reach the official mock with the token",
                  counted.status == 200 and "input_tokens" in (counted.json() or {}) and models.status == 200
                  and isinstance((models.json() or {}).get("data"), list)
                  and paths == [("GET", "/v1/models", "models"), ("POST", "/v1/messages/count_tokens", "count")]
                  and all(bearer_with(r, official_hash) for r in new),
                  f"count_tokens {counted.status}, models {models.status}; " + "; ".join(e2e.gateway_evidence(r) for r in new))

    # ---- 401 from the official API
    add = aitp_in("provider", "add", "--template", "official", "--name", "official-bad", "--api-key-stdin", "--egress",
                  f"http://127.0.0.1:{egress.port}", stdin=bad_token + "\n")
    switch = aitp_in("profile", "use", "official-bad")
    if add.returncode != 0 or switch.returncode != 0:
        results.add(name, "official-bad provider", "FAIL", f"add {add.returncode} use {switch.returncode}: {(add.stderr + switch.stdout + switch.stderr)[:300]}")
    else:
        time.sleep(3)
        c_mark, o_mark = len(custom.records()), len(official.records())
        response = raw("/v1/messages", "POST", e2e.message_body(False), tag="bad")
        body = response.body.decode(errors="replace")
        raw_requests = official.tagged("bad")
        raw_ends = [e for r in raw_requests for e in official.by_id(r["id"], "response_end")]
        results.check(name, "a wrong token: the official mock's 401 reaches the client unchanged",
                      response.status == 401 and response.complete and response.gateway == "O"
                      and ((response.json() or {}).get("error") or {}).get("type") == "authentication_error"
                      and len(raw_requests) == 1 and bearer_with(raw_requests[0], bad_hash)
                      and [e.get("status") for e in raw_ends] == [401],
                      f"{response.describe()}; body: {body[:160]}; mock: {[e2e.gateway_evidence(r) for r in raw_requests]} -> "
                      f"{[e.get('status') for e in raw_ends]}")
        o_mark = len(official.records())
        session = e2e.ClaudeSession(ws, args.claude, cleanup)
        started = time.monotonic()
        session.send("Say hi.")
        result = session.wait_result(1, 240)
        elapsed = time.monotonic() - started
        retries = [line for line in session.lines if line.get("type") == "system" and line.get("subtype") == "api_retry"]
        exit_evidence = session.close()
        bad_requests = [r for r in official.records()[o_mark:] if r["event"] == "request"]
        bad_ends = [r for r in official.records()[o_mark:] if r["event"] == "response_end"]
        results.check(name, "Claude Code shows the authentication error (no long retry loop); nothing reaches C",
                      bool(result) and bool(result.get("is_error")) and elapsed < 30 and not session.killed
                      and len(custom.records()) == c_mark and bool(bad_requests)
                      and all(bearer_with(r, bad_hash) for r in bad_requests)
                      and bool(bad_ends) and all(e.get("status") == 401 for e in bad_ends),
                      f"{e2e.short_result(result)}; {elapsed:.1f} s; api_retry events: {len(retries)}; official mock requests: "
                      f"{len(bad_requests)} (all with the wrong token: {all(e2e.auth_hash_of(r) == bad_hash for r in bad_requests)}); session {exit_evidence}")

    # ---- where every credential went (after the proxy stopped: stable logs)
    ws.stop_foreground()
    o_hashes = {e2e.auth_hash_of(r) for r in official.records() if r["event"] == "request"}
    c_hashes = {e2e.auth_hash_of(r) for r in custom.records() if r["event"] == "request"}
    second = [r for g in (official, custom) for r in g.records() if r["event"] == "request" and "x-api-key" in r["headers"]]
    results.check(name, "the official mock saw only the token(s); C saw only its key; neither saw the local secret or an x-api-key",
                  o_hashes <= {official_hash, bad_hash} and c_hashes == {custom_hash} and secret_hash not in o_hashes | c_hashes
                  and not second,
                  f"official mock credential hashes: {sorted(map(str, o_hashes))}; C: {sorted(map(str, c_hashes))}; "
                  f"token {official_hash}, wrong token {bad_hash}, C key {custom_hash}, local secret {secret_hash}")
    targets = {r.get("target") or r.get("request_line") for r in egress.records() if r["event"] in ("connect", "refused")}
    refused = [r for r in egress.records() if r["event"] == "refused"]
    headers = {h for r in egress.records() if r["event"] == "connect" for h in r["header_names"]}
    results.check(name, "the egress proxy saw only CONNECT api.anthropic.com:443 with no credential header (C's requests never used it)",
                  targets == {f"{OFFICIAL_HOST}:443"} and not refused and headers <= {"host", "user-agent", "proxy-connection"},
                  f"targets {sorted(map(str, targets))}; CONNECT header names {sorted(headers)}; tunnels {sum(1 for r in egress.records() if r['event'] == 'tls_ok')}; refused {len(refused)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--aitp", required=True)
    parser.add_argument("--claude", required=True)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--tmp-root")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O")
    args.aitp = str(Path(args.aitp).resolve())
    args.claude = str(Path(args.claude).resolve())
    e2e.Signals.install()
    cleanup = e2e.Cleanup()
    results = Results()
    base = Path(tempfile.mkdtemp(prefix="aitp-field-official-", dir=args.tmp_root))
    base.chmod(0o700)
    print(f"workspace: {base}  (SIMULATED official API: mock behind a TLS-terminating egress proxy)")
    # Runs last, after every process was stopped (Linux: /proc check).
    cleanup.push("leftover check", lambda: e2e.verify_nothing_left(cleanup, base))
    status = 0
    try:
        e2e.make_profile(base / "harness")
        if e2e.shutil.which("aitp", path=e2e.sanitized_env(base / "harness")["PATH"]):
            raise e2e.HarnessError("an aitp is on the sanitized PATH")
        run(args, cleanup, base, results)
    except e2e.HarnessError as error:
        print(f"STOP: {error}")
        status = 2
    except KeyboardInterrupt:
        status = 130
    except Exception as error:  # noqa: BLE001 - reported, never a pass
        print(f"STOP: {type(error).__name__}: {error}")
        status = 2
    finally:
        cleanup.run_all()
        if args.keep:
            print(f"kept: {base}")
        else:
            e2e.remove_tree(cleanup, base)
    summary = results.summary()
    print("\nsummary: " + " ".join(f"{k}={v}" for k, v in summary.items()) + f" CLEANUP_FAILED={len(cleanup.failures)}")
    if status:
        return status
    if summary.get("FAIL", 0) or not summary.get("PASS", 0):
        return 1
    if cleanup.failures:
        return 3
    return 4 if (e2e.IS_WINDOWS or sys.platform == "darwin") else 0


if __name__ == "__main__":
    sys.exit(main())
