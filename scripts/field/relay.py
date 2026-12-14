#!/usr/bin/env python3
"""Tagging pass-through in front of a real Anthropic-compatible Gateway.

Standard library only; run with ``python3 -I``. One process is one provider
as AITP sees it (``--id A`` / ``--id B``): AITP's provider entry points at
``http://127.0.0.1:<port>`` and this relay forwards each request to
``--upstream-file`` (the real Gateway base URL, read from a file so it never
lands in a command line or a log) and streams the answer back unchanged.
The JSONL log then proves which provider served which request.

Credentials:

* ``--accept-key-file F``: the request's credential (``Authorization:
  Bearer`` or ``x-api-key``) must equal the content of F, otherwise the relay
  answers 401 itself and forwards nothing. This proves AITP sent this
  provider's credential to this provider.
* ``--upstream-key-file F``: the credential headers are replaced with
  ``Authorization: Bearer <content of F>`` before forwarding (so AITP can
  hold a synthetic key for this provider). Without it the request's own
  credential is forwarded.

``--event-delay S`` waits S seconds after each SSE event it forwards (a slow
provider), so a real answer is still streaming when the switch happens.

Logged per request (never a credential, a query string or a body): id,
method, path, whether the credential matched (and its length + short
sha256), model, stream flag, the body's length and SHA-256 (so a model
rewrite can be checked byte for byte), the first 60 characters of the last user text
(the run's own prompts), the upstream status, ``first_chunk``, and a
``response_end`` line with bytes, SSE events, whether ``message_stop`` was
seen and whether the stream completed or the peer went away. Listens on
loopback only and prints ``READY port=<port>``.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import http.server
import itertools
import json
import socketserver
import ssl
import sys
import threading
import time
import urllib.parse

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}
CREDENTIAL_HEADERS = {"authorization", "x-api-key", "cookie"}


def read_secret(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        value = handle.read().strip()
    if not value:
        raise SystemExit(f"relay: {path} is empty")
    return value


def digest(value: str) -> str:
    return f"len={len(value)},sha256={hashlib.sha256(value.encode()).hexdigest()[:12]}"


def presented_key(headers) -> str | None:
    auth = headers.get("authorization")
    if auth:
        scheme, _, token = auth.partition(" ")
        return token.strip() if scheme.lower() == "bearer" else auth.strip()
    key = headers.get("x-api-key")
    return key.strip() if key else None


def event_boundary(data: bytes):
    """(start, end, separator) of the first blank line ending an SSE event
    (LF LF or CRLF CRLF), or None."""
    found = [(data.find(sep), sep) for sep in (b"\r\n\r\n", b"\n\n") if data.find(sep) >= 0]
    if not found:
        return None
    start, sep = min(found)
    return start, start + len(sep), sep


def sse_type(block: bytes) -> str | None:
    """The `event:` name of one SSE event block (LF or CRLF lines)."""
    for line in block.replace(b"\r\n", b"\n").split(b"\n"):
        if line.startswith(b"event:"):
            return line[6:].strip().decode(errors="replace")
    return None


def last_user_text(body: bytes) -> str | None:
    try:
        data = json.loads(body)
        messages = data.get("messages") or []
    except (ValueError, AttributeError):
        return None
    for message in reversed(messages):
        if not isinstance(message, dict) or message.get("role") != "user":
            continue
        content = message.get("content")
        if isinstance(content, str):
            return content[:60]
        if isinstance(content, list):
            texts = [
                part.get("text", "")
                for part in content
                if isinstance(part, dict) and part.get("type") == "text"
            ]
            # Claude Code appends reminders after the prompt: keep the first
            # text that is not a reminder block.
            for text in texts:
                if not text.lstrip().startswith("<system-reminder>"):
                    return text[:60]
            return texts[0][:60] if texts else None
        return None
    return None


class Log:
    def __init__(self, path: str, relay_id: str) -> None:
        self.path = path
        self.relay_id = relay_id
        self.lock = threading.Lock()

    def write(self, record: dict) -> None:
        record = {"relay": self.relay_id, "ts": round(time.time(), 3), **record}
        line = json.dumps(record, sort_keys=True, ensure_ascii=False)
        with self.lock, open(self.path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")


def make_handler(args, upstream, accept_key, upstream_key, log: Log, counter):
    context = ssl.create_default_context()

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = f"field-relay/{args.id}"
        # HTTP/1.0: the response ends with the connection, so a stream needs
        # no framing and a vanished peer shows up as a write error.
        protocol_version = "HTTP/1.0"

        def log_message(self, *_args) -> None:
            pass

        def do_GET(self) -> None:
            self.relay()

        def do_POST(self) -> None:
            self.relay()

        def do_HEAD(self) -> None:
            self.relay()

        def deny(self, request_id: int, status: int, reason: str) -> None:
            data = json.dumps({"type": "error", "error": {"type": "relay", "message": reason}}).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.send_header("x-field-relay", args.id)
            self.end_headers()
            self.wfile.write(data)
            log.write({"event": "response_end", "id": request_id, "status": status, "local": reason})

        def relay(self) -> None:
            request_id = next(counter)
            length = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(length) if length else b""
            path = self.path.split("?", 1)[0]
            key = presented_key(self.headers)
            matched = accept_key is None or key == accept_key
            model = stream = None
            if body:
                try:
                    data = json.loads(body)
                    model, stream = data.get("model"), bool(data.get("stream"))
                except (ValueError, AttributeError):
                    pass
            log.write(
                {
                    "event": "request",
                    "id": request_id,
                    "method": self.command,
                    "path": path,
                    "credential": digest(key) if key else None,
                    "credential_matched": matched,
                    "credential_headers": sorted(
                        name for name in CREDENTIAL_HEADERS if self.headers.get(name) is not None
                    ),
                    "model": model,
                    "stream": stream,
                    "prompt": last_user_text(body) if body else None,
                    "body_len": len(body),
                    # A digest of the forwarded body, never the body: shows
                    # that a rewrite changed nothing but the model token.
                    "body_sha256": hashlib.sha256(body).hexdigest() if body else None,
                }
            )
            if not matched:
                self.deny(request_id, 401, "credential does not match this provider")
                return
            headers = {
                name: value
                for name, value in self.headers.items()
                if name.lower() not in HOP_BY_HOP
                and not (upstream_key is not None and name.lower() in CREDENTIAL_HEADERS)
            }
            if upstream_key is not None:
                headers["authorization"] = f"Bearer {upstream_key}"
            headers["host"] = upstream.netloc
            headers["accept-encoding"] = "identity"
            if body or self.command == "POST":
                headers["content-length"] = str(len(body))
            target = upstream.path.rstrip("/") + self.path
            sent = events = deltas = 0
            last_delta = None
            message_stop = False
            conn = None
            try:
                if upstream.scheme == "https":
                    conn = http.client.HTTPSConnection(upstream.netloc, timeout=args.timeout, context=context)
                else:
                    conn = http.client.HTTPConnection(upstream.netloc, timeout=args.timeout)
                conn.request(self.command, target, body=body or None, headers=headers)
                resp = conn.getresponse()
            except Exception as error:  # only the type: messages may carry the URL
                if conn is not None:
                    conn.close()
                self.deny(request_id, 502, f"upstream unreachable: {type(error).__name__}")
                return
            try:
                self.send_response(resp.status)
                for name, value in resp.getheaders():
                    if name.lower() not in HOP_BY_HOP:
                        self.send_header(name, value)
                self.send_header("x-field-relay", args.id)
                self.end_headers()
                pending = b""
                while True:
                    chunk = resp.read1(65536)
                    if not chunk:
                        break
                    pending += chunk  # forwarded byte for byte
                    # Forward whole SSE events (ended by a blank line, LF or
                    # CRLF; a boundary split across reads waits in `pending`),
                    # so the delay sits between events.
                    while True:
                        cut = event_boundary(pending)
                        if cut is None:
                            break
                        block, pending = pending[: cut[0]], pending[cut[1] :]
                        self.wfile.write(block + cut[2])
                        self.wfile.flush()
                        sent += len(block) + len(cut[2])
                        kind = sse_type(block)
                        if kind is not None:
                            events += 1
                            if kind == "message_stop":
                                message_stop = True
                            if kind == "content_block_delta":
                                deltas += 1
                                last_delta = time.time()
                                if deltas == 1:
                                    log.write({"event": "first_chunk", "id": request_id})
                            if args.event_delay and not message_stop:
                                time.sleep(args.event_delay)
                if pending:
                    self.wfile.write(pending)
                    self.wfile.flush()
                    sent += len(pending)
                # As run_acceptance.proxy_request: EOF counts only when the
                # framing is satisfied (Content-Length fully read; chunked:
                # the terminating chunk was read, which closes the response).
                framed = not resp.length and not (resp.chunked and resp.fp is not None)
                log.write(
                    {
                        "event": "response_end",
                        "id": request_id,
                        "status": resp.status,
                        "bytes": sent,
                        "sse_events": events,
                        "deltas": deltas,
                        "last_delta_ts": last_delta,
                        "message_stop": message_stop,
                        "completed": framed,
                        "error": None if framed else "IncompleteRead",
                    }
                )
            except Exception as error:  # peer gone or upstream broke; only the type is logged
                log.write(
                    {
                        "event": "response_end",
                        "id": request_id,
                        "status": resp.status,
                        "bytes": sent,
                        "sse_events": events,
                        "deltas": deltas,
                        "last_delta_ts": last_delta,
                        "message_stop": message_stop,
                        "completed": False,
                        "error": type(error).__name__,
                    }
                )
            finally:
                conn.close()

    return Handler


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:
        # Never the default traceback: its text could hold request data.
        print(f"relay: request failed: {sys.exc_info()[0].__name__}", file=sys.stderr, flush=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--id", required=True, help="provider id written in the log")
    parser.add_argument("--upstream-file", required=True, help="file holding the real Gateway base URL")
    parser.add_argument("--accept-key-file", help="only this credential is forwarded (401 otherwise)")
    parser.add_argument("--upstream-key-file", help="replace the credential with this key upstream")
    parser.add_argument("--event-delay", type=float, default=0.0, help="seconds to wait after each SSE event")
    parser.add_argument("--timeout", type=float, default=120.0, help="upstream socket timeout")
    parser.add_argument("--log", required=True, help="JSONL log")
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args(argv)
    upstream = urllib.parse.urlsplit(read_secret(args.upstream_file))
    if upstream.scheme not in ("http", "https") or not upstream.netloc or upstream.query:
        parser.error("--upstream-file must hold an http(s) base URL without a query")
    if args.upstream_key_file and not args.accept_key_file:
        parser.error("--upstream-key-file needs --accept-key-file (only the expected credential may use the real key)")
    accept_key = read_secret(args.accept_key_file) if args.accept_key_file else None
    upstream_key = read_secret(args.upstream_key_file) if args.upstream_key_file else None
    log = Log(args.log, args.id)
    server = Server(
        ("127.0.0.1", args.port),
        make_handler(args, upstream, accept_key, upstream_key, log, itertools.count(1)),
    )
    print(f"READY port={server.server_address[1]}", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
