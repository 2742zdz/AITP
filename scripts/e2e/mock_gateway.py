#!/usr/bin/env python3
"""Anthropic-compatible fake Gateway for the AITP end-to-end harness.

Standard library only; run with ``python3 -I``. One process is one Gateway
(``--id A`` / ``--id B``). It answers:

* ``POST /v1/messages``: SSE when the body says ``"stream": true`` (the text
  names the Gateway), otherwise one JSON message. Chunks are sent
  ``--chunk-delay`` seconds apart so a response can still be streaming while
  the harness switches providers.
* ``POST /v1/messages/count_tokens``: ``{"input_tokens": N}``.
* ``GET /v1/models`` (and ``/v1/models/<id>``): a fixed model list.
* ``GET /health`` with ``--health``: 200 (what ``aitp doctor`` probes; 404
  without the option, like a Gateway that has no health endpoint).
* ``POST /__e2e/config`` (direct only; the AITP proxy never forwards it):
  change ``chunk_delay``, ``chunks``, ``reject_keys``, ``accept_keys`` at run
  time.

Per request, the headers ``x-e2e-tag``, ``x-e2e-delay-ms`` and
``x-e2e-chunks`` override the defaults (the harness sends them; Claude Code
does not).

Every request is logged as one JSON line (``--log``): method, path (never
the query), selected headers with credentials reduced to length + short
sha256, body sha256 and length, the Gateway id. A stream logs
``first_chunk`` once its first delta is out; when the response ends a
``response_end`` line records the status, chunks sent and whether the stream
completed or the peer went away.

Listens on loopback only. On start it prints ``READY port=<port>``.
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import ipaddress
import itertools
import json
import socketserver
import sys
import threading
import time

LOGGED_HEADERS = (
    "authorization",
    "x-api-key",
    "anthropic-version",
    "anthropic-beta",
    "content-type",
    "user-agent",
    "x-app",
    "x-e2e-tag",
    "x-e2e-delay-ms",
    "x-e2e-chunks",
)
SECRET_HEADERS = {"authorization", "x-api-key", "cookie"}


KNOWN_SCHEMES = {"bearer": "Bearer", "basic": "Basic"}


def digest(value: str) -> str:
    return f"(len={len(value)},sha256={hashlib.sha256(value.encode()).hexdigest()[:12]})"


def redact_secret(name: str, value: str) -> str:
    """Length + short sha256; no characters of the credential. Only a
    recognized Authorization scheme name is kept; anything else (x-api-key,
    cookies, unknown schemes) is digested whole."""
    if name == "authorization":
        scheme, sep, token = value.partition(" ")
        if sep and scheme.lower() in KNOWN_SCHEMES:
            return f"{KNOWN_SCHEMES[scheme.lower()]} {digest(token.strip())}"
    return digest(value)


def presented_key(headers) -> str | None:
    auth = headers.get("authorization")
    if auth:
        parts = auth.split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
        return auth.strip()
    key = headers.get("x-api-key")
    return key.strip() if key else None


class Settings:
    def __init__(self, args: argparse.Namespace) -> None:
        self.lock = threading.Lock()
        self.chunk_delay = args.chunk_delay
        self.chunks = args.chunks
        self.reject_keys = set(args.reject_key or [])
        self.accept_keys = set(args.accept_key or [])
        self.health = args.health

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "chunk_delay": self.chunk_delay,
                "chunks": self.chunks,
                "reject_keys": set(self.reject_keys),
                "accept_keys": set(self.accept_keys),
            }

    def update(self, change: dict) -> None:
        with self.lock:
            if "chunk_delay" in change:
                self.chunk_delay = float(change["chunk_delay"])
            if "chunks" in change:
                self.chunks = int(change["chunks"])
            if "reject_keys" in change:
                self.reject_keys = set(change["reject_keys"])
            if "accept_keys" in change:
                self.accept_keys = set(change["accept_keys"])


class Log:
    def __init__(self, path: str | None, gateway: str) -> None:
        self.path = path
        self.gateway = gateway
        self.lock = threading.Lock()

    def write(self, record: dict) -> None:
        record = {"gateway": self.gateway, "ts": round(time.time(), 3), **record}
        line = json.dumps(record, sort_keys=True)
        with self.lock:
            if self.path:
                with open(self.path, "a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
            else:
                print(line, flush=True)


def make_handler(gateway: str, settings: Settings, log: Log, counter):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = f"e2e-mock-gateway/{gateway}"
        # HTTP/1.0: every response ends with the connection, so a stream
        # needs no framing and a vanished peer shows up as a write error.
        protocol_version = "HTTP/1.0"

        def log_message(self, *_args) -> None:  # quiet
            pass

        def _body(self) -> bytes:
            length = int(self.headers.get("content-length") or 0)
            return self.rfile.read(length) if length else b""

        def _record_request(self, body: bytes) -> int:
            request_id = next(counter)
            headers = {}
            for name in LOGGED_HEADERS:
                value = self.headers.get(name)
                if value is None:
                    continue
                headers[name] = redact_secret(name, value) if name in SECRET_HEADERS else value
            log.write(
                {
                    "event": "request",
                    "id": request_id,
                    "method": self.command,
                    # Path only: a query string may carry secrets.
                    "path": self.path.split("?", 1)[0],
                    "has_query": "?" in self.path,
                    "headers": headers,
                    "body_sha256": hashlib.sha256(body).hexdigest(),
                    "body_len": len(body),
                    "tag": self.headers.get("x-e2e-tag"),
                }
            )
            return request_id

        def _end(self, request_id: int, status: int, chunks: int, completed: bool, error=None):
            log.write(
                {
                    "event": "response_end",
                    "id": request_id,
                    "status": status,
                    "chunks_sent": chunks,
                    "completed": completed,
                    "error": error,
                    "tag": self.headers.get("x-e2e-tag"),
                }
            )

        def _json(self, request_id: int, status: int, payload: dict) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.send_header("x-e2e-gateway", gateway)
            self.end_headers()
            self.wfile.write(data)
            self._end(request_id, status, 0, True)

        def _authorized(self, request_id: int) -> bool:
            current = settings.snapshot()
            key = presented_key(self.headers)
            rejected = key is None or key in current["reject_keys"]
            if current["accept_keys"] and key not in current["accept_keys"]:
                rejected = True
            if rejected:
                self._json(
                    request_id,
                    401,
                    {
                        "type": "error",
                        "error": {
                            "type": "authentication_error",
                            "message": f"gateway {gateway}: invalid x-api-key",
                        },
                    },
                )
                return False
            return True

        def do_GET(self) -> None:
            request_id = self._record_request(b"")
            path = self.path.split("?", 1)[0]
            if path == "/health" and settings.health:
                self._json(request_id, 200, {"status": "ok"})
                return
            if path == "/v1/models" or path.startswith("/v1/models/"):
                if not self._authorized(request_id):
                    return
                models = [
                    {
                        "type": "model",
                        "id": f"claude-e2e-{gateway.lower()}",
                        "display_name": f"E2E model of gateway {gateway}",
                        "created_at": "2026-01-01T00:00:00Z",
                    }
                ]
                if path == "/v1/models":
                    self._json(
                        request_id,
                        200,
                        {"data": models, "has_more": False, "first_id": None, "last_id": None},
                    )
                else:
                    self._json(request_id, 200, models[0])
                return
            self._json(request_id, 404, {"type": "error", "error": {"type": "not_found_error"}})

        def do_POST(self) -> None:
            body = self._body()
            path = self.path.split("?", 1)[0]
            if path == "/__e2e/config":
                settings.update(json.loads(body or b"{}"))
                data = b"{}"
                self.send_response(200)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            request_id = self._record_request(body)
            if path == "/v1/messages/count_tokens":
                if self._authorized(request_id):
                    self._json(request_id, 200, {"input_tokens": max(1, len(body) // 4)})
                return
            if path != "/v1/messages":
                self._json(request_id, 404, {"type": "error", "error": {"type": "not_found_error"}})
                return
            if not self._authorized(request_id):
                return
            try:
                request = json.loads(body or b"{}")
            except ValueError:
                self._json(
                    request_id,
                    400,
                    {"type": "error", "error": {"type": "invalid_request_error"}},
                )
                return
            current = settings.snapshot()
            delay = current["chunk_delay"]
            chunks = current["chunks"]
            if self.headers.get("x-e2e-delay-ms"):
                delay = int(self.headers["x-e2e-delay-ms"]) / 1000
            if self.headers.get("x-e2e-chunks"):
                chunks = int(self.headers["x-e2e-chunks"])
            model = request.get("model", "claude-e2e")
            pieces = [f"[gateway {gateway} chunk {i + 1}/{chunks}] " for i in range(chunks)]
            if not request.get("stream"):
                self._json(
                    request_id,
                    200,
                    {
                        "id": f"msg_e2e_{gateway}_{request_id}",
                        "type": "message",
                        "role": "assistant",
                        "model": model,
                        "content": [{"type": "text", "text": "".join(pieces)}],
                        "stop_reason": "end_turn",
                        "stop_sequence": None,
                        "usage": {"input_tokens": 10, "output_tokens": chunks},
                    },
                )
                return
            self._stream(request_id, model, pieces, delay)

        def _stream(self, request_id: int, model: str, pieces, delay: float) -> None:
            sent = 0
            try:
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.send_header("cache-control", "no-cache")
                self.send_header("x-e2e-gateway", gateway)
                self.end_headers()

                def event(name: str, data: dict) -> None:
                    self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())
                    self.wfile.flush()

                event(
                    "message_start",
                    {
                        "type": "message_start",
                        "message": {
                            "id": f"msg_e2e_{gateway}_{request_id}",
                            "type": "message",
                            "role": "assistant",
                            "model": model,
                            "content": [],
                            "stop_reason": None,
                            "stop_sequence": None,
                            "usage": {"input_tokens": 10, "output_tokens": 1},
                        },
                    },
                )
                event(
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": 0,
                        "content_block": {"type": "text", "text": ""},
                    },
                )
                for piece in pieces:
                    event(
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "text_delta", "text": piece},
                        },
                    )
                    sent += 1
                    if sent == 1:
                        log.write(
                            {
                                "event": "first_chunk",
                                "id": request_id,
                                "tag": self.headers.get("x-e2e-tag"),
                            }
                        )
                    if delay and sent < len(pieces):
                        time.sleep(delay)
                event("content_block_stop", {"type": "content_block_stop", "index": 0})
                event(
                    "message_delta",
                    {
                        "type": "message_delta",
                        "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                        "usage": {"output_tokens": len(pieces)},
                    },
                )
                event("message_stop", {"type": "message_stop"})
            except (BrokenPipeError, ConnectionResetError, OSError) as error:
                self._end(request_id, 200, sent, False, type(error).__name__)
                return
            self._end(request_id, 200, sent, True)

    return Handler


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--id", required=True, help="Gateway id written in logs and responses")
    parser.add_argument(
        "--host", default="127.0.0.1", help="loopback address only (the config endpoint has no auth)"
    )
    parser.add_argument("--port", type=int, default=0, help="0 = a free port")
    parser.add_argument("--log", help="JSONL request log (default: stdout)")
    parser.add_argument("--chunks", type=int, default=4)
    parser.add_argument("--chunk-delay", type=float, default=0.0, help="seconds between chunks")
    parser.add_argument("--reject-key", action="append", help="answer 401 for this key")
    parser.add_argument(
        "--accept-key", action="append", help="if given, answer 401 for every other key"
    )
    parser.add_argument(
        "--health", action="store_true", help="answer GET /health with 200 (what `aitp doctor` probes)"
    )
    args = parser.parse_args(argv)
    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        parser.error(f"--host must be a loopback IP address, not {args.host!r}")
    settings = Settings(args)
    log = Log(args.log, args.id)
    server = Server((args.host, args.port), make_handler(args.id, settings, log, itertools.count(1)))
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
