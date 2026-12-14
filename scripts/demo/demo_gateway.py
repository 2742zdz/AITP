#!/usr/bin/env python3
"""Fake Anthropic-compatible provider for the hot-switch demo.

Standard library only; run with ``python3 -I``. One process is one provider
(``--id A`` / ``--id B``). It reuses the loopback server and the credential
helpers of ``scripts/e2e/mock_gateway.py`` and only changes what is said:
every answer starts with ``【来自服务商 <id>】`` so the recording shows who
answered.

* ``POST /v1/messages``: a Claude Code turn (a streaming request that
  carries ``tools``) is answered by the ``--say`` text, sent in pieces
  ``--chunk-delay`` seconds apart (A: slow, about 8 s in total). Any other
  request (titles, quota probes, non-streaming calls) gets a short answer at
  once, so only the visible turn is slow.
* ``POST /v1/messages/count_tokens`` and ``GET /v1/models``: small fixed
  answers.
* Every request, also one for an unknown path (404), is checked for its
  credentials: exactly one credential header (``Authorization``,
  ``x-api-key`` or ``Cookie``, duplicates counted) and it must be
  ``Authorization: Bearer <--accept-key>``. Anything else is logged with
  ``key_ok: false`` and answered 401, so a request that reached the wrong
  provider, with the wrong key or with a second credential fails loudly.

Every request is logged as one JSON line (``--log``): path, the credential
headers as length + short sha256 (never characters of them), whether it was
a turn, the text of its last user message (only the demo's own prompts), and
the provider id. On start it prints ``READY port=<port>``.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import itertools
import json
import os
import sys
import threading
import time
import http.server

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e"))
from mock_gateway import Server, redact_secret  # noqa: E402

CREDENTIAL_HEADERS = ("authorization", "x-api-key", "cookie")


def last_user_text(request: dict) -> str:
    """Text of the last user message (string content or its text blocks)."""
    for message in reversed(request.get("messages") or []):
        if message.get("role") != "user":
            continue
        content = message.get("content")
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            return "\n".join(
                block.get("text", "") for block in content if isinstance(block, dict) and block.get("type") == "text"
            )
        return ""
    return ""


def pieces_of(text: str, size: int) -> list[str]:
    """Line by line (Claude Code's terminal UI shows a line once it is
    complete), a long line in pieces of `size` characters."""
    pieces: list[str] = []
    for line in text.splitlines(keepends=True):
        if not line.strip() and pieces:
            pieces[-1] += line  # a blank line goes out with the line before it
            continue
        pieces.extend(line[i : i + size] for i in range(0, len(line), size))
    return pieces or [""]


class Log:
    def __init__(self, path: str | None, provider: str) -> None:
        self.path = path
        self.provider = provider
        self.lock = threading.Lock()

    def write(self, record: dict) -> None:
        line = json.dumps({"provider": self.provider, "ts": round(time.time(), 3), **record}, ensure_ascii=False)
        with self.lock:
            if self.path:
                with open(self.path, "a", encoding="utf-8") as handle:
                    handle.write(line + "\n")


def make_handler(args: argparse.Namespace, log: Log, counter):
    provider = args.id
    banner = f"【来自服务商 {provider}】"

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = f"aitp-demo-provider/{provider}"
        protocol_version = "HTTP/1.0"  # a response ends with its connection

        def log_message(self, *_args) -> None:
            pass

        def _send_json(self, status: int, payload: dict) -> None:
            data = json.dumps(payload, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self, record: dict) -> bool:
            presented = [
                (name, value) for name in CREDENTIAL_HEADERS for value in (self.headers.get_all(name) or [])
            ]
            record["credentials"] = [f"{name}: {redact_secret(name, value)}" for name, value in presented]
            record["key_ok"] = presented == [("authorization", f"Bearer {args.accept_key}")]
            if record["key_ok"]:
                return True
            record["status"] = 401
            log.write(record)
            self._send_json(
                401,
                {
                    "type": "error",
                    "error": {"type": "authentication_error", "message": f"provider {provider}: invalid key"},
                },
            )
            return False

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            record = {"event": "request", "id": next(counter), "method": "GET", "path": path}
            if not self._authorized(record):
                return
            if not path.startswith("/v1/models"):
                record["status"] = 404
                log.write(record)
                self._send_json(404, {"type": "error", "error": {"type": "not_found_error"}})
                return
            record["status"] = 200
            log.write(record)
            model = {"type": "model", "id": "claude-demo", "display_name": f"Demo model of {provider}",
                     "created_at": "2026-01-01T00:00:00Z"}
            if path == "/v1/models":
                self._send_json(200, {"data": [model], "has_more": False, "first_id": None, "last_id": None})
            else:
                self._send_json(200, model)

        def _other_method(self) -> None:
            """Any other method: logged and checked like the rest, then 404."""
            path = self.path.split("?", 1)[0]
            record = {"event": "request", "id": next(counter), "method": self.command, "path": path}
            if not self._authorized(record):
                return
            record["status"] = 404
            log.write(record)
            self._send_json(404, {"type": "error", "error": {"type": "not_found_error"}})

        do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _other_method

        def do_POST(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(length) if length else b""
            path = self.path.split("?", 1)[0]
            record = {"event": "request", "id": next(counter), "method": "POST", "path": path,
                      "body_sha256": hashlib.sha256(body).hexdigest()[:12]}
            if not self._authorized(record):
                return
            if path not in ("/v1/messages", "/v1/messages/count_tokens"):
                record["status"] = 404
                log.write(record)
                self._send_json(404, {"type": "error", "error": {"type": "not_found_error"}})
                return
            if path == "/v1/messages/count_tokens":
                record["status"] = 200
                log.write(record)
                self._send_json(200, {"input_tokens": max(1, len(body) // 4)})
                return
            try:
                request = json.loads(body or b"{}")
            except ValueError:
                record["status"] = 400
                log.write(record)
                self._send_json(400, {"type": "error", "error": {"type": "invalid_request_error"}})
                return
            turn = bool(request.get("stream")) and bool(request.get("tools"))
            record.update(status=200, turn=turn, model=request.get("model"), last_user=last_user_text(request)[-2000:])
            log.write(record)
            model = request.get("model", "claude-demo")
            if turn:
                text, delay = banner + "\n\n" + args.say.replace("\\n", "\n"), args.chunk_delay
            else:
                text, delay = f"{banner}ok", 0.0
            pieces = pieces_of(text, args.piece_chars)
            if not request.get("stream"):
                self._send_json(200, {
                    "id": f"msg_demo_{provider}_{record['id']}", "type": "message", "role": "assistant",
                    "model": model, "content": [{"type": "text", "text": text}],
                    "stop_reason": "end_turn", "stop_sequence": None,
                    "usage": {"input_tokens": 10, "output_tokens": len(pieces)},
                })
                return
            self._stream(record["id"], model, pieces, delay, turn)

        def _stream(self, request_id: int, model: str, pieces: list[str], delay: float, turn: bool) -> None:
            sent = 0
            try:
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.send_header("cache-control", "no-cache")
                self.end_headers()

                def event(name: str, data: dict) -> None:
                    self.wfile.write(f"event: {name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n".encode())
                    self.wfile.flush()

                event("message_start", {"type": "message_start", "message": {
                    "id": f"msg_demo_{provider}_{request_id}", "type": "message", "role": "assistant",
                    "model": model, "content": [], "stop_reason": None, "stop_sequence": None,
                    "usage": {"input_tokens": 10, "output_tokens": 1}}})
                event("content_block_start", {"type": "content_block_start", "index": 0,
                                              "content_block": {"type": "text", "text": ""}})
                for piece in pieces:
                    event("content_block_delta", {"type": "content_block_delta", "index": 0,
                                                  "delta": {"type": "text_delta", "text": piece}})
                    sent += 1
                    if sent == 1 and turn:
                        log.write({"event": "first_chunk", "id": request_id})
                    if delay and sent < len(pieces):
                        time.sleep(delay)
                event("content_block_stop", {"type": "content_block_stop", "index": 0})
                event("message_delta", {"type": "message_delta",
                                        "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                                        "usage": {"output_tokens": len(pieces)}})
                event("message_stop", {"type": "message_stop"})
            except (BrokenPipeError, ConnectionResetError, OSError) as error:
                log.write({"event": "response_end", "id": request_id, "turn": turn, "chunks_sent": sent,
                           "completed": False, "error": type(error).__name__})
                return
            log.write({"event": "response_end", "id": request_id, "turn": turn, "chunks_sent": sent,
                       "completed": True})

    return Handler


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--id", required=True, help="provider id shown in every answer (A, B)")
    parser.add_argument("--host", default="127.0.0.1", help="loopback address only")
    parser.add_argument("--port", type=int, default=0, help="0 = a free port")
    parser.add_argument("--log", help="JSONL request log")
    parser.add_argument("--accept-key", required=True, help="the only (fake) key this provider accepts")
    parser.add_argument("--say", required=True, help="text of a Claude Code turn (after the banner); \\n = new line")
    parser.add_argument("--piece-chars", type=int, default=80, help="most characters per streamed piece")
    parser.add_argument("--chunk-delay", type=float, default=0.0, help="seconds between pieces of a turn")
    args = parser.parse_args(argv)
    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        parser.error(f"--host must be a loopback IP address, not {args.host!r}")
    server = Server((args.host, args.port), make_handler(args, Log(args.log, args.id), itertools.count(1)))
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
