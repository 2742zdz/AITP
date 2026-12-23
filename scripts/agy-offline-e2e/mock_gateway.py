#!/usr/bin/env python3
"""Offline mock Antigravity Gateway for scripts/agy-offline-e2e (--mode gateway).

Listens strictly on loopback 127.0.0.1:18080 inside the runner container on the
--internal Docker network. Implements /health and all 6
/antigravity/v1internal:* RPCs matching Phase 0 empirical wire shapes
(including fetchAvailableModels recommendations + agentModelSorts and SSE
:streamGenerateContent?alt=sse).

Audits (B14):
- Every /antigravity/* request carries exact `Authorization: Bearer <GW_CANARY>`.
- Decodes gzip bodies (failing on undecodable gzip) before scanning for
  placeholder canaries and `GW_CANARY`.
- Scans ALL non-Authorization headers, request path, query string, AND decoded
  body for both placeholder canaries and `GW_CANARY`.
- Logs metadata only (method, path, query, status, lengths, boolean audit
  flags), never secret values.
"""

from __future__ import annotations

import gzip
import http.server
import json
import os
import socketserver
import sys
import time
import urllib.parse

LOG_PATH = os.environ.get("MOCK_GW_LOG", "/logs/mock-gateway.log")
BIND_HOST = "127.0.0.1"
BIND_PORT = int(os.environ.get("MOCK_GW_PORT", "18080"))
GW_CANARY = os.environ["AITP_E2E_GW_CANARY"]

MODELS_RESPONSE = {
    "models": {
        "gemini-4-neon-high": {
            "displayName": "Gemini 4 Neon (High)",
            "model": "MODEL_PLACEHOLDER_M1",
            "apiProvider": "API_PROVIDER_INTERNAL",
            "recommended": True,
        },
        "gemini-3.5-flash-lite": {
            "displayName": "Gemini 3.5 Flash Lite",
            "model": "MODEL_PLACEHOLDER_M2",
            "apiProvider": "API_PROVIDER_INTERNAL",
            "recommended": True,
        },
        "claude-sonnet-5-5-low": {
            "displayName": "Claude Sonnet 5.5 (Low)",
            "model": "MODEL_PLACEHOLDER_M3",
            "apiProvider": "API_PROVIDER_INTERNAL",
            "recommended": True,
        },
    },
    "agentModelSorts": [
        {
            "displayName": "Recommended",
            "groups": [
                {
                    "displayName": "Default",
                    "modelIds": [
                        "gemini-4-neon-high",
                        "gemini-3.5-flash-lite",
                        "claude-sonnet-5-5-low",
                    ],
                }
            ],
        }
    ],
}

LOAD_CODE_ASSIST_RESPONSE = {
    "currentTier": {"id": "standard-tier", "name": "Standard"},
    "paidTier": {"id": "g1-pro-tier", "name": "Google AI Pro"},
    "allowedTiers": [{"id": "standard-tier", "name": "Standard", "isDefault": True}],
    "cloudaicompanionProject": "aicode-consumers",
}

QUOTA_SUMMARY_RESPONSE = {
    "groups": [
        {
            "displayName": "Gemini",
            "buckets": [
                {"label": "5h", "remainingFraction": 0.9, "resetTime": "2026-12-30T00:00:00Z"},
                {"label": "Weekly", "remainingFraction": 0.8, "resetTime": "2026-12-30T00:00:00Z"},
            ],
        },
        {
            "displayName": "Claude and GPT",
            "buckets": [
                {"label": "5h", "remainingFraction": 1.0, "resetTime": "2026-12-30T00:00:00Z"},
                {"label": "Weekly", "remainingFraction": 1.0, "resetTime": "2026-12-30T00:00:00Z"},
            ],
        },
    ]
}

SSE_CHUNKS = [
    {
        "response": {
            "candidates": [
                {
                    "content": {
                        "role": "model",
                        "parts": [{"text": "Hello from offline "}],
                    }
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 5,
                "candidatesTokenCount": 3,
                "totalTokenCount": 8,
            },
        }
    },
    {
        "response": {
            "candidates": [
                {
                    "content": {
                        "role": "model",
                        "parts": [{"text": "mock gateway!"}],
                    },
                    "finishReason": "STOP",
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 5,
                "candidatesTokenCount": 6,
                "totalTokenCount": 11,
            },
        }
    },
    {"safetySignals": {}},
]


def log_event(event: dict) -> None:
    event["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = json.dumps(event, sort_keys=True)
    with open(LOG_PATH, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _contains_placeholder_bytes(data: bytes) -> bool:
    return b"-agy-gw-rt-" in data or b"-agy-gw-at-" in data or b"aitp-agy-" in data


def _contains_placeholder_str(text: str) -> bool:
    return "-agy-gw-rt-" in text or "-agy-gw-at-" in text or "aitp-agy-" in text


def _unquote_fully(text: str) -> str:
    current = text
    for _ in range(5):
        decoded = urllib.parse.unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def _audit_request_meta(headers, raw_path: str, query: str) -> dict:
    auth = headers.get("Authorization", "")
    auth_ok = auth == f"Bearer {GW_CANARY}"
    non_auth_headers_gw_leak = False
    header_placeholder_leak = False
    for k, v in headers.items():
        if k.lower() == "authorization":
            continue
        if GW_CANARY in k or GW_CANARY in v:
            non_auth_headers_gw_leak = True
        if _contains_placeholder_str(k) or _contains_placeholder_str(v):
            header_placeholder_leak = True
    decoded_path = _unquote_fully(raw_path)
    decoded_query = _unquote_fully(query)
    path_or_query_gw_leak = (
        GW_CANARY in raw_path
        or GW_CANARY in query
        or GW_CANARY in decoded_path
        or GW_CANARY in decoded_query
    )
    path_or_query_ph_leak = (
        _contains_placeholder_str(raw_path)
        or _contains_placeholder_str(query)
        or _contains_placeholder_str(decoded_path)
        or _contains_placeholder_str(decoded_query)
    )
    return {
        "auth_exact_gw_canary": auth_ok,
        "non_auth_headers_gw_leak": non_auth_headers_gw_leak,
        "path_or_query_gw_leak": path_or_query_gw_leak,
        "has_local_placeholder": _contains_placeholder_str(auth)
        or header_placeholder_leak
        or path_or_query_ph_leak,
    }


class MockGatewayHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _read_body(self) -> bytes:
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            out = bytearray()
            while True:
                line = self.rfile.readline()
                if not line:
                    break
                size_str = line.split(b";", 1)[0].strip()
                size = int(size_str, 16)
                if size == 0:
                    while True:
                        trailer = self.rfile.readline()
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                out.extend(self.rfile.read(size))
                self.rfile.read(2)
            return bytes(out)
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(length) if length > 0 else b""

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path, _, query = self.path.partition("?")
        audit = _audit_request_meta(self.headers, path, query)
        event = {
            "method": "GET",
            "path": path,
            "query": query,
            "non_auth_headers_gw_leak": audit["non_auth_headers_gw_leak"],
            "path_or_query_gw_leak": audit["path_or_query_gw_leak"],
            "has_local_placeholder": audit["has_local_placeholder"],
        }
        if path == "/health":
            event["status"] = 200
            log_event(event)
            self._send_json(200, {"status": "ok"})
            return
        event["status"] = 404
        log_event(event)
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        raw_path, _, query = self.path.partition("?")
        raw_body = self._read_body()
        content_encoding = self.headers.get("Content-Encoding", "").strip().lower()
        decode_ok = True
        decoded_body = raw_body
        if content_encoding == "gzip":
            try:
                decoded_body = gzip.decompress(raw_body)
            except Exception:
                decode_ok = False
                decoded_body = b""
        elif content_encoding not in ("", "identity"):
            decode_ok = False
            decoded_body = b""

        audit = _audit_request_meta(self.headers, raw_path, query)
        auth_ok = audit["auth_exact_gw_canary"]
        canary_bytes = GW_CANARY.encode("utf-8")
        has_local_placeholder = (
            audit["has_local_placeholder"]
            or _contains_placeholder_bytes(raw_body)
            or _contains_placeholder_bytes(decoded_body)
        )
        gw_key_in_body = canary_bytes in raw_body or canary_bytes in decoded_body

        event = {
            "method": "POST",
            "path": raw_path,
            "query": query,
            "auth_exact_gw_canary": auth_ok,
            "decode_ok": decode_ok,
            "has_local_placeholder": has_local_placeholder,
            "gw_key_in_body": gw_key_in_body,
            "non_auth_headers_gw_leak": audit["non_auth_headers_gw_leak"],
            "path_or_query_gw_leak": audit["path_or_query_gw_leak"],
            "has_encoded_colon": "%3a" in raw_path.lower(),
            "content_encoding": content_encoding,
            "raw_body_len": len(raw_body),
            "decoded_body_len": len(decoded_body) if decode_ok else -1,
            "x_aicode_account_track": self.headers.get("X-Aicode-Account-Track", ""),
        }

        if not raw_path.startswith("/antigravity/v1internal:"):
            event["status"] = 404
            log_event(event)
            self._send_json(404, {"error": "unexpected_path"})
            return

        if not decode_ok:
            event["status"] = 400
            log_event(event)
            self._send_json(400, {"error": {"code": 400, "message": "Undecodable body"}})
            return

        if not auth_ok or has_local_placeholder:
            event["status"] = 401
            log_event(event)
            self._send_json(401, {"error": {"code": 401, "message": "Invalid gateway key"}})
            return

        rpc = raw_path.split("/antigravity/v1internal:", 1)[1]
        if rpc == "loadCodeAssist":
            event["status"] = 200
            log_event(event)
            self._send_json(200, LOAD_CODE_ASSIST_RESPONSE)
        elif rpc == "fetchAvailableModels":
            event["status"] = 200
            log_event(event)
            self._send_json(200, MODELS_RESPONSE)
        elif rpc == "fetchAdminControls":
            event["status"] = 200
            log_event(event)
            self._send_json(200, {})
        elif rpc == "listExperiments":
            event["status"] = 200
            log_event(event)
            self._send_json(200, {})
        elif rpc == "retrieveUserQuotaSummary":
            event["status"] = 200
            log_event(event)
            self._send_json(200, QUOTA_SUMMARY_RESPONSE)
        elif rpc == "streamGenerateContent":
            event["status"] = 200
            log_event(event)
            chunks = [f"data: {json.dumps(item)}\n\n".encode("utf-8") for item in SSE_CHUNKS]
            body = b"".join(chunks)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            for chunk in chunks:
                self.wfile.write(chunk)
                self.wfile.flush()
        else:
            event["status"] = 404
            log_event(event)
            self._send_json(404, {"error": "unknown_rpc"})


def main() -> None:
    if not GW_CANARY:
        print("AITP_E2E_GW_CANARY is required", file=sys.stderr)
        sys.exit(2)
    server = ReusableTCPServer((BIND_HOST, BIND_PORT), MockGatewayHandler)
    log_event({"event": "listening", "bind": f"{BIND_HOST}:{BIND_PORT}"})
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
