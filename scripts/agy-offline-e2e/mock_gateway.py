#!/usr/bin/env python3
"""Offline mock Antigravity Gateway for scripts/agy-offline-e2e (--mode gateway).

Listens strictly on loopback 127.0.0.1:18080 inside the runner container on the
--internal Docker network. Implements /health and all 6
/antigravity/v1internal:* RPCs matching Phase 0 empirical wire shapes
(including fetchAvailableModels recommendations + agentModelSorts and SSE
:streamGenerateContent?alt=sse).

Asserts:
- Every /antigravity/* request carries exact `Authorization: Bearer <GW_CANARY>`.
- No local placeholder canary ever appears in headers or body.
- Logs only metadata (method, path, query, status, body lengths, auth check),
  never secret values.
"""

from __future__ import annotations

import gzip
import http.server
import json
import os
import socketserver
import sys
import time

LOG_PATH = os.environ.get("MOCK_GW_LOG", "/logs/mock-gateway.log")
BIND_HOST = "127.0.0.1"
BIND_PORT = int(os.environ.get("MOCK_GW_PORT", "18080"))
GW_CANARY = os.environ["AITP_E2E_GW_CANARY"]
STATE_PATH = os.environ.get("MOCK_GW_STATE", "/tmp/mock-gateway-state.json")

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
    {
        "safetySignals": {},
    },
]


def log_event(event: dict) -> None:
    event["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = json.dumps(event, sort_keys=True)
    with open(LOG_PATH, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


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
        path = self.path.split("?", 1)[0]
        if path == "/health":
            log_event({"method": "GET", "path": path, "status": 200})
            self._send_json(200, {"status": "ok"})
            return
        log_event({"method": "GET", "path": path, "status": 404})
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        raw_path, _, query = self.path.partition("?")
        raw_body = self._read_body()
        content_encoding = self.headers.get("Content-Encoding", "")
        decoded_len = len(raw_body)
        if content_encoding.lower() == "gzip":
            try:
                decoded_len = len(gzip.decompress(raw_body))
            except Exception:
                decoded_len = -1

        auth = self.headers.get("Authorization", "")
        auth_ok = auth == f"Bearer {GW_CANARY}"
        has_local_placeholder = (
            b"-agy-gw-rt-" in raw_body
            or b"-agy-gw-at-" in raw_body
            or "-agy-gw-rt-" in auth
            or "-agy-gw-at-" in auth
        )
        gw_key_in_body = GW_CANARY.encode("utf-8") in raw_body

        event = {
            "method": "POST",
            "path": raw_path,
            "query": query,
            "auth_exact_gw_canary": auth_ok,
            "has_local_placeholder": has_local_placeholder,
            "gw_key_in_body": gw_key_in_body,
            "has_encoded_colon": "%3a" in raw_path.lower(),
            "content_encoding": content_encoding,
            "raw_body_len": len(raw_body),
            "decoded_body_len": decoded_len,
            "x_aicode_account_track": self.headers.get("X-Aicode-Account-Track", ""),
        }

        if not raw_path.startswith("/antigravity/v1internal:"):
            event["status"] = 404
            log_event(event)
            self._send_json(404, {"error": "unexpected_path"})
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
            chunks = []
            for item in SSE_CHUNKS:
                chunks.append(f"data: {json.dumps(item)}\n\n".encode("utf-8"))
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
