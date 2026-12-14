#!/usr/bin/env python3
"""Small probes for the field scripts (standard library; run with ``python3 -I``).

Reuses ``scripts/e2e/run_acceptance.py`` for requests through the AITP
proxy (HTTP CONNECT to api.anthropic.com, trusting only the AITP CA).
Prints ``[PASS]`` / ``[FAIL]`` / ``[INFO]`` lines; exit 1 when a check
failed. Never prints a credential: values found in the files are compared,
not shown.

  request    one streaming /v1/messages with the token Claude Code would send
             now; passes when the mock Gateway logged it with --expect-key
  refusals   requests without the local secret are refused (401) by the
             proxy and reach no Gateway; the state endpoint answers only
             with the token from the CA key and carries no secret
  cred-files the files under --home that hold a credential (one per line)
  store-ids  "id:name" of every provider in providers.json, sorted
  claude-turn one `claude -p` in the sanitized environment of a workspace
             (scripts/e2e layout: <dir>/home, <dir>/tmp); passes when it exits
             0 and the mock Gateway saw only --expect-key on /v1/messages
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # nothing written into the repository
sys.path.insert(0, str(HERE.parent / "e2e"))

import run_acceptance as e2e  # noqa: E402

FAILED = False
# Files the credential scan may find unreadable (held lock files).
UNREADABLE_OK = (".lock",)


def report(ok: bool, text: str) -> bool:
    global FAILED
    FAILED |= not ok
    print(f"[{'PASS' if ok else 'FAIL'}] {text}", flush=True)
    return ok


def load(path: str):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def proxy(config: str) -> tuple[str, str]:
    data = load(config)
    return data["listen"], data["ca_cert_path"]


STATE_PATH = "/.well-known/aitp-local-proxy/state"


def state_token(config: str) -> str:
    """What a process of the owner presents on the state path: SHA-256 of
    the path, a newline and the CA private key (only the owner can read it)."""
    with open(load(config)["ca_key_path"], "rb") as handle:
        key = handle.read()
    return hashlib.sha256(STATE_PATH.encode() + b"\n" + key).hexdigest()


def token(settings: str) -> str:
    return load(settings)["env"]["CLAUDE_CODE_OAUTH_TOKEN"]


def gateway_requests(log: str) -> list[dict]:
    """The mock Gateway's request records. A missing, unreadable or broken
    log is a failure (never "no requests")."""
    try:
        with open(log, encoding="utf-8") as handle:
            rows = [json.loads(line) for line in handle.read().splitlines() if line]
        return [r for r in rows if r["event"] == "request"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        report(False, f"the Gateway log {log} cannot be read ({type(error).__name__})")
        sys.exit(1)


def secrets_in(paths: list[str]) -> set[str]:
    """String values under a key naming a key, token or secret (min. 12 chars)."""
    found: set[str] = set()

    def walk(value) -> None:
        if isinstance(value, dict):
            for name, item in value.items():
                lowered = name.lower()
                if isinstance(item, str) and len(item) >= 12 and any(
                    word in lowered for word in ("key", "token", "secret", "credential")
                ) and not item.startswith(("/", "C:", "c:")) and not item.endswith((".crt", ".key", ".pem")):
                    found.add(item)
                else:
                    walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    for path in paths:
        walk(load(path))  # an unreadable or broken file is an error, not "no secrets"
    return found


def cmd_request(args) -> None:
    listen, ca = proxy(args.config)
    tag = f"field-{args.label}-{uuid.uuid4().hex[:6]}"
    body = b'{"model":"claude-field","max_tokens":16,"stream":true,"messages":[{"role":"user","content":"field"}]}'
    headers = {**e2e.bearer(token(args.settings)), "x-e2e-tag": tag}
    response = e2e.proxy_request(listen, ca, "POST", "/v1/messages", body, headers, 60)
    records = [r for r in gateway_requests(args.gateway_log) if r.get("tag") == tag]
    got = e2e.auth_hash_of(records[0]) if records else None
    report(
        response.status == 200 and response.completed_stream and got == e2e.key_hash(args.expect_key),
        f"{args.label}: request through the proxy reaches the Gateway with this step's key "
        f"(client {response.describe()}; gateway saw {got or 'nothing'}, expected {e2e.key_hash(args.expect_key)})",
    )


def cmd_refusals(args) -> None:
    listen, ca = proxy(args.config)
    secret = token(args.settings)
    # Control first: with the local secret the proxy and the Gateway work
    # (otherwise a refusal below proves nothing).
    control = e2e.proxy_request(listen, ca, "GET", "/v1/models", None, e2e.bearer(secret), 30)
    logged = len(gateway_requests(args.gateway_log))
    if not report(
        control.status == 200 and control.complete and logged >= 1,
        f"control: with the local secret the request succeeds and reaches the Gateway "
        f"(status {control.status}, Gateway requests {logged})",
    ):
        return
    before = logged
    body = b'{"model":"claude-field","max_tokens":8,"messages":[{"role":"user","content":"field"}]}'
    cases = [
        ("no credential", {}),
        ("a wrong local secret", e2e.bearer("aitp-local-wrong")),
        ("the local secret as x-api-key", {"x-api-key": secret}),
        ("a wrong x-api-key", {"x-api-key": "sk-field-wrong"}),
    ]
    for name, headers in cases:
        response = e2e.proxy_request(listen, ca, "POST", "/v1/messages", body, headers, 30)
        report(response.status == 401, f"a request with {name} is refused by the proxy ({response.status})")
    after = len(gateway_requests(args.gateway_log))
    report(after == before, f"none of the refused requests reached the Gateway ({before} -> {after})")
    anonymous = e2e.proxy_request(listen, ca, "GET", STATE_PATH, None, {}, 30)
    report(
        anonymous.status == 204 and not anonymous.body,
        f"the state endpoint without the token (what another local user can send) gets the 204 fallback ({anonymous.status})",
    )
    headers = {"x-local-proxy-state-token": state_token(args.config)}
    state = e2e.proxy_request(listen, ca, "GET", STATE_PATH, None, headers, 30)
    text = state.body.decode(errors="replace")
    secrets = secrets_in(args.secret_source)
    leaked = [s for s in secrets if s in text]
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    report(
        state.status == 200 and isinstance(data, dict) and "applied" in data and bool(secrets) and not leaked,
        f"the state endpoint ({state.status}, JSON={isinstance(data, dict)}) carries none of the "
        f"{len(secrets)} credentials found in the files",
    )
    if isinstance(data, dict):
        print(f"[INFO] state endpoint fields: {sorted(data)}; applied: {sorted(data.get('applied') or {})}")


def cmd_cred_files(args) -> None:
    home = Path(args.home)
    secrets = {s.encode() for s in secrets_in(args.secret_source)} | {k.encode() for k in args.key}
    for root in (".aitp", ".claude", ".codex"):
        for directory, _, names in os.walk(home / root):
            for name in names:
                path = Path(directory) / name
                if path.is_symlink() or not path.is_file():
                    continue
                try:
                    data = path.read_bytes()
                except OSError as error:
                    # Only lock files (empty, held by the running proxy on
                    # Windows) may be unreadable; anything else fails the scan.
                    if name.endswith(UNREADABLE_OK):
                        print(f"[INFO] skipped a held lock file: {path}", file=sys.stderr)
                        continue
                    report(False, f"the owner cannot read {path} ({type(error).__name__}); scan incomplete")
                    continue
                if any(s in data for s in secrets) or b"PRIVATE KEY" in data:
                    print(path)


def cmd_claude_turn(args) -> None:
    before = len(gateway_requests(args.gateway_log))
    extra = {"DISABLE_AUTOUPDATER": "1", "DISABLE_TELEMETRY": "1", "AITP_SKIP_START": "1"}
    if os.environ.get("CLAUDE_CODE_GIT_BASH_PATH"):
        extra["CLAUDE_CODE_GIT_BASH_PATH"] = os.environ["CLAUDE_CODE_GIT_BASH_PATH"]
    workdir = Path(args.profile) / "tmp"
    try:
        result = subprocess.run(
            [args.claude, "-p", "Reply with ok."],
            env=e2e.sanitized_env(Path(args.profile), **extra),
            cwd=workdir,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )
        code, out = result.returncode, (result.stdout + result.stderr).strip()
    except subprocess.TimeoutExpired:
        code, out = "timeout", ""
    seen = sorted(
        {e2e.auth_hash_of(r) for r in gateway_requests(args.gateway_log)[before:] if r["path"] == "/v1/messages"},
        key=str,
    )
    report(
        code == 0 and seen == [e2e.key_hash(args.expect_key)],
        f"{args.label}: Claude Code started again is answered through the proxy with this step's key "
        f"(exit {code}; Gateway saw {seen}, expected {e2e.key_hash(args.expect_key)})",
    )
    if code != 0:
        print(f"        claude: {out[:200]}")


def cmd_store_ids(args) -> None:
    try:
        data = load(args.store)
    except (OSError, ValueError):
        print("")
        return
    rows = data.get("providers") or []
    rows = rows.values() if isinstance(rows, dict) else rows
    # id:name for every provider; for --whole NAME also a digest of that
    # provider's whole entry (URL, auth, egress, credential, ...).
    out = []
    for p in rows:
        item = f"{p.get('id')}:{p.get('name')}"
        if p.get("name") in args.whole:
            item += ":" + e2e.sha256(json.dumps(p, sort_keys=True))[:12]
        out.append(item)
    print(" ".join(sorted(out)))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    request = sub.add_parser("request")
    request.add_argument("--config", required=True)
    request.add_argument("--settings", required=True)
    request.add_argument("--gateway-log", required=True)
    request.add_argument("--expect-key", required=True)
    request.add_argument("--label", required=True)
    request.set_defaults(run=cmd_request)
    refusals = sub.add_parser("refusals")
    refusals.add_argument("--config", required=True)
    refusals.add_argument("--settings", required=True)
    refusals.add_argument("--gateway-log", required=True)
    refusals.add_argument("--secret-source", action="append", default=[], help="JSON file whose secrets must not leak")
    refusals.set_defaults(run=cmd_refusals)
    cred = sub.add_parser("cred-files")
    cred.add_argument("--home", required=True)
    cred.add_argument("--secret-source", action="append", default=[])
    cred.add_argument("--key", action="append", default=[], help="a provider key to look for")
    cred.set_defaults(run=cmd_cred_files)
    ids = sub.add_parser("store-ids")
    ids.add_argument("--store", required=True)
    ids.add_argument("--whole", action="append", default=[], help="also digest this provider's whole entry")
    ids.set_defaults(run=cmd_store_ids)
    turn = sub.add_parser("claude-turn")
    turn.add_argument("--profile", required=True, help="workspace directory with home/ and tmp/")
    turn.add_argument("--claude", required=True)
    turn.add_argument("--gateway-log", required=True)
    turn.add_argument("--expect-key", required=True)
    turn.add_argument("--label", required=True)
    turn.set_defaults(run=cmd_claude_turn)
    args = parser.parse_args(argv)
    args.run(args)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
