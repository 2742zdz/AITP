#!/usr/bin/env python3
"""End-to-end tests of setup.sh and setup.ps1 against a fake GitHub.

A local HTTP server lays out releases like GitHub (AITP_SETUP_RELEASES_URL
points the installers at it): /releases/download/v<version>/<file> holds
aitp-manifest.json, a stub program for every platform, setup.sh and
setup.ps1, and /releases/latest/download/<file> redirects (302) to the
latest release's file. The stub answers `--version` with "aitp <version>" and
records every other invocation (arguments and the AITP_* variables the
installer sets) in AITP_STUB_LOG.

  python3 scripts/test_setup.py              # bash, and pwsh/powershell if found

setup.sh runs under SETUP_TEST_BASH (default: bash; on macOS CI /bin/bash,
bash 3.2). setup.ps1 runs under every PowerShell found (pwsh, and Windows
PowerShell on Windows), or only under SETUP_TEST_POWERSHELL when set (a path,
or "none"). On Windows the stub is a small console program compiled with
Add-Type; elsewhere it is a shell script.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import http.client
import http.server
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
WINDOWS = os.name == "nt"
VERSION = "1.2.3"
PROGRAMS = (
    "aitp-linux-x86_64",
    "aitp-linux-aarch64",
    "aitp-macos-x86_64",
    "aitp-macos-aarch64",
    "aitp-windows-x86_64.exe",
    "aitp-windows-aarch64.exe",
)
# Shell metacharacters, quotes, spaces, a backslash before a quote and
# non-ASCII: the key must reach `aitp init` unchanged and never be printed.
KEY = "sk-te st'k\"ey\\\" $(touch pwned) `id` ;&|<>*?%PATH%!é"
PADDING = 1024 * 1024 + 64
BASE_URL = "https://gateway.example.com"
# --proxy / -Proxy: credentials with characters that must be percent-encoded
# in the URL; neither form may be printed or reach a command line.
PROXY_USER = "us@r"
PROXY_PASSWORD = "pa:ss!w0rd$x"
PROXY_USERINFO = urllib.parse.quote(PROXY_USER, safe="") + ":" + urllib.parse.quote(PROXY_PASSWORD, safe="")
# A host only the test proxy knows: downloads that do not go through the
# proxy fail.
PROXIED_HOST = "releases.aitp.invalid"
# A failed `aitp migrate --stop-for-update` of the stub: its reason (standard
# error) and a further line on standard output.
STOP_REASON = "Error: STUB stop-for-update failed: something still holds 127.0.0.1:1"
STOP_NOTE = "STUB stop-for-update: a line on standard output"
# The summary after `aitp migrate` succeeded.
DONE_SERVICE = "Done: AITP is installed and its local service runs; each environment's state (and whether anything was migrated) is in the report above."

# The stub keeps which proxies run as files active-<environment> in
# AITP_STUB_STATE: `status` reports them, `stop`/`start` change them, `init`
# (claude) and `init-codex` (codex) start theirs unless AITP_SKIP_START=1.
# `--instance-dir <directory>` selects the environment named by the last
# component of <directory>. AITP_STUB_FAIL=<command> makes that command fail.
# Calls other than `status` are logged, each with a line program=<version>.
#
# `migrate` exits with AITP_STUB_MIGRATE: unset or 0 succeeds, a number is the
# exit code, "kill" kills the stub. `migrate --stop-for-update` stops the
# running proxies in name order (at most AITP_STUB_STOP_LIMIT of them),
# printing `stopped: <AITP_STUB_ROOT>/<environment>` for each, then ends as
# AITP_STUB_STOP_FOR_UPDATE says (same values); on a failure it prints its
# reason on standard error (as the real program does) and STOP_NOTE on
# standard output. `__check-replaced --installed-exe <path>` ends as
# AITP_STUB_CHECK_AFTER says when <path> is a copy of the stub itself (after
# the replacement), else as AITP_STUB_CHECK_BEFORE says. With
# AITP_STUB_STOP_TAIL=1 it also prints an unterminated `stopped:` line last.
# The single service of an installed 0.3 program is the file service-running
# in AITP_STUB_STATE: `--stop-for-update` removes it after the proxies and
# prints `stopped-service: <AITP_STUB_ROOT>`; `--environment all start`
# writes it, holding the AITP_HOME it was started with.
# `stop` stops, then ends as AITP_STUB_STOP_RESULT says (same values).
# With AITP_STUB_MIGRATE_SPAWN=<file>, `migrate` (not --stop-for-update)
# first starts a long-lived process that inherits its standard handles (as
# the service it starts may) and writes that process's pid to <file>.
STUB_SH = """#!/bin/sh
# aitp test stub {version} {variant}
if [ "$1" = --version ]; then echo "aitp {version}"; exit 0; fi
environment=claude
command="$1"
if [ "$1" = --environment ]; then environment="$2"; command="$3"; fi
if [ "$1" = --instance-dir ]; then environment="${{2##*/}}"; command="$3"; fi
if [ "$command" = init-codex ]; then environment=codex
elif [ "$command" = init-grok ] || [ "$command" = init-antigravity ]; then environment=default
fi
state="${{AITP_STUB_STATE:-}}"
if [ "$command" = status ]; then
  if [ -n "$state" ] && [ -e "$state/active-$environment" ]; then echo "service active: yes"; else echo "service active: no"; fi
  exit 0
fi
[ -z "${{AITP_STUB_ENV_LOG:-}}" ] || printf 'proxy=%s download_proxy=%s\n' "${{proxy-unset}}" "${{download_proxy-unset}}" >> "$AITP_STUB_ENV_LOG"
{{
  echo "--- call"
  echo "program={version}"
  echo "AITP_BINARY_UPDATED=${{AITP_BINARY_UPDATED-unset}}"
  echo "AITP_SKIP_START=${{AITP_SKIP_START-unset}}"
  for argument in "$@"; do printf 'arg=%s\\n' "$argument"; done
}} >> "$AITP_STUB_LOG"
[ "${{AITP_STUB_FAIL:-}}" != "$command" ] || exit 3
finish() {{
  case "${{1:-0}}" in
    0) exit 0 ;;
    kill) kill -KILL $$ ;;
    *) if [ "$2" = stop-for-update ]; then
         echo "Error: STUB $2 failed: something still holds 127.0.0.1:1" >&2
         echo "{stop_note}"
       else
         echo "STUB $2 failed: something still holds 127.0.0.1:1"
       fi
       [ "$2" != stop-for-update ] || [ -z "${{AITP_STUB_STOP_TAIL:-}}" ] || printf 'stopped: %s/codex' "$AITP_STUB_ROOT"
       exit "$1" ;;
  esac
}}
if [ "$command" = __check-replaced ]; then
  if cmp -s "$0" "$3"; then finish "${{AITP_STUB_CHECK_AFTER:-0}}" check-replaced; fi
  finish "${{AITP_STUB_CHECK_BEFORE:-0}}" check-replaced
fi
if [ "$command" = migrate ]; then
  if [ "${{2:-}}" = --stop-for-update ]; then
    limit="${{AITP_STUB_STOP_LIMIT:-99}}"
    for active in "$state"/active-*; do
      [ -e "$active" ] && [ "$limit" -gt 0 ] || continue
      rm -f "$active"
      echo "stopped: $AITP_STUB_ROOT/${{active##*/active-}}"
      limit=$((limit - 1))
    done
    if [ -e "$state/service-running" ]; then
      rm -f "$state/service-running"
      echo "stopped-service: $AITP_STUB_ROOT"
    fi
    finish "${{AITP_STUB_STOP_FOR_UPDATE:-0}}" "stop-for-update"
  fi
  if [ -n "${{AITP_STUB_MIGRATE_SPAWN:-}}" ]; then
    sleep 300 &
    echo $! > "$AITP_STUB_MIGRATE_SPAWN"
  fi
  finish "${{AITP_STUB_MIGRATE:-0}}" migrate >&2
fi
if [ -n "$state" ]; then
  case "$command" in
    stop) rm -f "$state/active-$environment"; finish "${{AITP_STUB_STOP_RESULT:-0}}" stop ;;
    start) if [ "$environment" = all ]; then printf '%s' "${{AITP_HOME-unset}}" > "$state/service-running"
           else : > "$state/active-$environment"; fi ;;
    init|init-codex|init-grok|init-antigravity) [ "${{AITP_SKIP_START:-}}" = 1 ] || : > "$state/active-$environment" ;;
  esac
fi
exit 0
"""

STUB_CS = """
using System;
using System.IO;
using System.Text;
public static class Stub {{
    public static int Main(string[] args) {{
        if (args.Length == 1 && args[0] == "--version") {{ Console.WriteLine("aitp {version}"); return 0; }}
        string environment = "claude", command = args.Length > 0 ? args[0] : "";
        if (args.Length >= 3 && args[0] == "--environment") {{ environment = args[1]; command = args[2]; }}
        if (args.Length >= 3 && args[0] == "--instance-dir") {{ environment = Path.GetFileName(args[1]); command = args[2]; }}
        if (command == "__test-sleep") {{ System.Threading.Thread.Sleep(120000); return 0; }}
        if (command == "init-codex") environment = "codex";
        else if (command == "init-grok" || command == "init-antigravity") environment = "default";
        string state = Environment.GetEnvironmentVariable("AITP_STUB_STATE") ?? "";
        string active = state.Length > 0 ? Path.Combine(state, "active-" + environment) : "";
        if (command == "status") {{
            Console.WriteLine(active.Length > 0 && File.Exists(active) ? "service active: yes" : "service active: no");
            return 0;
        }}
        var log = new StringBuilder();
        log.Append("--- call\\n");
        log.Append("program={version}\\n");
        log.Append("AITP_BINARY_UPDATED=" + (Environment.GetEnvironmentVariable("AITP_BINARY_UPDATED") ?? "unset") + "\\n");
        log.Append("AITP_SKIP_START=" + (Environment.GetEnvironmentVariable("AITP_SKIP_START") ?? "unset") + "\\n");
        foreach (var argument in args) log.Append("arg=" + argument + "\\n");
        File.AppendAllText(Environment.GetEnvironmentVariable("AITP_STUB_LOG"), log.ToString(), new UTF8Encoding(false));
        if (Environment.GetEnvironmentVariable("AITP_STUB_FAIL") == command) return 3;
        if (command == "__check-replaced") {{
            byte[] own = File.ReadAllBytes(System.Diagnostics.Process.GetCurrentProcess().MainModule.FileName);
            byte[] other = File.ReadAllBytes(args[2]);
            bool same = own.Length == other.Length;
            for (int i = 0; same && i < own.Length; i++) same = own[i] == other[i];
            string outcome = Environment.GetEnvironmentVariable(same ? "AITP_STUB_CHECK_AFTER" : "AITP_STUB_CHECK_BEFORE") ?? "0";
            if (outcome == "kill") System.Diagnostics.Process.GetCurrentProcess().Kill();
            if (outcome != "0") {{ Console.WriteLine("STUB check-replaced failed: something still holds 127.0.0.1:1"); return int.Parse(outcome); }}
            return 0;
        }}
        if (command == "migrate") {{
            string result = Environment.GetEnvironmentVariable("AITP_STUB_MIGRATE") ?? "0";
            if (args.Length > 1 && args[1] == "--stop-for-update") {{
                // UTF-8 bytes, as the real program writes them.
                var output = Console.OpenStandardOutput();
                int limit = int.Parse(Environment.GetEnvironmentVariable("AITP_STUB_STOP_LIMIT") ?? "99");
                var names = Directory.GetFiles(state, "active-*");
                Array.Sort(names, StringComparer.Ordinal);
                foreach (var name in names) {{
                    if (limit-- <= 0) break;
                    File.Delete(name);
                    string line = "stopped: " + Path.Combine(Environment.GetEnvironmentVariable("AITP_STUB_ROOT"), Path.GetFileName(name).Substring(7)) + "\\n";
                    byte[] bytes = new UTF8Encoding(false).GetBytes(line);
                    output.Write(bytes, 0, bytes.Length);
                }}
                string service = Path.Combine(state, "service-running");
                if (File.Exists(service)) {{
                    File.Delete(service);
                    byte[] bytes = new UTF8Encoding(false).GetBytes("stopped-service: " + Environment.GetEnvironmentVariable("AITP_STUB_ROOT") + "\\n");
                    output.Write(bytes, 0, bytes.Length);
                }}
                output.Flush();
                result = Environment.GetEnvironmentVariable("AITP_STUB_STOP_FOR_UPDATE") ?? "0";
                if (result == "kill") System.Diagnostics.Process.GetCurrentProcess().Kill();
                if (result != "0") {{
                    Console.Error.WriteLine("Error: STUB stop-for-update failed: something still holds 127.0.0.1:1");
                    Console.WriteLine("{stop_note}");
                    Console.Out.Flush();
                    if (Environment.GetEnvironmentVariable("AITP_STUB_STOP_TAIL") == "1") {{
                        byte[] tail = new UTF8Encoding(false).GetBytes("stopped: " + Path.Combine(Environment.GetEnvironmentVariable("AITP_STUB_ROOT"), "codex"));
                        output.Write(tail, 0, tail.Length);
                        output.Flush();
                    }}
                    return int.Parse(result);
                }}
                return 0;
            }}
            string spawn = Environment.GetEnvironmentVariable("AITP_STUB_MIGRATE_SPAWN");
            if (!string.IsNullOrEmpty(spawn)) {{
                // No redirection: it inherits this program's handles.
                var info = new System.Diagnostics.ProcessStartInfo(System.Diagnostics.Process.GetCurrentProcess().MainModule.FileName, "__test-sleep");
                info.UseShellExecute = false;
                File.WriteAllText(spawn, System.Diagnostics.Process.Start(info).Id.ToString());
            }}
            if (result == "kill") System.Diagnostics.Process.GetCurrentProcess().Kill();
            if (result != "0") {{ Console.Error.WriteLine("STUB migrate failed: something still holds 127.0.0.1:1"); return int.Parse(result); }}
            return 0;
        }}
        if (active.Length > 0) {{
            if (command == "stop") {{
                File.Delete(active); Console.WriteLine("STUB proxy stopped " + environment);
                string stopResult = Environment.GetEnvironmentVariable("AITP_STUB_STOP_RESULT") ?? "0";
                if (stopResult == "kill") System.Diagnostics.Process.GetCurrentProcess().Kill();
                if (stopResult != "0") return int.Parse(stopResult);
            }}
            else if (command == "start" && environment == "all") File.WriteAllText(Path.Combine(state, "service-running"), Environment.GetEnvironmentVariable("AITP_HOME") ?? "unset");
            else if (command == "start") File.WriteAllText(active, "");
            else if ((command == "init" || command == "init-codex" || command == "init-grok" || command == "init-antigravity") && Environment.GetEnvironmentVariable("AITP_SKIP_START") != "1") File.WriteAllText(active, "");
        }}
        return 0; // {variant}
    }}
}}
"""


def process_alive(pid: int) -> bool:
    if WINDOWS:
        listed = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True)
        return str(pid) in listed.stdout
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:
        # A zombie (killed, not yet reaped by whoever adopted it) has ended.
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return True


def kill_pid(pid: int) -> None:
    """Kills `pid` and waits (bounded) until it is gone."""
    if WINDOWS:
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
    else:
        try:
            os.kill(pid, 9)
        except OSError:
            pass
    deadline = time.monotonic() + 10
    while process_alive(pid) and time.monotonic() < deadline:
        time.sleep(0.1)


def stub(directory: Path, version: str, variant: str = "") -> bytes:
    """A stub program of at least 1 MiB reporting `version`."""
    if WINDOWS:
        source = directory / f"stub-{version}{variant}.cs"
        output = directory / f"stub-{version}{variant}.exe"
        source.write_text(STUB_CS.format(version=version, variant=variant, stop_note=STOP_NOTE), encoding="utf-8")
        subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "Add-Type -OutputType ConsoleApplication -OutputAssembly $env:STUB_OUTPUT "
             "-TypeDefinition ([IO.File]::ReadAllText($env:STUB_SOURCE))"],
            env=dict(os.environ, STUB_SOURCE=str(source), STUB_OUTPUT=str(output)), check=True,
        )
        data = output.read_bytes()
        return data + b"\0" * max(0, PADDING - len(data))
    text = STUB_SH.format(version=version, variant=variant, stop_note=STOP_NOTE)
    return text.encode() + b"# " + b"x" * PADDING + b"\n"


def canonical(assets: dict, version: str = VERSION, **override) -> bytes:
    manifest = {"assets": assets, "distribution": "aitp", "manifest_schema": 1, "version": version}
    manifest.update(override)
    return (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()


def entry(data: bytes) -> dict:
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


class Mirror:
    """Releases laid out like GitHub's on a local HTTP server; records
    requests. `latest` is the tag that /releases/latest/download/ redirects to."""

    def __init__(self, root: Path):
        self.root = root
        self.latest = f"v{VERSION}"
        # When set, `latest` becomes this tag once a manifest was served.
        self.move_to: str | None = None
        self.requests: list[str] = []
        mirror = self

        class Handler(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                mirror.requests.append(self.path)
                prefix = "/releases/latest/download/"
                if self.path.startswith(prefix):
                    self.send_response(302)
                    self.send_header("Location", f"/releases/download/{mirror.latest}/{self.path[len(prefix):]}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                super().do_GET()
                if mirror.move_to and self.path.endswith("/aitp-manifest.json"):
                    mirror.latest = mirror.move_to

        handler = functools.partial(Handler, directory=str(root))
        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass  # a client that stops reading (curl --max-filesize)

        self.server = Server(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.releases = f"{self.url}/releases"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def directory(self, tag: str | None = None) -> Path:
        return self.root / "releases" / "download" / (tag or self.latest)

    def publish(self, files: dict[str, bytes], manifest: bytes | None = None, tag: str | None = None):
        directory = self.directory(tag)
        directory.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            (directory / name).write_bytes(data)
        if manifest is None:
            manifest = canonical({name: entry(data) for name, data in files.items()})
        (directory / "aitp-manifest.json").write_bytes(manifest)
        for name in ("setup.sh", "setup.ps1"):
            shutil.copyfile(HERE / name, directory / name)


class ForwardProxy:
    """A plain HTTP forward proxy (absolute-form requests) that sends every
    request to the mirror, whatever host it names, and answers 407 until the
    client sends the expected Basic credentials. Records host + path of
    each request it forwarded and how many it refused."""

    def __init__(self, mirror_port: int, user: str, password: str):
        self.forwarded: list[str] = []
        self.refused = 0
        expected = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        proxy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.headers.get("Proxy-Authorization") != expected:
                    proxy.refused += 1
                    self.send_response(407)
                    self.send_header("Proxy-Authenticate", 'Basic realm="test"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                target = urllib.parse.urlsplit(self.path)
                if target.scheme != "http":
                    self.send_error(400)
                    return
                path = target.path + (f"?{target.query}" if target.query else "")
                proxy.forwarded.append(target.netloc + target.path)
                connection = http.client.HTTPConnection("127.0.0.1", mirror_port, timeout=30)
                try:
                    connection.request("GET", path, headers={"Host": target.netloc})
                    response = connection.getresponse()
                    body = response.read()
                finally:
                    connection.close()
                self.send_response(response.status)
                for name, value in response.getheaders():
                    if name.lower() not in ("connection", "content-length", "transfer-encoding", "keep-alive"):
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass

        self.server = Server(("127.0.0.1", 0), Handler)
        self.url = f"http://{PROXY_USERINFO}@127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class SetupTests:
    """Shared cases; subclasses run one installer."""

    asset: str
    program: str

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        # The long form (Windows runners' TEMP has 8.3 short names; process
        # paths are reported long).
        self.top = Path(os.path.realpath(self.temporary.name))
        self.home = self.top / "home"
        self.home.mkdir()
        self.install = self.top / "install dir"
        self.log = self.top / "stub.log"
        self.state = self.top / "state"
        self.state.mkdir()
        # Where the stub's `stopped:` lines say the environments are (a space
        # and non-ASCII: the directory must reach `--instance-dir` intact).
        self.stub_root = self.top / "aitp r\u00f6ot"
        self.mirror = Mirror(self.top / "mirror")
        self.current = stub(self.top, VERSION)
        self.files = {name: self.current for name in PROGRAMS}
        self.mirror.publish(self.files)

    def tearDown(self):
        self.mirror.close()
        self.temporary.cleanup()

    # -- helpers --

    def environment(self) -> dict:
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith("AITP_") and key.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
        environment.update(HOME=str(self.home), AITP_STUB_LOG=str(self.log), AITP_STUB_STATE=str(self.state),
                           AITP_STUB_ROOT=str(self.stub_root), NO_PROXY="*", no_proxy="*",
                           AITP_SETUP_RELEASES_URL=self.mirror.releases)
        return environment

    def calls(self, program: bool = False) -> list[list[str]]:
        """The logged calls; with `program`, each starts with the line
        program=<version> of the stub that was called."""
        if not self.log.exists():
            return []
        calls = []
        for line in self.log.read_text(encoding="utf-8").splitlines():
            if line == "--- call":
                calls.append([])
            elif program or not line.startswith("program="):
                calls[-1].append(line)
        return calls

    def actions(self, program: bool = False) -> list[str]:
        """The arguments of every call, joined by spaces; with `program`,
        prefixed by "<version>: "."""
        actions = []
        for call in self.calls(program=True):
            text = " ".join(line[4:] for line in call if line.startswith("arg="))
            if program:
                text = call[0][len("program="):] + ": " + text
            actions.append(text)
        return actions

    def installed(self) -> Path:
        return self.install / self.program

    def leftovers(self) -> list[str]:
        if not self.install.exists():
            return []
        return sorted(path.name for path in self.install.iterdir() if path.name.startswith(".aitp."))

    def assert_ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(KEY, result.stdout + result.stderr)

    def assert_no_proxy_secret(self, text: str):
        for secret in (PROXY_PASSWORD, PROXY_USERINFO, urllib.parse.quote(PROXY_PASSWORD, safe="")):
            self.assertNotIn(secret, text)

    def proxied(self, password: str = PROXY_PASSWORD):
        """A proxy for the test and the environment for a release on a host
        only that proxy reaches."""
        proxy = ForwardProxy(self.mirror.port, PROXY_USER, password)
        self.addCleanup(proxy.close)
        environment = self.environment()
        environment.update(AITP_SETUP_RELEASES_URL=f"http://{PROXIED_HOST}:{self.mirror.port}/releases",
                           AITP_SETUP_ALLOW_HTTP="1")
        return proxy, environment

    def assert_failed(self, result, message: str):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(message, result.stdout + result.stderr)
        self.assertNotIn(KEY, result.stdout + result.stderr)
        self.assertFalse(self.installed().exists(), "nothing may be installed")
        self.assertEqual(self.leftovers(), [])
        self.assertEqual(self.calls(), [])

    def init_call(self, updated: str, skip: str, base: str | None = None, brief: bool = True) -> list[str]:
        return [f"AITP_BINARY_UPDATED={updated}", f"AITP_SKIP_START={skip}",
                "arg=init", "arg=--base-url", f"arg={base or BASE_URL}", "arg=--api-key", f"arg={KEY}"] + \
            ["arg=--brief"] * brief

    # `aitp migrate`, run by the installed program after init (no AITP_*
    # variable of its own).
    MIGRATE_CALL = ["AITP_BINARY_UPDATED=unset", "AITP_SKIP_START=unset", "arg=migrate"]

    # -- cases --

    def test_happy_path_then_up_to_date(self):
        self.assert_ok(self.run_setup())
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertEqual(self.calls(), [self.init_call("1", ""), self.MIGRATE_CALL])
        # The manifest of the latest release, the program of that version.
        self.assertEqual(self.mirror.requests, [
            "/releases/latest/download/aitp-manifest.json",
            f"/releases/download/v{VERSION}/aitp-manifest.json",
            f"/releases/download/v{VERSION}/{self.asset}",
        ])
        self.assertEqual(self.leftovers(), [])
        # Again: the same program is not downloaded again.
        self.mirror.requests.clear()
        result = self.run_setup()
        self.assert_ok(result)
        # Up to date: nothing to install, only the summary.
        self.assertNotIn("Installing AITP", result.stderr)
        self.assertIn(DONE_SERVICE, result.stderr)
        self.assertEqual(self.mirror.requests, ["/releases/latest/download/aitp-manifest.json",
                                                f"/releases/download/v{VERSION}/aitp-manifest.json"])
        self.assertEqual(self.calls()[-2:], [self.init_call("0", ""), self.MIGRATE_CALL])

    def test_the_default_output_is_a_short_summary(self):
        result = self.run_setup()
        self.assert_ok(result)
        lines = [line for line in result.stderr.splitlines() if line]
        self.assertEqual(lines[0], f"Installing AITP {VERSION} ...")
        self.assertIn(DONE_SERVICE, lines)
        self.assertIn("Next: run claude", lines)
        self.assertTrue(any(line.startswith("Manage providers: ") and line.endswith("aitp ui") for line in lines),
                        lines)
        self.assertTrue(any(line.startswith("Check: ") and "doctor" in line and "uninstall" in line for line in lines),
                        lines)
        for step in ("release manifest", "latest release", "downloading", "configuring Claude Code", "installed aitp"):
            self.assertNotIn(step, result.stderr)
        self.assertLessEqual(len(lines), 8, lines)

    def test_skip_start_from_the_environment_is_reported(self):
        environment = self.environment()
        environment["AITP_SKIP_START"] = "1"
        result = self.run_setup(environment=environment)
        self.assert_ok(result)
        self.assertIn("setup did not start it", result.stderr)
        self.assertNotIn("Next: run claude\n", result.stderr)

    def test_verbose_shows_every_step_and_the_full_init_output(self):
        result = self.run_setup(verbose=True)
        self.assert_ok(result)
        for step in ("release manifest", "latest release", "downloading", "configuring Claude Code",
                     f"installed aitp {VERSION}", "aitp migrate", DONE_SERVICE):
            self.assertIn(step, result.stderr)
        self.assertNotIn(f"Installing AITP {VERSION} ...", result.stderr)
        self.assertEqual(self.calls(), [self.init_call("1", "", brief=False), self.MIGRATE_CALL])

    def test_one_line_contract(self):
        result = self.run_contract()
        self.assert_ok(result)
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertEqual(self.calls(), [self.init_call("1", ""), self.MIGRATE_CALL])

    def test_no_start_and_codex(self):
        result = self.run_setup(no_start=True, codex=True)
        self.assert_ok(result)
        codex = [f"AITP_BINARY_UPDATED=0", "AITP_SKIP_START=1", "arg=init-codex", "arg=--base-url",
                 f"arg={BASE_URL}", "arg=--api-key", f"arg={KEY}", "arg=--brief"]
        self.assertEqual(self.calls(), [self.init_call("1", "1"), codex])
        self.assertRegex(result.stdout + result.stderr, r"Next: .*aitp(\.exe)? start, then run claude\n")

    def test_no_start_names_the_claude_environment(self):
        # A bare `start` would also refresh a separately selected Codex proxy.
        result = self.run_setup(no_start=True)
        self.assert_ok(result)
        self.assertRegex(result.stdout + result.stderr,
                         r"Next: .*aitp(\.exe)? --environment claude start, then run claude\n")

    def test_install_only(self):
        result = self.run_setup(base=None, key=None, install_only=True,
                                download_base=f"{self.mirror.releases}/download/v{VERSION}/")
        self.assert_ok(result)
        self.assertEqual(self.mirror.requests, [f"/releases/download/v{VERSION}/aitp-manifest.json",
                                                f"/releases/download/v{VERSION}/{self.asset}"])
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertEqual(self.calls(), [])

    def test_the_base_url_goes_to_init_as_given(self):
        # Any form (`aitp init` normalizes it); the download does not use it.
        for base in ("https://gateway.example.com/v1/", "http://10.0.0.5:8080"):
            self.assert_ok(self.run_setup(base=base))
            self.assertEqual(self.calls()[-2][2:], self.init_call("1", "", base)[2:])

    def test_the_program_comes_from_the_manifests_release(self):
        # The latest release moved on after its manifest was read: the
        # program still comes from the release the manifest names.
        newer = stub(self.top, "1.2.4", "newer")
        self.mirror.publish({name: newer for name in PROGRAMS},
                            canonical({name: entry(newer) for name in PROGRAMS}, version="1.2.4"), tag="v1.2.4")
        self.mirror.move_to = "v1.2.4"
        self.assert_ok(self.run_setup())
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertIn(f"/releases/download/v{VERSION}/{self.asset}", self.mirror.requests)
        self.assertFalse(any("latest/download/aitp-" in path and "manifest" not in path
                             for path in self.mirror.requests))

    def test_github_source(self):
        environment = self.environment()
        # No network in the test: the download fails, after naming the source.
        environment.update(https_proxy="http://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9", NO_PROXY="", no_proxy="")
        del environment["AITP_SETUP_RELEASES_URL"]
        result = self.run_setup(environment=environment)
        self.assert_failed(result, "https://github.com/2742zdz/AITP/releases/latest/download/aitp-manifest.json")
        self.assertEqual(self.mirror.requests, [])

    def test_wrong_sha256(self):
        bad = dict(entry(self.current), sha256="0" * 64)
        self.mirror.publish(self.files, canonical({name: bad for name in PROGRAMS}))
        self.assert_failed(self.run_setup(), "SHA-256")

    def test_wrong_size(self):
        for size in (len(self.current) - 1, len(self.current) + 1):
            bad = dict(entry(self.current), size=size)
            self.mirror.publish(self.files, canonical({name: bad for name in PROGRAMS}))
            self.assert_failed(self.run_setup(), self.asset)

    def test_missing_platform_asset(self):
        others = {name: entry(self.current) for name in PROGRAMS if name != self.asset}
        self.mirror.publish(self.files, canonical(others))
        self.assert_failed(self.run_setup(), f"lists {self.asset} 0 times")

    def test_malformed_manifests(self):
        good = {name: entry(self.current) for name in PROGRAMS}
        small = {name: dict(entry(self.current), size=1000) for name in PROGRAMS}
        for manifest in [
            canonical(good, distribution="other"),
            canonical(good, manifest_schema=2),
            canonical(good, channel="beta"),
            canonical(good, version="v1.2.3"),
            canonical(good)[:-1],
            canonical(good).replace(b"\n", b"\r\n"),
            json.dumps({"manifest_schema": 1, "distribution": "aitp", "version": VERSION, "assets": good}).encode() + b"\n",
            canonical(good).replace(b'"assets":{', b'"assets":{"' + self.asset.encode() + b'":' + json.dumps(entry(b"x")).replace(" ", "").encode() + b","),
        ]:
            self.mirror.publish(self.files, manifest)
            result = self.run_setup()
            self.assert_failed(result, "")
            self.assertRegex(result.stdout + result.stderr, r"(?i)the manifest")
        self.mirror.publish(self.files, canonical(small))
        self.assert_failed(self.run_setup(), "not between")
        # Another asset listed twice (the program's own asset only once).
        installer = json.dumps(entry(b"x")).replace(" ", "").encode()
        twice = canonical(good).replace(b'"assets":{', b'"assets":{"setup.sh":' + installer + b',"setup.sh":' + installer + b",")
        self.mirror.publish(self.files, twice)
        self.assert_failed(self.run_setup(), "twice")

    def test_the_previous_program_link_is_replaced_not_followed(self):
        old = stub(self.top, "1.2.2", "old")
        self.install.mkdir()
        self.installed().write_bytes(old)
        self.installed().chmod(0o755)
        outside = self.top / "outside"
        outside.write_bytes(b"keep me")
        try:
            (self.install / self.previous).symlink_to(outside)
        except OSError as error:
            self.skipTest(f"cannot create a symbolic link here: {error}")
        self.assert_ok(self.run_setup())
        self.assertEqual(outside.read_bytes(), b"keep me")
        self.assertFalse((self.install / self.previous).is_symlink())
        self.assertEqual((self.install / self.previous).read_bytes(), old)
        self.assertEqual(self.installed().read_bytes(), self.current)

    def test_a_broken_program_is_replaced(self):
        self.install.mkdir()
        self.installed().write_bytes(b"\0" * 4096)
        self.installed().chmod(0o755)
        self.assert_ok(self.run_setup())
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertEqual(self.calls()[-2:], [self.init_call("1", ""), self.MIGRATE_CALL])

    def test_an_older_program_is_replaced_and_kept_as_previous(self):
        old = stub(self.top, "1.2.2", "old")
        self.install.mkdir()
        self.installed().write_bytes(old)
        self.installed().chmod(0o755)
        result = self.run_setup(verbose=True)
        self.assert_ok(result)
        self.assertIn("from aitp 1.2.2 to 1.2.3", result.stderr)
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertEqual((self.install / self.previous).read_bytes(), old)
        self.assertEqual(self.calls()[-2:], [self.init_call("1", "", brief=False), self.MIGRATE_CALL])
        self.assertEqual(self.leftovers(), [])

    def test_a_newer_program_is_kept(self):
        newer = stub(self.top, "1.3.0", "new")
        self.install.mkdir()
        self.installed().write_bytes(newer)
        self.installed().chmod(0o755)
        result = self.run_setup(verbose=True)
        self.assert_ok(result)
        self.assertIn("newer than 1.2.3; keeping it", result.stderr)
        self.assertEqual(self.installed().read_bytes(), newer)
        self.assertNotIn(f"/aitp/{self.asset}", self.mirror.requests)
        self.assertEqual(self.calls(), [self.init_call("0", "", brief=False), self.MIGRATE_CALL])

    def test_plain_http_elsewhere_is_refused(self):
        environment = self.environment()
        environment["AITP_SETUP_RELEASES_URL"] = "http://releases.invalid/releases"
        self.assert_failed(self.run_setup(environment=environment), "plain http")

    def test_a_program_reporting_another_version_is_refused(self):
        other = stub(self.top, "9.9.9", "other")
        self.mirror.publish({name: other for name in PROGRAMS},
                            canonical({name: entry(other) for name in PROGRAMS}))
        self.assert_failed(self.run_setup(), "does not report version")

    def test_the_proxy_is_used_for_the_download_only(self):
        proxy, environment = self.proxied()
        result = self.run_setup(environment=environment, proxy=proxy.url)
        self.assert_ok(result)
        self.assert_no_proxy_secret(result.stdout + result.stderr)
        self.assertEqual(self.installed().read_bytes(), self.current)
        host = f"{PROXIED_HOST}:{self.mirror.port}"
        self.assertEqual(proxy.forwarded, [
            f"{host}/releases/latest/download/aitp-manifest.json",
            f"{host}/releases/download/v{VERSION}/aitp-manifest.json",
            f"{host}/releases/download/v{VERSION}/{self.asset}",
        ])
        # `aitp init` gets exactly what it got without a proxy.
        self.assertEqual(self.calls(), [self.init_call("1", ""), self.MIGRATE_CALL])
        lines = [line for line in result.stderr.splitlines() if line]
        self.assertRegex(lines[-1], r"^Proxy: -?-[Pp]roxy was used for the download only; .*"
                                    r"upstream-proxy http://host:port")

    def test_without_the_proxy_the_proxied_host_is_not_reached(self):
        # Control for the case above: the release host exists only behind
        # the proxy.
        proxy, environment = self.proxied()
        result = self.run_setup(environment=environment)
        self.assert_failed(result, "ownload failed")
        self.assertEqual(proxy.forwarded, [])

    def test_a_wrong_proxy_password_fails_without_showing_it(self):
        proxy, environment = self.proxied(password="something else")
        result = self.run_setup(environment=environment, proxy=proxy.url)
        self.assert_failed(result, "ownload failed")
        self.assert_no_proxy_secret(result.stdout + result.stderr)
        self.assertGreater(proxy.refused, 0)
        self.assertEqual(proxy.forwarded, [])

    def test_an_invalid_proxy_is_refused_without_showing_it(self):
        for value in (f"socks5://{PROXY_USERINFO}@127.0.0.1:1080", f"http://{PROXY_USERINFO}@127.0.0.1",
                      f"https://{PROXY_USERINFO}@127.0.0.1:8443", f"http://{PROXY_USERINFO}@127.0.0.1:70000",
                      f"http://{PROXY_USER}:{PROXY_PASSWORD}@127.0.0.1:8080", ""):
            result = self.run_setup(proxy=value)
            self.assert_failed(result, "roxy")
            self.assert_no_proxy_secret(result.stdout + result.stderr)
            self.assertEqual(self.mirror.requests, [])

    # -- `aitp migrate` (single-service design rev 6.1, section 4) --

    def without_start_modes(self):
        """(label, run_setup arguments) of every run that must not migrate."""
        skip = self.environment()
        skip["AITP_SKIP_START"] = "1"
        return [("--no-start", {"no_start": True}),
                ("AITP_SKIP_START=1", {"environment": skip}),
                ("--install-only", {"base": None, "key": None, "install_only": True})]

    def test_a_failed_migrate_fails_the_setup(self):
        # Exit 1, an exit code migrate does not define, and a killed migrate.
        for outcome in ("1", "2", "kill"):
            with self.subTest(outcome=outcome):
                environment = self.environment()
                environment["AITP_STUB_MIGRATE"] = outcome
                result = self.run_setup(environment=environment)
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertNotIn(KEY, output)
                self.assertIn("aitp migrate failed (exit ", output)
                self.assertIn("setup is NOT complete", output)
                self.assertRegex(output, r"error:   .*aitp(\.exe)? migrate")
                if outcome != "kill":
                    # Its own reason stays visible.
                    self.assertIn("STUB migrate failed: something still holds 127.0.0.1:1", output)
                self.assertNotIn("Done:", output)
                self.assertNotIn("Next: run claude", output)
                # After init, by the installed program; nothing after it.
                self.assertEqual(self.calls()[-2:], [self.init_call("1", ""), self.MIGRATE_CALL])
                self.log.unlink()
                self.installed().unlink()

    def test_without_start_nothing_is_migrated(self):
        for label, arguments in self.without_start_modes():
            with self.subTest(mode=label):
                if self.log.exists():
                    self.log.unlink()
                if self.install.exists():
                    shutil.rmtree(self.install)
                if label == "--install-only":
                    arguments = dict(arguments, download_base=f"{self.mirror.releases}/download/v{VERSION}/")
                result = self.run_setup(**arguments)
                self.assert_ok(result)
                self.assertFalse(any("migrate" in action for action in self.actions()), self.actions())
                self.assertRegex(result.stderr, r"(?m)^Next: .*aitp(\.exe)? migrate$")
                self.assertNotIn(DONE_SERVICE, result.stderr)


class BashSetupTests(SetupTests, unittest.TestCase):
    program = "aitp"
    previous = "aitp-previous"

    @classmethod
    def setUpClass(cls):
        if WINDOWS:
            raise unittest.SkipTest("setup.sh is for Linux and macOS")
        cls.bash = os.environ.get("SETUP_TEST_BASH", "bash")
        system = {"Linux": "linux", "Darwin": "macos"}[platform.system()]
        machine = platform.machine().lower()
        architecture = "aarch64" if machine in ("arm64", "aarch64") else "x86_64"
        if system == "macos" and subprocess.run(["sysctl", "-n", "hw.optional.arm64"], capture_output=True,
                                                text=True).stdout.strip() == "1":
            architecture = "aarch64"
        cls.asset = f"aitp-{system}-{architecture}"

    def run_setup(self, base=BASE_URL, key=KEY, download_base=None, no_start=False,
                  codex=False, codex_only=False, grok_only=False, grok_replace=False,
                  install_only=False, environment=None, verbose=False, proxy=None,
                  antigravity=False, antigravity_only=False, antigravity_key=None,
                  antigravity_replace=False):
        arguments = [self.bash, str(HERE / "setup.sh"), "--install-dir", str(self.install)]
        if base is not None:
            arguments += ["--base-url", base]
        if key is not None:
            arguments += ["--api-key", key]
        if download_base:
            arguments += ["--download-base", download_base]
        if proxy is not None:
            arguments += ["--proxy", proxy]
        if antigravity_key is not None:
            arguments += ["--antigravity-api-key", antigravity_key]
        arguments += ["--no-start"] * no_start + ["--codex"] * codex + ["--install-only"] * install_only
        arguments += ["--codex-only"] * codex_only + ["--grok-only"] * grok_only + ["--grok-replace"] * grok_replace
        arguments += ["--antigravity"] * antigravity + ["--antigravity-only"] * antigravity_only
        arguments += ["--antigravity-replace"] * antigravity_replace
        arguments += ["--verbose"] * verbose
        return subprocess.run(arguments, env=environment or self.environment(), capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=120)

    def test_codex_and_grok_only_validation_matrix_rejects_before_download(self):
        cases = [
            dict(codex_only=True, install_only=True),
            dict(codex_only=True, codex=True),
            dict(codex_only=True, antigravity=True, antigravity_key="sk-agy"),
            dict(codex_only=True, antigravity_only=True, antigravity_key="sk-agy"),
            dict(codex_only=True, grok_only=True),
            dict(codex_only=True, antigravity_key="sk-agy"),
            dict(codex_only=True, antigravity_replace=True),
            dict(codex_only=True, grok_replace=True),
            dict(grok_only=True, install_only=True),
            dict(grok_only=True, codex=True),
            dict(grok_only=True, antigravity=True, antigravity_key="sk-agy"),
            dict(grok_only=True, antigravity_only=True, antigravity_key="sk-agy"),
            dict(grok_only=True, antigravity_key="sk-agy"),
            dict(grok_only=True, antigravity_replace=True),
            dict(grok_replace=True),
            dict(grok_replace=True, install_only=True),
            dict(grok_replace=True, codex=True),
            dict(grok_replace=True, antigravity_only=True, antigravity_key="sk-agy"),
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                before = len(self.mirror.requests)
                result = self.run_setup(**kwargs)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(len(self.mirror.requests), before)
                self.assertFalse(self.installed().exists(), "nothing may be installed")
                self.assertEqual(self.calls(), [])

    def test_codex_only_setup(self):
        result = self.run_setup(codex_only=True)
        self.assert_ok(result)
        codex_call = ["AITP_BINARY_UPDATED=1", "AITP_SKIP_START=", "arg=init-codex",
                      "arg=--base-url", f"arg={BASE_URL}", "arg=--api-key", f"arg={KEY}", "arg=--brief"]
        self.assertEqual(self.calls(), [codex_call, self.MIGRATE_CALL])
        self.assertIn(DONE_SERVICE, result.stderr)
        self.assertRegex(result.stderr, r"(?m)^Next: run codex \(or .*aitp codex\)$")
        self.assertNotIn("run claude", result.stderr)
        self.assertNotIn("run grok", result.stderr)
        self.assertNotIn("run agy", result.stderr)
        # Re-run up-to-date with --verbose: no --brief, AITP_BINARY_UPDATED=0.
        self.log.unlink()
        result_verbose = self.run_setup(codex_only=True, verbose=True)
        self.assert_ok(result_verbose)
        codex_verbose = ["AITP_BINARY_UPDATED=0", "AITP_SKIP_START=", "arg=init-codex",
                         "arg=--base-url", f"arg={BASE_URL}", "arg=--api-key", f"arg={KEY}"]
        self.assertEqual(self.calls(), [codex_verbose, self.MIGRATE_CALL])
        self.assertIn("configuring Codex (aitp init-codex)", result_verbose.stderr)

    def test_codex_only_no_start_and_skip_start(self):
        skip_env = self.environment()
        skip_env["AITP_SKIP_START"] = "1"
        for label, kwargs in (("--no-start", dict(no_start=True)),
                              ("AITP_SKIP_START=1", dict(environment=skip_env))):
            with self.subTest(mode=label):
                if self.log.exists():
                    self.log.unlink()
                if self.install.exists():
                    shutil.rmtree(self.install)
                result = self.run_setup(codex_only=True, **kwargs)
                self.assert_ok(result)
                codex_call = ["AITP_BINARY_UPDATED=1", "AITP_SKIP_START=1", "arg=init-codex",
                              "arg=--base-url", f"arg={BASE_URL}", "arg=--api-key", f"arg={KEY}", "arg=--brief"]
                self.assertEqual(self.calls(), [codex_call])
                self.assertIn("Done: Codex is set up for the AITP local proxy; setup did not start it.", result.stderr)
                self.assertRegex(result.stderr, r"(?m)^Next: .*aitp migrate$")
                self.assertRegex(result.stderr, r"(?m)^Next: .*aitp --environment codex start, then run .*aitp codex$")
                self.assertNotIn("run claude", result.stderr)

    def test_codex_only_proxy_hint(self):
        proxy, environment = self.proxied()
        result = self.run_setup(codex_only=True, environment=environment, proxy=proxy.url)
        self.assert_ok(result)
        self.assert_no_proxy_secret(result.stdout + result.stderr)
        self.assertIn("--environment codex upstream-proxy http://host:port", result.stderr)

    def test_grok_only_setup(self):
        result = self.run_setup(grok_only=True)
        self.assert_ok(result)
        grok_call = ["AITP_BINARY_UPDATED=1", "AITP_SKIP_START=", "arg=init-grok",
                     "arg=--base-url", f"arg={BASE_URL}", "arg=--api-key", f"arg={KEY}", "arg=--brief"]
        self.assertEqual(self.calls(), [grok_call, self.MIGRATE_CALL])
        self.assertIn(DONE_SERVICE, result.stderr)
        self.assertRegex(result.stderr, r"(?m)^Next: run grok \(new terminals\) or .*aitp grok$")
        self.assertNotIn("run claude", result.stderr)
        self.assertNotIn("run codex", result.stderr)
        self.assertNotIn("run agy", result.stderr)
        # Re-run up-to-date with --grok-replace and --verbose.
        self.log.unlink()
        result_replace = self.run_setup(grok_only=True, grok_replace=True, verbose=True)
        self.assert_ok(result_replace)
        grok_replace_call = ["AITP_BINARY_UPDATED=0", "AITP_SKIP_START=", "arg=init-grok",
                             "arg=--base-url", f"arg={BASE_URL}", "arg=--api-key", f"arg={KEY}", "arg=--replace"]
        self.assertEqual(self.calls(), [grok_replace_call, self.MIGRATE_CALL])
        self.assertIn("configuring Grok (aitp init-grok)", result_replace.stderr)

    def test_grok_only_no_start_and_skip_start(self):
        skip_env = self.environment()
        skip_env["AITP_SKIP_START"] = "1"
        for label, kwargs in (("--no-start", dict(no_start=True, grok_replace=True)),
                              ("AITP_SKIP_START=1", dict(environment=skip_env, grok_replace=False))):
            with self.subTest(mode=label):
                if self.log.exists():
                    self.log.unlink()
                if self.install.exists():
                    shutil.rmtree(self.install)
                result = self.run_setup(grok_only=True, **kwargs)
                self.assert_ok(result)
                expected = ["AITP_BINARY_UPDATED=1", "AITP_SKIP_START=1", "arg=init-grok",
                            "arg=--base-url", f"arg={BASE_URL}", "arg=--api-key", f"arg={KEY}"]
                if kwargs.get("grok_replace"):
                    expected.append("arg=--replace")
                expected.append("arg=--brief")
                self.assertEqual(self.calls(), [expected])
                self.assertIn("Done: Grok is set up for the AITP local proxy; setup did not start it.", result.stderr)
                self.assertRegex(result.stderr, r"(?m)^Next: .*aitp migrate$")
                self.assertRegex(result.stderr,
                                 r"(?m)^Next: .*aitp --environment default start, then run grok \(new terminals\) or .*aitp grok$")
                self.assertNotIn("run claude", result.stderr)

    def test_grok_only_proxy_hint(self):
        proxy, environment = self.proxied()
        result = self.run_setup(grok_only=True, environment=environment, proxy=proxy.url)
        self.assert_ok(result)
        self.assert_no_proxy_secret(result.stdout + result.stderr)
        self.assertIn("--environment default upstream-proxy http://host:port", result.stderr)

    def test_antigravity_combined_proxy_hint_keeps_explicit_scopes(self):
        proxy, environment = self.proxied()
        agy_key = "TEST_ONLY_AGY_PROXY_HINT_KEY"
        result = self.run_setup(antigravity=True, antigravity_key=agy_key,
                                environment=environment, proxy=proxy.url)
        self.assert_ok(result)
        self.assert_no_proxy_secret(result.stdout + result.stderr)
        self.assertNotIn(agy_key, result.stdout + result.stderr)
        self.assertRegex(
            result.stderr,
            r"--environment claude upstream-proxy http://host:port and .*--environment default upstream-proxy http://host:port",
        )
        # Combined --codex --antigravity keeps bare upstream-proxy plus --environment default.
        self.log.unlink()
        result_combo = self.run_setup(codex=True, antigravity=True, antigravity_key=agy_key,
                                      environment=environment, proxy=proxy.url)
        self.assert_ok(result_combo)
        self.assert_no_proxy_secret(result_combo.stdout + result_combo.stderr)
        self.assertRegex(
            result_combo.stderr,
            r"aitp upstream-proxy http://host:port and .*--environment default upstream-proxy http://host:port",
        )

    def test_codex_and_grok_only_bash_xtrace_never_leaks_key(self):
        for label, flags in (("codex-only", ["--codex-only"]),
                             ("grok-only", ["--grok-only", "--grok-replace"])):
            with self.subTest(mode=label):
                canary = f"TEST_ONLY_{label.upper().replace('-', '_')}_XTRACE_999"
                result = subprocess.run(
                    [self.bash, "-x", str(HERE / "setup.sh"),
                     "--install-dir", str(self.install),
                     "--base-url", BASE_URL,
                     "--api-key", canary,
                     *flags],
                    env=self.environment(),
                    capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120,
                )
                self.assert_ok(result)
                self.assertNotIn(canary, result.stdout + result.stderr)

    def test_antigravity_validation_matrix_rejects_before_download(self):
        cases = [
            dict(antigravity=True, install_only=True, antigravity_key="sk-agy"),
            dict(antigravity_only=True, install_only=True, antigravity_key="sk-agy"),
            dict(antigravity_only=True, codex=True, antigravity_key="sk-agy"),
            dict(antigravity_only=True, antigravity=True, antigravity_key="sk-agy"),
            dict(antigravity=True),
            dict(antigravity_key="sk-agy"),
            dict(antigravity_replace=True),
            dict(antigravity_only=True, key="sk-one", antigravity_key="sk-two"),
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                before = len(self.mirror.requests)
                result = self.run_setup(**kwargs)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(len(self.mirror.requests), before)

    def test_antigravity_only_and_first_command_binary_updated(self):
        agy_key = "TEST_ONLY_AGY_ONLY_SECRET_123"
        result = self.run_setup(key=None, antigravity_only=True, antigravity_key=agy_key,
                                antigravity_replace=True, no_start=True)
        self.assert_ok(result)
        calls = self.calls()
        self.assertEqual(len(calls), 1)
        args = [line[4:] for line in calls[0] if line.startswith("arg=")]
        self.assertEqual(args[0], "init-antigravity")
        self.assertIn("--replace", args)
        self.assertIn("--brief", args)
        self.assertIn("AITP_BINARY_UPDATED=1", calls[0])
        self.assertIn("AITP_SKIP_START=1", calls[0])
        self.assertIn("--environment default start", result.stderr)
        self.assertNotIn(agy_key, result.stdout + result.stderr)

    def test_antigravity_with_claude_and_codex_propagates_updated_only_once(self):
        agy_key = "TEST_ONLY_AGY_COMBO_SECRET_456"
        result = self.run_setup(codex=True, antigravity=True, antigravity_key=agy_key,
                                antigravity_replace=False, verbose=True)
        self.assert_ok(result)
        calls = [
            c for c in self.calls()
            if any(line.startswith("arg=init") for line in c)
        ]
        cmds = [[line[4:] for line in c if line.startswith("arg=")][0] for c in calls]
        self.assertEqual(cmds, ["init", "init-codex", "init-antigravity"])
        updated = [
            next(line.split("=", 1)[1] for line in c if line.startswith("AITP_BINARY_UPDATED="))
            for c in calls
        ]
        self.assertEqual(updated, ["1", "0", "0"])
        agy_args = [line[4:] for line in calls[2] if line.startswith("arg=")]
        self.assertNotIn("--replace", agy_args)
        self.assertNotIn("--brief", agy_args)
        self.assertNotIn(agy_key, result.stdout + result.stderr)

    def test_antigravity_bash_xtrace_never_leaks_key(self):
        agy_key = "TEST_ONLY_AGY_XTRACE_CANARY_999"
        result = subprocess.run(
            [self.bash, "-x", str(HERE / "setup.sh"),
             "--install-dir", str(self.install),
             "--base-url", BASE_URL,
             "--antigravity-only",
             "--antigravity-api-key", agy_key],
            env=self.environment(),
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120,
        )
        self.assert_ok(result)
        self.assertNotIn(agy_key, result.stdout + result.stderr)

    def test_macos_root_is_refused_before_anything_is_installed(self):
        fake = self.top / "fake-macos-root"
        fake.mkdir()
        for name, output in (("uname", "Darwin"), ("id", "0")):
            (fake / name).write_text(f"#!/bin/sh\necho {output}\n", encoding="utf-8")
            (fake / name).chmod(0o755)
        environment = self.environment()
        environment["PATH"] = f"{fake}{os.pathsep}{environment['PATH']}"
        self.assert_failed(self.run_setup(environment=environment), "do not run setup as root")

    def run_contract(self):
        # Exactly the documented one-liner (plus the test install directory).
        command = (f'curl -fsSL {self.mirror.releases}/latest/download/setup.sh | {self.bash} -s -- '
                   f'--base-url {BASE_URL} --api-key "$KEY" --install-dir "$DIR"')
        environment = self.environment()
        environment.update(KEY=KEY, DIR=str(self.install))
        return subprocess.run([self.bash, "-c", command], env=environment, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=120)

    def test_the_key_is_asked_for_without_a_terminal_fails(self):
        result = self.run_setup(key=None)
        self.assert_failed(result, "--api-key is required")

    def test_a_proxy_curl_cannot_parse_is_not_shown(self):
        # Passes the installer's check, but curl rejects the address (and
        # its own message would quote the whole URL).
        result = self.run_setup(proxy=f"http://{PROXY_USERINFO}@[::1::]:8080")
        self.assert_failed(result, "curl exit status")
        self.assert_no_proxy_secret(result.stdout + result.stderr)

    def setup_with_options(self, options: list[str], arguments: list[str], environment: dict):
        return subprocess.run([self.bash, *options, str(HERE / "setup.sh"), "--install-dir", str(self.install),
                               *arguments], env=environment, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=120)

    def test_the_proxy_never_reaches_the_init_environment(self):
        # Neither under allexport (`bash -a`) nor through a caller's exported
        # `proxy`, which reaches `aitp init` unchanged.
        environment_log = self.top / "environment.log"
        proxy, proxied = self.proxied()
        for options, environment, extra in (([], proxied, ["--proxy", proxy.url]),
                                            (["-a"], proxied, ["--proxy", proxy.url]),
                                            ([], self.environment(), [])):
            environment = dict(environment, proxy="caller-value", AITP_STUB_ENV_LOG=str(environment_log))
            result = self.setup_with_options(options, ["--base-url", BASE_URL, "--api-key", KEY, *extra], environment)
            self.assert_ok(result)
            self.assert_no_proxy_secret(result.stdout + result.stderr)
            # One line from `aitp init`, one from `aitp migrate`.
            self.assertEqual(environment_log.read_text(encoding="utf-8"),
                             "proxy=caller-value download_proxy=unset\n" * 2, options)
            environment_log.unlink()
            self.installed().unlink()

    def test_tracing_shows_no_argument(self):
        # `bash -x` (or xtrace in an inherited SHELLOPTS) must not print the
        # key or the proxy.
        proxy, environment = self.proxied()
        for options, extra in ((["-x"], {}), ([], {"SHELLOPTS": "xtrace"})):
            result = self.setup_with_options(options, ["--base-url", BASE_URL, "--api-key", KEY,
                                                       "--proxy", proxy.url], dict(environment, **extra))
            self.assert_ok(result)
            self.assert_no_proxy_secret(result.stdout + result.stderr)
            self.installed().unlink()

    def test_an_argument_error_shows_no_value(self):
        # --install-dir without its value takes `--proxy`, so the proxy URL
        # (and then the key) become stray arguments.
        proxy, environment = self.proxied()
        for arguments in (["--base-url", BASE_URL, "--install-dir", "--proxy", proxy.url, "--api-key", KEY],
                          ["--base-url", BASE_URL, KEY], ["--base-url", BASE_URL, f"--bogus={PROXY_PASSWORD}"],
                          ["--base-url", f"http://{PROXY_USERINFO}@gateway.example.com", "--api-key", KEY]):
            result = self.setup_with_options([], arguments, environment)
            self.assertNotEqual(result.returncode, 0)
            self.assert_no_proxy_secret(result.stdout + result.stderr)
            self.assertNotIn(KEY, result.stdout + result.stderr)
            self.assertNotIn(PROXY_USERINFO, result.stdout + result.stderr)
        self.assertIn("unknown option: --bogus\n", self.setup_with_options([], ["--bogus=x"], environment).stderr)

    def test_the_proxy_never_reaches_a_curl_command_line(self):
        # A curl on PATH that records its arguments, then runs the real one.
        shim = self.top / "curl-shim"
        shim.mkdir()
        arguments = self.top / "curl-arguments"
        (shim / "curl").write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$@\" >> '{arguments}'\n"
            f"exec '{shutil.which('curl')}' \"$@\"\n", encoding="utf-8")
        (shim / "curl").chmod(0o755)
        proxy, environment = self.proxied()
        environment["PATH"] = f"{shim}{os.pathsep}{environment['PATH']}"
        self.assert_ok(self.run_setup(environment=environment, proxy=proxy.url))
        recorded = arguments.read_text(encoding="utf-8")
        self.assertEqual(recorded.count("-K\n-\n"), 2, recorded)  # manifest, program
        self.assert_no_proxy_secret(recorded)
        self.assertNotIn(str(proxy.server.server_address[1]), recorded)

    def test_proxy_with_equals_sign(self):
        proxy, environment = self.proxied()
        arguments = [self.bash, str(HERE / "setup.sh"), "--install-dir", str(self.install), "--install-only",
                     f"--proxy={proxy.url}"]
        result = subprocess.run(arguments, env=environment, capture_output=True, text=True,
                                stdin=subprocess.DEVNULL, timeout=120)
        self.assert_ok(result)
        self.assert_no_proxy_secret(result.stdout + result.stderr)
        self.assertEqual(len(proxy.forwarded), 3)
        self.assertIn("Proxy: --proxy was used for the download only", result.stderr)

    def test_a_current_program_without_execute_permission_is_fixed(self):
        self.install.mkdir()
        self.installed().write_bytes(self.current)
        self.installed().chmod(0o644)
        self.assert_ok(self.run_setup())
        self.assertTrue(os.access(self.installed(), os.X_OK))
        self.assertEqual(self.calls(), [self.init_call("0", ""), self.MIGRATE_CALL])


def powershells() -> list[str]:
    chosen = os.environ.get("SETUP_TEST_POWERSHELL")
    if chosen == "none":
        return []
    if chosen:
        return [chosen]
    return [name for name in ("pwsh", "powershell") if shutil.which(name)
            and (WINDOWS or name == "pwsh")]


class PowerShellSetupTests(SetupTests):
    program = "aitp.exe"
    previous = "aitp-previous.exe"
    asset = "aitp-windows-x86_64.exe"
    shell = ""

    def environment(self) -> dict:
        environment = super().environment()
        if not WINDOWS:
            environment["PROCESSOR_ARCHITECTURE"] = "AMD64"
        return environment

    @staticmethod
    def quote(value: str) -> str:
        return "'" + value.replace("'", "''") + "'"

    def run_setup(self, base=BASE_URL, key=KEY, download_base=None, no_start=False,
                  codex=False, codex_only=False, grok_only=False, grok_replace=False,
                  install_only=False, environment=None, verbose=False, proxy=None,
                  to_files=False, timeout=180, antigravity=False, antigravity_only=False,
                  antigravity_key=None, antigravity_replace=False):
        # Through -Command with every value quoted, so the key arrives intact
        # in both PowerShells (-File re-parses quotes in Windows PowerShell).
        parts = [f"& {self.quote(str(HERE / 'setup.ps1'))}", "-InstallDir", self.quote(str(self.install))]
        if base is not None:
            parts += ["-BaseUrl", self.quote(base)]
        if key is not None:
            parts += ["-ApiKey", "$env:TEST_KEY"]
        if download_base:
            parts += ["-DownloadBase", self.quote(download_base)]
        prefix = ""
        if proxy is not None:
            # Read into a variable and removed, so the installed program (and
            # anything it starts) never sees it in its environment.
            prefix += "$testProxy = $env:TEST_PROXY; Remove-Item Env:TEST_PROXY; "
            parts += ["-Proxy", "$testProxy"]
            environment = dict(environment or self.environment(), TEST_PROXY=proxy)
        if antigravity_key is not None:
            prefix += "$testAgyKey = $env:TEST_AGY_KEY; Remove-Item Env:TEST_AGY_KEY; "
            parts += ["-AntigravityApiKey", "$testAgyKey"]
            environment = dict(environment or self.environment(), TEST_AGY_KEY=antigravity_key)
        parts += ["-NoStart"] * no_start + ["-Codex"] * codex + ["-InstallOnly"] * install_only
        parts += ["-CodexOnly"] * codex_only + ["-GrokOnly"] * grok_only + ["-GrokReplace"] * grok_replace
        parts += ["-Antigravity"] * antigravity + ["-AntigravityOnly"] * antigravity_only
        parts += ["-AntigravityReplace"] * antigravity_replace
        parts += ["-Verbose"] * verbose
        return self.powershell(prefix + " ".join(parts), environment, to_files=to_files, timeout=timeout)

    def test_codex_and_grok_only_validation_matrix_rejects_before_download(self):
        cases = [
            dict(codex_only=True, install_only=True),
            dict(codex_only=True, codex=True),
            dict(codex_only=True, antigravity=True, antigravity_key="sk-agy"),
            dict(codex_only=True, antigravity_only=True, antigravity_key="sk-agy"),
            dict(codex_only=True, grok_only=True),
            dict(codex_only=True, antigravity_key="sk-agy"),
            dict(codex_only=True, antigravity_replace=True),
            dict(codex_only=True, grok_replace=True),
            dict(grok_only=True, install_only=True),
            dict(grok_only=True, codex=True),
            dict(grok_only=True, antigravity=True, antigravity_key="sk-agy"),
            dict(grok_only=True, antigravity_only=True, antigravity_key="sk-agy"),
            dict(grok_only=True, antigravity_key="sk-agy"),
            dict(grok_only=True, antigravity_replace=True),
            dict(grok_replace=True),
            dict(grok_replace=True, install_only=True),
            dict(grok_replace=True, codex=True),
            dict(grok_replace=True, antigravity_only=True, antigravity_key="sk-agy"),
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                before = len(self.mirror.requests)
                result = self.run_setup(**kwargs)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(len(self.mirror.requests), before)
                self.assertFalse(self.installed().exists(), "nothing may be installed")
                self.assertEqual(self.calls(), [])

    def test_codex_only_setup(self):
        result = self.run_setup(codex_only=True)
        self.assert_ok(result)
        codex_call = ["AITP_BINARY_UPDATED=1", "AITP_SKIP_START=", "arg=init-codex",
                      "arg=--base-url", f"arg={BASE_URL}", "arg=--api-key", f"arg={KEY}", "arg=--brief"]
        self.assertEqual(self.calls(), [codex_call, self.MIGRATE_CALL])
        self.assertIn(DONE_SERVICE, result.stderr)
        self.assertIn("Next: run codex", result.stderr)
        self.assertNotIn("run claude", result.stderr)
        # Clear stub active state so the -NoStart rerun genuinely exercises the stopped-proxy branch.
        self.log.unlink()
        (self.state / "active-codex").unlink(missing_ok=True)
        result_no_start = self.run_setup(codex_only=True, no_start=True, verbose=True)
        self.assert_ok(result_no_start)
        codex_ns = ["AITP_BINARY_UPDATED=0", "AITP_SKIP_START=1", "arg=init-codex",
                    "arg=--base-url", f"arg={BASE_URL}", "arg=--api-key", f"arg={KEY}"]
        self.assertEqual(self.calls(), [codex_ns])
        self.assertIn("Done: Codex is set up for the AITP local proxy; setup did not start it.", result_no_start.stderr)
        self.assertIn("--environment codex start, then run aitp codex", result_no_start.stderr)

    def test_grok_only_setup(self):
        result = self.run_setup(grok_only=True)
        self.assert_ok(result)
        grok_call = ["AITP_BINARY_UPDATED=1", "AITP_SKIP_START=", "arg=init-grok",
                     "arg=--base-url", f"arg={BASE_URL}", "arg=--api-key", f"arg={KEY}", "arg=--brief"]
        self.assertEqual(self.calls(), [grok_call, self.MIGRATE_CALL])
        self.assertIn(DONE_SERVICE, result.stderr)
        self.assertIn("Next: run grok (new terminals) or aitp grok", result.stderr)
        self.assertNotIn("run claude", result.stderr)
        # Clear stub active state so the -NoStart rerun genuinely exercises the stopped-proxy branch.
        self.log.unlink()
        (self.state / "active-default").unlink(missing_ok=True)
        result_replace = self.run_setup(grok_only=True, grok_replace=True, no_start=True)
        self.assert_ok(result_replace)
        grok_ns = ["AITP_BINARY_UPDATED=0", "AITP_SKIP_START=1", "arg=init-grok",
                   "arg=--base-url", f"arg={BASE_URL}", "arg=--api-key", f"arg={KEY}", "arg=--replace", "arg=--brief"]
        self.assertEqual(self.calls(), [grok_ns])
        self.assertIn("Done: Grok is set up for the AITP local proxy; setup did not start it.", result_replace.stderr)
        self.assertIn("--environment default start, then run grok (new terminals) or aitp grok", result_replace.stderr)

    def test_antigravity_combined_proxy_hint_keeps_explicit_scopes(self):
        proxy, environment = self.proxied()
        agy_key = "TEST_ONLY_AGY_PS_PROXY_HINT_KEY"
        result = self.run_setup(antigravity=True, antigravity_key=agy_key,
                                environment=environment, proxy=proxy.url)
        self.assert_ok(result)
        self.assert_no_proxy_secret(result.stdout + result.stderr)
        self.assertNotIn(agy_key, result.stdout + result.stderr)
        self.assertIn(
            "aitp --environment claude upstream-proxy http://host:port and aitp --environment default upstream-proxy http://host:port",
            result.stderr,
        )
        self.log.unlink()
        result_combo = self.run_setup(codex=True, antigravity=True, antigravity_key=agy_key,
                                      environment=environment, proxy=proxy.url)
        self.assert_ok(result_combo)
        self.assert_no_proxy_secret(result_combo.stdout + result_combo.stderr)
        self.assertIn(
            "aitp upstream-proxy http://host:port and aitp --environment default upstream-proxy http://host:port",
            result_combo.stderr,
        )

    def test_codex_only_no_start_restores_codex_and_checks_codex_status(self):
        self.install_old_with_running_proxies()
        result = self.run_setup(codex_only=True, no_start=True)
        self.assert_ok(result)
        actions = self.actions(program=True)
        self.assertIn("1.2.2: --environment codex stop", actions)
        self.assertIn("1.2.3: --environment codex start", actions)
        self.assertIn("Done: Codex now goes through the AITP local proxy.", result.stderr)
        self.assertNotIn("setup did not start it", result.stderr)

    def test_grok_only_no_start_restores_default_and_handles_init_failure(self):
        self.install_old_with_running_proxies()
        (self.state / "active-default").touch()
        result = self.run_setup(grok_only=True, no_start=True)
        self.assert_ok(result)
        actions = self.actions(program=True)
        self.assertIn("1.2.2: --environment default stop", actions)
        self.assertIn("1.2.3: --environment default start", actions)
        self.assertIn("Done: Grok is ready.", result.stderr)
        self.assertNotIn("setup did not start it", result.stderr)
        # Failure during init-grok after replacement still restores default.
        self.log.unlink()
        shutil.rmtree(self.install)
        self.install_old_with_running_proxies()
        (self.state / "active-default").touch()
        env_fail = self.environment()
        env_fail["AITP_STUB_FAIL"] = "init-grok"
        res_fail = self.run_setup(grok_only=True, no_start=True, environment=env_fail)
        self.assertNotEqual(res_fail.returncode, 0, res_fail.stdout + res_fail.stderr)
        actions_fail = self.actions(program=True)
        self.assertIn("1.2.2: --environment default stop", actions_fail)
        self.assertIn("1.2.3: --environment default start", actions_fail)
        self.assertNotIn(KEY, res_fail.stdout + res_fail.stderr)

    def test_antigravity_validation_matrix_rejects_before_download(self):
        cases = [
            dict(antigravity=True, install_only=True, antigravity_key="sk-agy"),
            dict(antigravity_only=True, install_only=True, antigravity_key="sk-agy"),
            dict(antigravity_only=True, codex=True, antigravity_key="sk-agy"),
            dict(antigravity_only=True, antigravity=True, antigravity_key="sk-agy"),
            dict(antigravity=True),
            dict(antigravity_key="sk-agy"),
            dict(antigravity_replace=True),
            dict(antigravity_only=True, key="sk-one", antigravity_key="sk-two"),
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                before = len(self.mirror.requests)
                result = self.run_setup(**kwargs)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(len(self.mirror.requests), before)

    def test_antigravity_only_setup(self):
        agy_key = "TEST_ONLY_AGY_PS_ONLY_123"
        result = self.run_setup(key=None, antigravity_only=True, antigravity_key=agy_key,
                                antigravity_replace=True, no_start=True)
        self.assert_ok(result)
        calls = self.calls()
        self.assertEqual(len(calls), 1)
        args = [line[4:] for line in calls[0] if line.startswith("arg=")]
        self.assertEqual(args, ["init-antigravity", "--base-url", BASE_URL, "--api-key", agy_key, "--replace", "--brief"])
        self.assertIn("AITP_BINARY_UPDATED=1", calls[0])
        self.assertIn("AITP_SKIP_START=1", calls[0])
        self.assertIn("--environment default start", result.stderr)
        self.assertNotIn(agy_key, result.stdout + result.stderr)

    def test_antigravity_combined_mode_first_command_updated_and_verbose(self):
        agy_key = "TEST_ONLY_AGY_PS_COMBO_456"
        result = self.run_setup(codex=True, antigravity=True, antigravity_key=agy_key,
                                antigravity_replace=False, verbose=True)
        self.assert_ok(result)
        calls = [c for c in self.calls() if any(line.startswith("arg=init") for line in c)]
        cmds = [[line[4:] for line in c if line.startswith("arg=")] for c in calls]
        self.assertEqual([a[0] for a in cmds], ["init", "init-codex", "init-antigravity"])
        self.assertEqual(cmds[2], ["init-antigravity", "--base-url", BASE_URL, "--api-key", agy_key])
        for arg_list in cmds:
            self.assertNotIn("", arg_list)
        updated = [
            next(line.split("=", 1)[1] for line in c if line.startswith("AITP_BINARY_UPDATED="))
            for c in calls
        ]
        self.assertEqual(updated, ["1", "0", "0"])
        self.assertNotIn(agy_key, result.stdout + result.stderr)

    def test_antigravity_no_start_restores_default_and_handles_init_and_migrate_failures(self):
        # Default env proxy stopped for replacement under -NoStart is restored (`N2`).
        self.install_old_with_running_proxies()
        (self.state / "active-default").touch()
        agy_key = "TEST_ONLY_AGY_PS_RESTORE_789"
        result = self.run_setup(key=None, antigravity_only=True, antigravity_key=agy_key,
                                no_start=True)
        self.assert_ok(result)
        actions = self.actions(program=True)
        self.assertIn("1.2.2: --environment default stop", actions)
        self.assertIn("1.2.3: --environment default start", actions)
        self.assertNotIn(agy_key, result.stdout + result.stderr)

    def test_antigravity_init_failure_after_replacement(self):
        # Fresh 1.2.2 installation so replacement + init failure are both exercised (`N2`).
        self.install_old_with_running_proxies()
        (self.state / "active-default").touch()
        agy_key = "TEST_ONLY_AGY_PS_INIT_FAIL_789"
        env_fail = self.environment()
        env_fail["AITP_STUB_FAIL"] = "init-antigravity"
        res_fail = self.run_setup(key=None, antigravity_only=True, antigravity_key=agy_key,
                                  no_start=True, environment=env_fail)
        self.assertNotEqual(res_fail.returncode, 0, res_fail.stdout + res_fail.stderr)
        actions = self.actions(program=True)
        self.assertIn("1.2.2: --environment default stop", actions)
        self.assertIn("1.2.3: --environment default start", actions)
        self.assertNotIn(agy_key, res_fail.stdout + res_fail.stderr)

    def test_antigravity_migrate_failure_after_replacement(self):
        # Fresh 1.2.2 installation so replacement + migrate failure are both exercised (`N2`).
        self.install_old_with_running_proxies()
        agy_key = "TEST_ONLY_AGY_PS_MIG_FAIL_789"
        env_mig = self.environment()
        env_mig["AITP_STUB_MIGRATE"] = "2"
        res_mig = self.run_setup(key=None, antigravity_only=True, antigravity_key=agy_key,
                                 environment=env_mig)
        self.assertNotEqual(res_mig.returncode, 0, res_mig.stdout + res_mig.stderr)
        self.assertIn(self.stop_for_update_action(), self.actions(program=True))
        self.assertNotIn(agy_key, res_mig.stdout + res_mig.stderr)

    def run_contract(self):
        # Exactly the documented one-liner (plus the test install directory).
        return self.powershell(
            f"& ([scriptblock]::Create((irm {self.mirror.releases}/latest/download/setup.ps1))) "
            f"-BaseUrl '{BASE_URL}' -ApiKey $env:TEST_KEY -InstallDir {self.quote(str(self.install))}")

    def setup_url(self) -> str:
        return f"{self.mirror.releases}/latest/download/setup.ps1"

    def test_iex_one_line_contract(self):
        # The documented `irm … | iex; Install-Aitp …` line (plus the test install directory).
        result = self.powershell(
            f"irm {self.setup_url()} | iex; Install-Aitp -BaseUrl '{BASE_URL}' -ApiKey $env:TEST_KEY "
            f"-InstallDir {self.quote(str(self.install))}")
        self.assert_ok(result)
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertEqual(self.calls(), [self.init_call("1", ""), self.MIGRATE_CALL])

    def test_the_documented_windows_line_prints_exactly_the_summary(self):
        result = self.powershell(
            f"irm {self.setup_url()} | iex; Install-Aitp -BaseUrl '{BASE_URL}' -ApiKey $env:TEST_KEY "
            f"-InstallDir {self.quote(str(self.install))}")
        self.assert_ok(result)
        self.assertEqual(result.stdout, "")
        # The test's custom install directory is not on PATH (the default
        # directory is added to the user PATH instead): only that hint is extra.
        def path_hint(line):
            return line.startswith("aitp-setup: ") and line.endswith(" is not on your PATH; add it to run aitp by name")
        lines = [line for line in result.stderr.splitlines() if line]
        self.assertLessEqual(sum(map(path_hint, lines)), 1, lines)
        self.assertEqual([line for line in lines if not path_hint(line)], [
            f"Installing AITP {VERSION} ...",
            DONE_SERVICE,
            "Next: run claude",
            "Check: aitp doctor    Remove: aitp uninstall",
            "Manage providers: aitp ui",
        ])

    def test_iex_alone_only_defines_install_aitp(self):
        # Nothing is installed, and nothing but the function lands in the
        # caller's session: same-named variables and the preference survive.
        result = self.powershell(
            "$BaseUrl = 'mine'; $Help = 'mine'; $ErrorActionPreference = 'Continue'; "
            f"irm {self.setup_url()} | iex; "
            "if ($BaseUrl -cne 'mine' -or $Help -cne 'mine') { throw 'caller variables were changed' }; "
            "if ($ErrorActionPreference -ne 'Continue') { throw 'ErrorActionPreference was changed' }; "
            "foreach ($name in @('ManifestName', 'GitHubReleases', 'State', 'OnWindows')) { "
            "if (Get-Variable -Name $name -ErrorAction SilentlyContinue) { throw \"variable $name leaked\" } }; "
            "foreach ($name in @('Write-Setup', 'Invoke-AitpSetup', 'Move-Replace')) { "
            "if (Get-Command -Name $name -ErrorAction SilentlyContinue) { throw \"function $name leaked\" } }; "
            "if (-not (Get-Command -Name Install-Aitp -CommandType Function)) { throw 'Install-Aitp is missing' }")
        self.assert_ok(result)
        self.assertEqual(result.stdout + result.stderr, "")
        self.assertFalse(self.installed().exists())
        self.assertEqual(self.mirror.requests, ["/releases/latest/download/setup.ps1",
                                                f"/releases/download/v{VERSION}/setup.ps1"])
        self.assertEqual(self.calls(), [])

    def test_iex_in_a_function_or_script_with_arguments_only_defines(self):
        # The caller's own arguments ($args of a function, a script file
        # run by path) never start an install.
        wrapper = self.top / "wrapper.ps1"
        wrapper.write_text(f"irm {self.setup_url()} | iex\n"
                           "if (-not (Get-Command -Name Install-Aitp -CommandType Function)) { throw 'Install-Aitp is missing' }\n",
                           encoding="utf-8")
        result = self.powershell(
            f"function Wrap {{ irm {self.setup_url()} | iex; if ($args.Count -ne 2) {{ throw 'args changed' }} }}; "
            f"Wrap '-BaseUrl' '{BASE_URL}'; & {self.quote(str(wrapper))} -BaseUrl '{BASE_URL}'")
        self.assert_ok(result)
        self.assertFalse(self.installed().exists())
        self.assertEqual(self.calls(), [])

    def test_the_script_file_without_arguments_fails_with_the_usage(self):
        result = self.powershell(f"& {self.quote(str(HERE / 'setup.ps1'))}")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("-BaseUrl is required", result.stderr)
        self.assertIn("Usage: Install-Aitp", result.stdout + result.stderr)
        self.assertFalse(self.installed().exists())

    def test_an_uncaught_failure_shows_its_reason_once(self):
        # Neither the documented line nor a script run with -File catches
        # the error: PowerShell shows it. Windows PowerShell 5.1 (NormalView,
        # its default) repeated the text of a thrown string as the error id
        # and the category's target.
        environment = dict(self.environment(), TEST_KEY=KEY)
        bad_url = "ftp://gateway.example.com"
        install = str(self.install)
        runs = {
            "documented line": ["-Command",
                                f"$ErrorView = 'NormalView'; irm {self.setup_url()} | iex; "
                                f"Install-Aitp -BaseUrl '{bad_url}' -ApiKey $env:TEST_KEY "
                                f"-InstallDir {self.quote(install)}"],
            "-File": ["-File", str(HERE / "setup.ps1"), "-BaseUrl", bad_url, "-ApiKey", "test-key",
                      "-InstallDir", install],
        }
        for name, arguments in runs.items():
            with self.subTest(run=name):
                result = subprocess.run([self.shell, "-NoProfile", "-NonInteractive"] + arguments,
                                        env=environment, capture_output=True, text=True, encoding="utf-8",
                                        errors="replace", stdin=subprocess.DEVNULL, timeout=180)
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 1, output)
                # Without white space: the console may wrap a long line anywhere.
                shown = re.sub(r"\s", "", output)
                reason = re.sub(r"\s", "", "-BaseUrl is not an http(s) URL without credentials")
                self.assertEqual(shown.count(reason), 1, output)
                if name == "documented line":
                    self.assertIn("AitpSetupFailed", shown)
                self.assertFalse(self.installed().exists())
                self.assertEqual(self.calls(), [])

    def test_install_aitp_help(self):
        result = self.powershell(f"irm {self.setup_url()} | iex; Install-Aitp -Help")
        self.assert_ok(result)
        self.assertIn("Usage: Install-Aitp -BaseUrl URL -ApiKey KEY", result.stdout + result.stderr)
        self.assertFalse(self.installed().exists())

    def powershell(self, command: str, environment=None, to_files=False, timeout=180):
        environment = dict(environment or self.environment())
        environment["TEST_KEY"] = KEY
        # A failure must fail the process (a thrown error, never `exit`).
        script = f"$ErrorActionPreference = 'Stop'; try {{ {command} }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); [Environment]::Exit(1) }}"
        arguments = [self.shell, "-NoProfile", "-NonInteractive", "-Command", script]
        if not to_files:
            return subprocess.run(arguments, env=environment, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", stdin=subprocess.DEVNULL, timeout=timeout)
        # Output into files: only the process's own exit is waited for, not
        # the end of output a process it left behind may still hold open.
        with open(self.top / "stdout.txt", "wb") as stdout, open(self.top / "stderr.txt", "wb") as stderr:
            completed = subprocess.run(arguments, env=environment, stdout=stdout, stderr=stderr,
                                       stdin=subprocess.DEVNULL, timeout=timeout)
        read = lambda name: (self.top / name).read_bytes().decode("utf-8", "replace")
        return subprocess.CompletedProcess(arguments, completed.returncode, read("stdout.txt"), read("stderr.txt"))

    def test_the_key_is_asked_for_without_a_terminal_fails(self):
        result = self.run_setup(key=None)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.installed().exists())

    def test_github_source(self):
        # No network in the test: every request goes to a closed local port
        # (WebClient uses the default proxy on both .NET runtimes).
        environment = self.environment()
        del environment["AITP_SETUP_RELEASES_URL"]
        result = self.powershell(
            "[Net.WebRequest]::DefaultWebProxy = New-Object Net.WebProxy('http://127.0.0.1:9'); "
            f"& {self.quote(str(HERE / 'setup.ps1'))} -InstallDir {self.quote(str(self.install))} "
            f"-BaseUrl {self.quote(BASE_URL)} -ApiKey $env:TEST_KEY", environment)
        self.assert_failed(result, "https://github.com/2742zdz/AITP/releases/latest/download/aitp-manifest.json")
        self.assertIn("Download failed: https://github.com/2742zdz/AITP/releases/latest/download/aitp-manifest.json",
                      result.stderr)
        self.assertEqual(self.mirror.requests, [])

    def install_old_with_running_proxies(self):
        self.old = stub(self.top, "1.2.2", "old")
        self.install.mkdir()
        self.installed().write_bytes(self.old)
        self.installed().chmod(0o755)
        for environment in ("claude", "codex"):
            (self.state / f"active-{environment}").write_bytes(b"")

    def stop_for_update_action(self) -> str:
        return f"{VERSION}: migrate --stop-for-update --installed-exe {self.installed()}"

    def check_action(self) -> str:
        return f"{VERSION}: __check-replaced --installed-exe {self.installed()}"

    def restore_action(self, environment: str) -> str:
        """The installed (old) program starting again an environment that
        `aitp migrate --stop-for-update` reported stopped."""
        return f"1.2.2: --instance-dir {self.stub_root / environment} start"

    def active(self) -> list[str]:
        return sorted(path.name for path in self.state.iterdir())

    def test_an_update_stops_through_the_new_program_then_migrates(self):
        # Normal mode: the downloaded program stops what runs the installed
        # one, the program is replaced, then init and `aitp migrate`; the old
        # stop/start loop does not run, nothing is started with either program.
        self.install_old_with_running_proxies()
        result = self.run_setup()
        self.assert_ok(result)
        self.assertEqual(self.installed().read_bytes(), self.current)
        actions = self.actions(program=True)
        # Checked after the replacement by the downloaded program.
        self.assertEqual(actions[:2], [self.stop_for_update_action(), self.check_action()])
        self.assertTrue(actions[2].startswith(f"{VERSION}: init "), actions)
        self.assertEqual(actions[3:], [f"{VERSION}: migrate"])
        self.assertEqual(self.calls()[-1], self.MIGRATE_CALL)
        # The stub's init started Claude; Codex is left to `aitp migrate`.
        self.assertEqual(self.active(), ["active-claude"])
        # The `stopped:` lines are not shown on success.
        self.assertNotIn("stopped:", result.stdout + result.stderr)
        self.assertIn(DONE_SERVICE, result.stderr)
        self.assertEqual(self.leftovers(), [])

    def test_a_failed_stop_for_update_replaces_nothing_and_starts_the_stopped_again(self):
        # Claude was stopped, Codex not; then it fails (1, an undefined code,
        # killed): only Claude is started again, by the installed program.
        for outcome in ("1", "7", "kill"):
            with self.subTest(outcome=outcome):
                if self.log.exists():
                    self.log.unlink()
                if self.install.exists():
                    shutil.rmtree(self.install)
                self.install_old_with_running_proxies()
                environment = self.environment()
                environment.update(AITP_STUB_STOP_FOR_UPDATE=outcome, AITP_STUB_STOP_LIMIT="1")
                result = self.run_setup(environment=environment)
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertNotIn(KEY, output)
                self.assertEqual(self.installed().read_bytes(), self.old)
                self.assertEqual(self.leftovers(), [])
                self.assertEqual(self.actions(program=True),
                                 [self.stop_for_update_action(), self.restore_action("claude")])
                self.assertEqual(self.active(), ["active-claude", "active-codex"])
                # The failure names its reason (what it wrote), says only
                # what really happened, and gives no unrelated hint.
                if outcome == "kill":
                    self.assertRegex(output, r"aitp migrate --stop-for-update failed \(exit -?\d+\) without a reason\. ")
                else:
                    self.assertIn(f"aitp migrate --stop-for-update failed (exit {outcome}):", output)
                    self.assertRegex(output, rf"failed \(exit {outcome}\):\r?\n{re.escape(STOP_REASON)}\r?\n"
                                             rf"{re.escape(STOP_NOTE)}\r?\nNothing was replaced")
                self.assertIn("Nothing was replaced and the local proxies it reported stopped were started again.", output)
                self.assertIn("Fix what it reported, then run the setup command again.", output)
                self.assertNotIn("aitp ui", output)
                self.assertNotIn("Done:", output)

    def test_setup_ends_while_the_service_migrate_started_runs_on(self):
        # The field hang (E): `aitp migrate` starts the service, which
        # inherits migrate's handles and runs on. Setup must still end, and
        # promptly: it never reads migrate's output through a pipe.
        for update in (False, True):
            with self.subTest(update=update):
                if self.log.exists():
                    self.log.unlink()
                if self.install.exists():
                    shutil.rmtree(self.install)
                if update:
                    self.install_old_with_running_proxies()
                pid_file = self.top / "grandchild.pid"
                environment = self.environment()
                environment["AITP_STUB_MIGRATE_SPAWN"] = str(pid_file)
                started = time.monotonic()
                try:
                    try:
                        result = self.run_setup(environment=environment, to_files=True, timeout=60)
                    except subprocess.TimeoutExpired:
                        self.fail("setup did not end while the process migrate started still runs")
                    elapsed = time.monotonic() - started
                    self.assert_ok(result)
                    self.assertTrue(pid_file.exists(), "the stub did not start its long-lived process")
                    self.assertTrue(process_alive(int(pid_file.read_text(encoding="utf-8").strip())),
                                    "the long-lived process ended before setup did; nothing was tested")
                    self.assertLess(elapsed, 60)
                    self.assertIn(DONE_SERVICE, result.stderr)
                finally:
                    # Windows: it runs the installed program, which stays
                    # locked until it has exited.
                    if pid_file.exists():
                        kill_pid(int(pid_file.read_text(encoding="utf-8").strip()))
                        pid_file.unlink()

    def test_a_stop_for_update_failing_before_any_stop_says_nothing_was_stopped(self):
        # The field case: it refuses before stopping anything (an
        # environment it cannot confirm). Its reason is the message; nothing
        # is said to be started again and no terminal is named.
        self.install_old_with_running_proxies()
        environment = self.environment()
        environment.update(AITP_STUB_STOP_FOR_UPDATE="1", AITP_STUB_STOP_LIMIT="0")
        result = self.run_setup(environment=environment)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertEqual(self.installed().read_bytes(), self.old)
        self.assertEqual(self.actions(program=True), [self.stop_for_update_action()])
        self.assertEqual(self.active(), ["active-claude", "active-codex"])
        self.assertIn(f"aitp migrate --stop-for-update failed (exit 1):", output)
        # Shown once: in the failure message.
        self.assertEqual(output.count(STOP_REASON), 1, output)
        self.assertEqual(output.count(STOP_NOTE), 1, output)
        self.assertIn("Nothing was replaced and it reported nothing stopped.", output)
        self.assertNotIn("started again", output)
        self.assertNotIn("aitp ui", output)
        self.assertNotIn("terminal", output)

    def install_old_with_a_running_service(self):
        """An installed 0.3 program whose single service runs (no
        per-environment proxy)."""
        self.old = stub(self.top, "1.2.2", "old")
        self.install.mkdir()
        self.installed().write_bytes(self.old)
        self.installed().chmod(0o755)
        (self.state / "service-running").write_text(str(self.stub_root), encoding="utf-8")

    def service_restore_action(self) -> str:
        return "1.2.2: --environment all start"

    def test_a_failed_stop_for_update_starts_the_stopped_service_again(self):
        # The 0.3 supervisor was stopped (`stopped-service: <root>`), then
        # the stop fails (1, killed): the installed program starts it again
        # with AITP_HOME=<root>; nothing is replaced.
        for outcome in ("1", "kill"):
            with self.subTest(outcome=outcome):
                if self.log.exists():
                    self.log.unlink()
                if self.install.exists():
                    shutil.rmtree(self.install)
                self.install_old_with_a_running_service()
                environment = self.environment()
                environment["AITP_STUB_STOP_FOR_UPDATE"] = outcome
                result = self.run_setup(environment=environment)
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertEqual(self.installed().read_bytes(), self.old)
                self.assertEqual(self.actions(program=True),
                                 [self.stop_for_update_action(), self.service_restore_action()])
                self.assertEqual(self.active(), ["service-running"])
                self.assertEqual((self.state / "service-running").read_text(encoding="utf-8"), str(self.stub_root))
                self.assertIn("Nothing was replaced and the local proxies it reported stopped were started again", output)

    def test_a_stopped_service_that_cannot_be_started_again_is_reported(self):
        self.install_old_with_a_running_service()
        environment = self.environment()
        environment.update(AITP_STUB_STOP_FOR_UPDATE="1", AITP_STUB_FAIL="start")
        result = self.run_setup(environment=environment)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertEqual(self.actions(program=True), [self.stop_for_update_action(), self.service_restore_action()])
        self.assertEqual(output.count("aitp --environment all start exited with 3"), 1, output)
        self.assertIn("not every local proxy it reported stopped could be started again", output)

    def test_an_update_of_a_running_service_leaves_its_start_to_migrate(self):
        # Replaced: `aitp migrate` starts the service; setup does not start
        # it with either program, also when init fails afterwards.
        for fail in ("", "init"):
            with self.subTest(fail=fail):
                if self.log.exists():
                    self.log.unlink()
                if self.install.exists():
                    shutil.rmtree(self.install)
                for leftover in self.state.iterdir():
                    leftover.unlink()
                self.install_old_with_a_running_service()
                environment = self.environment()
                if fail:
                    environment["AITP_STUB_FAIL"] = fail
                result = self.run_setup(environment=environment)
                self.assertEqual(self.installed().read_bytes(), self.current)
                self.assertNotIn(self.service_restore_action(), self.actions(program=True))
                self.assertFalse(any("--environment all start" in action for action in self.actions()),
                                 self.actions())
                if fail:
                    self.assertNotEqual(result.returncode, 0)
                else:
                    self.assert_ok(result)
                    self.assertEqual(self.actions()[-1], "migrate")

    def test_a_stopped_proxy_that_cannot_be_started_again_is_reported(self):
        self.install_old_with_running_proxies()
        environment = self.environment()
        environment.update(AITP_STUB_STOP_FOR_UPDATE="1", AITP_STUB_FAIL="start")
        result = self.run_setup(environment=environment)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertEqual(self.installed().read_bytes(), self.old)
        self.assertEqual(self.actions(program=True), [self.stop_for_update_action(), self.restore_action("claude"),
                                                      self.restore_action("codex")])
        # Once each (the directory is not compared here: Windows PowerShell
        # writes the console in its OEM code page; the log above has it).
        self.assertEqual(output.count('error: aitp --instance-dir "'), 2, output)
        self.assertEqual(output.count('" start exited with 3'), 2, output)
        self.assertIn("not every local proxy it reported stopped could be started again", output)

    def test_a_failed_migrate_after_the_update_says_to_run_it(self):
        # The program was replaced: what was stopped is not started with
        # either program; `aitp migrate` starts it again once fixed.
        self.install_old_with_running_proxies()
        environment = self.environment()
        environment["AITP_STUB_MIGRATE"] = "1"
        result = self.run_setup(environment=environment)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertEqual(self.actions()[-1], "migrate")
        self.assertFalse(any("start" in action.split() for action in self.actions()), self.actions())
        # Its reason reaches the console once (straight from the program).
        self.assertEqual(output.count("STUB migrate failed: something still holds 127.0.0.1:1"), 1, output)
        self.assertIn("aitp migrate failed (exit 1); see the reason it printed above.", output)
        self.assertEqual(output.count("aitp migrate failed (exit 1)"), 1, output)

    def test_a_failed_init_after_the_update_says_to_run_migrate(self):
        self.install_old_with_running_proxies()
        environment = self.environment()
        environment["AITP_STUB_FAIL"] = "init"
        result = self.run_setup(environment=environment)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertIn("aitp init failed", output)
        self.assertNotIn(KEY, output)
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertEqual(self.actions(program=True)[0], self.stop_for_update_action())
        self.assertFalse(any(action.endswith(" start") or action.endswith(": migrate")
                             for action in self.actions(program=True)), self.actions(program=True))
        self.assertIn("the local proxies stopped for the update are not running; once the problem is fixed, "
                      "run the setup command again (it ends with aitp migrate)", output)

    def test_without_start_the_proxies_are_stopped_and_started_again(self):
        # -NoStart, AITP_SKIP_START=1, -InstallOnly: no migrate command; the
        # Claude and Codex proxies are stopped by the installed program and
        # started again by the new one.
        for label, arguments in self.without_start_modes():
            with self.subTest(mode=label):
                if self.log.exists():
                    self.log.unlink()
                if self.install.exists():
                    shutil.rmtree(self.install)
                self.install_old_with_running_proxies()
                result = self.run_setup(**arguments)
                self.assert_ok(result)
                # The replaced program's own `stop` output is not shown on success.
                self.assertNotIn("STUB proxy stopped", result.stdout + result.stderr)
                self.assertEqual(self.installed().read_bytes(), self.current)
                actions = self.actions(program=True)
                self.assertEqual(actions[:2], ["1.2.2: --environment claude stop", "1.2.2: --environment codex stop"])
                rest = [action for action in actions[2:] if " init " not in action + " "]
                # Checked before and after the replacement.
                self.assertEqual(rest, [self.check_action(), self.check_action(),
                                        f"{VERSION}: --environment claude start", f"{VERSION}: --environment codex start"])
                self.assertFalse(any("migrate" in action for action in actions), actions)
                self.assertEqual(self.active(), ["active-claude", "active-codex"])
                self.assertRegex(result.stderr, r"(?m)^Next: aitp migrate$")

    def test_no_start_with_a_running_proxy_reports_it_running(self):
        # The proxy stopped to replace the program is started again, so the
        # summary does not tell the user to start it.
        self.install_old_with_running_proxies()
        result = self.run_setup(no_start=True)
        self.assert_ok(result)
        self.assertIn("Done: Claude Code now goes through the AITP local proxy.", result.stderr)
        self.assertNotIn("setup did not start it", result.stderr)
        self.assertEqual(sorted(path.name for path in self.state.iterdir()), ["active-claude", "active-codex"])

    def test_without_start_a_failed_restart_fails_the_setup(self):
        # Was a warning before; now a proxy that cannot be started again
        # fails the setup (rev 6.1 section 4), reported once per proxy.
        for label, arguments in self.without_start_modes():
            with self.subTest(mode=label):
                if self.log.exists():
                    self.log.unlink()
                if self.install.exists():
                    shutil.rmtree(self.install)
                for name in self.state.iterdir():
                    name.unlink()
                self.install_old_with_running_proxies()
                environment = dict(arguments.get("environment") or self.environment(), AITP_STUB_FAIL="start")
                result = self.run_setup(**dict(arguments, environment=environment))
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertNotIn(KEY, output)
                self.assertEqual(output.count("error: aitp --environment claude start exited with 3"), 1)
                self.assertEqual(output.count("error: aitp --environment codex start exited with 3"), 1)
                self.assertIn("could be started again", output)
                self.assertNotIn("Done:", output)
                self.assertEqual(self.installed().read_bytes(), self.current)

    def test_a_failed_setup_starts_the_stopped_proxies_again(self):
        # -NoStart: the old stop/start loop starts the stopped proxies again
        # when init fails.
        self.install_old_with_running_proxies()
        environment = self.environment()
        environment["AITP_STUB_FAIL"] = "init"
        result = self.run_setup(no_start=True, environment=environment)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("aitp init failed", result.stderr)
        self.assertNotIn(KEY, result.stdout + result.stderr)
        self.assertEqual(self.actions()[-2:], ["--environment claude start", "--environment codex start"])
        self.assertEqual(sorted(path.name for path in self.state.iterdir()), ["active-claude", "active-codex"])

    def test_a_program_still_running_after_the_update_fails_it(self):
        # Windows lets a running program be renamed: Move-Replace succeeds and
        # the old program runs on from the .bak; the check afterwards fails
        # the setup (1: it does; 2: an occupant that cannot be identified or
        # a failed scan; an undefined code; killed). Normal mode: nothing is
        # started again; `aitp migrate` does that once it is closed.
        for outcome in ("1", "2", "9", "kill"):
            with self.subTest(outcome=outcome):
                if self.log.exists():
                    self.log.unlink()
                if self.install.exists():
                    shutil.rmtree(self.install)
                self.install_old_with_running_proxies()
                environment = self.environment()
                environment["AITP_STUB_CHECK_AFTER"] = outcome
                result = self.run_setup(environment=environment)
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertEqual(self.installed().read_bytes(), self.current)
                self.assertEqual((self.install / self.previous).read_bytes(), self.old)
                self.assertEqual(self.actions(program=True), [self.stop_for_update_action(), self.check_action()])
                self.assertIn("The previous program still runs after the update (aitp __check-replaced exited with ",
                              output)
                if outcome != "kill":
                    self.assertIn("STUB check-replaced failed", output)
                # Only exit 1 (something runs it) names programs to close.
                if outcome == "1":
                    self.assertIn("Close the program it names (an aitp claude, aitp logs or aitp ui terminal", output)
                    self.assertIn("then run the setup command again.", output)
                else:
                    self.assertNotIn("Close the program", output)
                    self.assertIn("it could not check; see above). Run the setup command again.", output)
                self.assertIn("run the setup command again (it ends with aitp migrate)", output)
                self.assertEqual(self.leftovers(), [])

    def test_without_start_a_running_program_is_not_replaced(self):
        # -NoStart: the old loop stops only Claude and Codex; a program still
        # running from aitp.exe keeps it from being replaced, and the stopped
        # proxies are started again by the installed program.
        self.install_old_with_running_proxies()
        environment = self.environment()
        environment["AITP_STUB_CHECK_BEFORE"] = "1"
        result = self.run_setup(no_start=True, environment=environment)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertEqual(self.installed().read_bytes(), self.old)
        self.assertEqual(self.actions(program=True), [
            "1.2.2: --environment claude stop", "1.2.2: --environment codex stop", self.check_action(),
            "1.2.2: --environment claude start", "1.2.2: --environment codex start"])
        self.assertIn(f"Not replaced: {self.installed()} is still running (aitp __check-replaced exited with 1",
                      output)
        self.assertIn("STUB check-replaced failed", output)
        self.assertEqual(self.active(), ["active-claude", "active-codex"])
        self.assertEqual(self.leftovers(), [])

    def test_without_start_a_program_still_running_after_the_update_fails_it(self):
        self.install_old_with_running_proxies()
        environment = self.environment()
        environment["AITP_STUB_CHECK_AFTER"] = "1"
        result = self.run_setup(no_start=True, environment=environment)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertIn("The previous program still runs after the update", output)
        self.assertFalse(any("migrate" in action for action in self.actions()), self.actions())
        # The stopped proxies are started again (by the new program).
        self.assertEqual(self.actions(program=True)[-2:], [f"{VERSION}: --environment claude start",
                                                           f"{VERSION}: --environment codex start"])

    def test_old_programs_renamed_aside_are_removed(self):
        self.install_old_with_running_proxies()
        (self.install / ".aitp.replace.0123456789abcdef0123456789abcdef.bak").write_bytes(b"old")
        # Not a name setup writes: left alone.
        (self.install / ".aitp.replace.other.bak").write_bytes(b"other")
        self.assert_ok(self.run_setup())
        self.assertEqual(self.leftovers(), [".aitp.replace.other.bak"])

    def test_an_aside_program_is_kept_while_aitp_exe_is_missing(self):
        # An earlier replacement failed and could not move the old program
        # back: the .bak is the only copy and survives a failed setup.
        self.install.mkdir()
        aside = self.install / ".aitp.replace.0123456789abcdef0123456789abcdef.bak"
        aside.write_bytes(b"the only old program")
        environment = self.environment()
        environment["AITP_STUB_FAIL"] = "init"
        result = self.run_setup(environment=environment)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(aside.read_bytes(), b"the only old program")

    def test_without_start_a_failed_stop_replaces_nothing(self):
        # `stop` stopped the proxy but exits non-zero (or is killed): not
        # known to be stopped, so nothing is replaced and the installed
        # program starts again what was stopped.
        for outcome in ("1", "kill"):
            with self.subTest(outcome=outcome):
                if self.log.exists():
                    self.log.unlink()
                if self.install.exists():
                    shutil.rmtree(self.install)
                self.install_old_with_running_proxies()
                environment = self.environment()
                environment["AITP_STUB_STOP_RESULT"] = outcome
                result = self.run_setup(no_start=True, environment=environment)
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertIn("aitp --environment claude stop exited with ", output)
                self.assertIn("nothing was replaced", output)
                self.assertEqual(self.installed().read_bytes(), self.old)
                self.assertEqual(self.actions(program=True),
                                 ["1.2.2: --environment claude stop", "1.2.2: --environment claude start"])
                self.assertEqual(self.active(), ["active-claude", "active-codex"])
                self.assertEqual(self.leftovers(), [])

    def test_an_incomplete_stopped_line_is_not_started_again(self):
        # The program died while writing: only complete lines count.
        self.install_old_with_running_proxies()
        environment = self.environment()
        environment.update(AITP_STUB_STOP_FOR_UPDATE="1", AITP_STUB_STOP_LIMIT="1", AITP_STUB_STOP_TAIL="1")
        result = self.run_setup(environment=environment)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertEqual(self.actions(program=True), [self.stop_for_update_action(), self.restore_action("claude")])
        self.assertIn("ended in an incomplete line", output)
        self.assertEqual(self.installed().read_bytes(), self.old)

    def test_a_failed_replacement_puts_the_previous_program_back(self):
        # Move-Replace from the script itself, with a source that cannot be
        # moved: the old program is moved aside, the move into place fails.
        self.install.mkdir()
        self.installed().write_bytes(b"old program")
        script = HERE / "setup.ps1"
        result = self.powershell(
            "$errors = $null; $ast = [Management.Automation.Language.Parser]::ParseFile("
            f"{self.quote(str(script))}, [ref]$null, [ref]$errors); "
            "$function = $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] "
            "-and $node.Name -eq 'Move-Replace' }, $true) | Select-Object -First 1; "
            ". ([scriptblock]::Create($function.Extent.Text)); "
            f"Move-Replace {self.quote(str(self.install / 'missing.exe'))} {self.quote(str(self.installed()))} -Attempts 2")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the previous program is still installed", result.stderr)
        self.assertEqual(self.installed().read_bytes(), b"old program")
        self.assertEqual(self.leftovers(), [])

    def test_parses(self):
        result = self.powershell(
            "$errors = $null; $null = [Management.Automation.Language.Parser]::ParseFile("
            f"{self.quote(str(HERE / 'setup.ps1'))}, [ref]$null, [ref]$errors); "
            "if ($errors.Count) { throw ($errors | Out-String) }")
        self.assertEqual(result.returncode, 0, result.stderr)


for _shell in powershells():
    _name = "PowerShellSetupTests_" + "".join(c if c.isalnum() else "_" for c in Path(_shell).stem)
    globals()[_name] = type(_name, (PowerShellSetupTests, unittest.TestCase), {"shell": _shell})


class ScriptFormatTests(unittest.TestCase):
    def test_scripts_are_ascii_with_lf_line_ends(self):
        for name in ("setup.sh", "setup.ps1"):
            data = (HERE / name).read_bytes()
            self.assertTrue(data.isascii(), name)
            self.assertNotIn(b"\r", data, name)
            self.assertTrue(data.endswith(b"\n"), name)

    def test_setup_ps1_codex_and_grok_only_contract(self):
        text = (HERE / "setup.ps1").read_text(encoding="utf-8")
        # Piped `irm ... | iex` contract: no top-level script param() before Install-Aitp.
        before_install = text.split("function Install-Aitp", 1)[0]
        self.assertNotRegex(before_install, r"(?im)^\s*param\s*\(")
        # Switch declarations in Install-Aitp param().
        for switch in ("[switch]$CodexOnly", "[switch]$GrokOnly", "[switch]$GrokReplace"):
            self.assertIn(switch, text)
        # Pre-download validation matrix mirrors setup.sh.
        for message in (
            "-CodexOnly cannot be used with -InstallOnly.",
            "-GrokOnly cannot be used with -InstallOnly.",
            "-GrokReplace cannot be used with -InstallOnly.",
            "-CodexOnly cannot be used with -Codex.",
            "-CodexOnly cannot be used with -GrokOnly.",
            "-CodexOnly cannot be used with -GrokReplace.",
            "-CodexOnly cannot be used with -Antigravity.",
            "-CodexOnly cannot be used with -AntigravityOnly.",
            "-CodexOnly cannot be used with -AntigravityApiKey.",
            "-CodexOnly cannot be used with -AntigravityReplace.",
            "-GrokOnly cannot be used with -Codex.",
            "-GrokOnly cannot be used with -Antigravity.",
            "-GrokOnly cannot be used with -AntigravityOnly.",
            "-GrokOnly cannot be used with -AntigravityApiKey.",
            "-GrokOnly cannot be used with -AntigravityReplace.",
            "-GrokReplace requires -GrokOnly.",
        ):
            self.assertIn(message, text)
        # Stop-for-update includes default for GrokOnly and checkEnv covers codex/default.
        self.assertIn("$Antigravity -or $AntigravityOnly -or $GrokOnly", text)
        self.assertIn('$checkEnv = if ($CodexOnly) { "codex" } elseif ($GrokOnly -or $AntigravityOnly) { "default" } else { "claude" }', text)
        # Init execution and guidance.
        self.assertIn('@("init-codex", "--base-url", $BaseUrl, "--api-key", $key)', text)
        self.assertIn('@("init-grok", "--base-url", $BaseUrl, "--api-key", $key) + $replaceArg + $brief', text)
        self.assertIn("aitp --environment codex upstream-proxy http://host:port", text)
        self.assertIn("aitp --environment default upstream-proxy http://host:port", text)
        self.assertIn(
            "aitp --environment claude upstream-proxy http://host:port and aitp --environment default upstream-proxy http://host:port",
            text,
        )
        self.assertIn(
            "aitp upstream-proxy http://host:port and aitp --environment default upstream-proxy http://host:port",
            text,
        )
        self.assertIn("Next: aitp --environment codex start, then run aitp codex", text)
        self.assertIn("Next: aitp --environment default start, then run grok (new terminals) or aitp grok", text)
        self.assertIn("Next: run grok (new terminals) or aitp grok", text)
        # API key prompt guard must remain `if (-not $AntigravityOnly)` (not altered by codex/grok init).
        self.assertIn('Read-Host -AsSecureString "API key for $BaseUrl"', text)


if __name__ == "__main__":
    unittest.main()
