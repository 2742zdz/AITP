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
import shutil
import subprocess
import sys
import tempfile
import threading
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

# The stub keeps which proxies run as files active-<environment> in
# AITP_STUB_STATE: `status` reports them, `stop`/`start` change them, `init`
# (claude) and `init-codex` (codex) start theirs unless AITP_SKIP_START=1.
# AITP_STUB_FAIL=<command> makes that command fail. Calls other than
# `status` are logged.
STUB_SH = """#!/bin/sh
# aitp test stub {version} {variant}
if [ "$1" = --version ]; then echo "aitp {version}"; exit 0; fi
environment=claude
command="$1"
if [ "$1" = --environment ]; then environment="$2"; command="$3"; fi
[ "$command" != init-codex ] || environment=codex
state="${{AITP_STUB_STATE:-}}"
if [ "$command" = status ]; then
  if [ -n "$state" ] && [ -e "$state/active-$environment" ]; then echo "service active: yes"; else echo "service active: no"; fi
  exit 0
fi
[ -z "${{AITP_STUB_ENV_LOG:-}}" ] || printf 'proxy=%s download_proxy=%s\n' "${{proxy-unset}}" "${{download_proxy-unset}}" >> "$AITP_STUB_ENV_LOG"
{{
  echo "--- call"
  echo "AITP_BINARY_UPDATED=${{AITP_BINARY_UPDATED-unset}}"
  echo "AITP_SKIP_START=${{AITP_SKIP_START-unset}}"
  for argument in "$@"; do printf 'arg=%s\\n' "$argument"; done
}} >> "$AITP_STUB_LOG"
[ "${{AITP_STUB_FAIL:-}}" != "$command" ] || exit 3
if [ -n "$state" ]; then
  case "$command" in
    stop) rm -f "$state/active-$environment" ;;
    start) : > "$state/active-$environment" ;;
    init|init-codex) [ "${{AITP_SKIP_START:-}}" = 1 ] || : > "$state/active-$environment" ;;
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
        if (command == "init-codex") environment = "codex";
        string state = Environment.GetEnvironmentVariable("AITP_STUB_STATE") ?? "";
        string active = state.Length > 0 ? Path.Combine(state, "active-" + environment) : "";
        if (command == "status") {{
            Console.WriteLine(active.Length > 0 && File.Exists(active) ? "service active: yes" : "service active: no");
            return 0;
        }}
        var log = new StringBuilder();
        log.Append("--- call\\n");
        log.Append("AITP_BINARY_UPDATED=" + (Environment.GetEnvironmentVariable("AITP_BINARY_UPDATED") ?? "unset") + "\\n");
        log.Append("AITP_SKIP_START=" + (Environment.GetEnvironmentVariable("AITP_SKIP_START") ?? "unset") + "\\n");
        foreach (var argument in args) log.Append("arg=" + argument + "\\n");
        File.AppendAllText(Environment.GetEnvironmentVariable("AITP_STUB_LOG"), log.ToString(), new UTF8Encoding(false));
        if (Environment.GetEnvironmentVariable("AITP_STUB_FAIL") == command) return 3;
        if (active.Length > 0) {{
            if (command == "stop") {{ File.Delete(active); Console.WriteLine("STUB proxy stopped " + environment); }}
            else if (command == "start") File.WriteAllText(active, "");
            else if ((command == "init" || command == "init-codex") && Environment.GetEnvironmentVariable("AITP_SKIP_START") != "1") File.WriteAllText(active, "");
        }}
        return 0; // {variant}
    }}
}}
"""


def stub(directory: Path, version: str, variant: str = "") -> bytes:
    """A stub program of at least 1 MiB reporting `version`."""
    if WINDOWS:
        source = directory / f"stub-{version}{variant}.cs"
        output = directory / f"stub-{version}{variant}.exe"
        source.write_text(STUB_CS.format(version=version, variant=variant), encoding="utf-8")
        subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "Add-Type -OutputType ConsoleApplication -OutputAssembly $env:STUB_OUTPUT "
             "-TypeDefinition ([IO.File]::ReadAllText($env:STUB_SOURCE))"],
            env=dict(os.environ, STUB_SOURCE=str(source), STUB_OUTPUT=str(output)), check=True,
        )
        data = output.read_bytes()
        return data + b"\0" * max(0, PADDING - len(data))
    text = STUB_SH.format(version=version, variant=variant)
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
        self.top = Path(self.temporary.name)
        self.home = self.top / "home"
        self.home.mkdir()
        self.install = self.top / "install dir"
        self.log = self.top / "stub.log"
        self.state = self.top / "state"
        self.state.mkdir()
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
                           NO_PROXY="*", no_proxy="*",
                           AITP_SETUP_RELEASES_URL=self.mirror.releases)
        return environment

    def calls(self) -> list[list[str]]:
        if not self.log.exists():
            return []
        calls = []
        for line in self.log.read_text(encoding="utf-8").splitlines():
            if line == "--- call":
                calls.append([])
            else:
                calls[-1].append(line)
        return calls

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

    # -- cases --

    def test_happy_path_then_up_to_date(self):
        self.assert_ok(self.run_setup())
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertEqual(self.calls(), [self.init_call("1", "")])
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
        self.assertIn("Done: Claude Code now goes through the AITP local proxy.", result.stderr)
        self.assertEqual(self.mirror.requests, ["/releases/latest/download/aitp-manifest.json",
                                                f"/releases/download/v{VERSION}/aitp-manifest.json"])
        self.assertEqual(self.calls()[-1], self.init_call("0", ""))

    def test_the_default_output_is_a_short_summary(self):
        result = self.run_setup()
        self.assert_ok(result)
        lines = [line for line in result.stderr.splitlines() if line]
        self.assertEqual(lines[0], f"Installing AITP {VERSION} ...")
        self.assertIn("Done: Claude Code now goes through the AITP local proxy.", lines)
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
                     f"installed aitp {VERSION}", "Done: Claude Code now goes through the AITP local proxy."):
            self.assertIn(step, result.stderr)
        self.assertNotIn(f"Installing AITP {VERSION} ...", result.stderr)
        self.assertEqual(self.calls(), [self.init_call("1", "", brief=False)])

    def test_one_line_contract(self):
        result = self.run_contract()
        self.assert_ok(result)
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertEqual(self.calls(), [self.init_call("1", "")])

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
            self.assertEqual(self.calls()[-1][2:], self.init_call("1", "", base)[2:])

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
        self.assertEqual(self.calls()[-1], self.init_call("1", ""))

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
        self.assertEqual(self.calls()[-1], self.init_call("1", "", brief=False))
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
        self.assertEqual(self.calls(), [self.init_call("0", "", brief=False)])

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
        self.assertEqual(self.calls(), [self.init_call("1", "")])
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
                  codex=False, install_only=False, environment=None, verbose=False, proxy=None):
        arguments = [self.bash, str(HERE / "setup.sh"), "--install-dir", str(self.install)]
        if base is not None:
            arguments += ["--base-url", base]
        if key is not None:
            arguments += ["--api-key", key]
        if download_base:
            arguments += ["--download-base", download_base]
        if proxy is not None:
            arguments += ["--proxy", proxy]
        arguments += ["--no-start"] * no_start + ["--codex"] * codex + ["--install-only"] * install_only
        arguments += ["--verbose"] * verbose
        return subprocess.run(arguments, env=environment or self.environment(), capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=120)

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
            self.assertEqual(environment_log.read_text(encoding="utf-8"),
                             "proxy=caller-value download_proxy=unset\n", options)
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
        self.assertEqual(self.calls(), [self.init_call("0", "")])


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
                  codex=False, install_only=False, environment=None, verbose=False, proxy=None):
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
            prefix = "$testProxy = $env:TEST_PROXY; Remove-Item Env:TEST_PROXY; "
            parts += ["-Proxy", "$testProxy"]
            environment = dict(environment or self.environment(), TEST_PROXY=proxy)
        parts += ["-NoStart"] * no_start + ["-Codex"] * codex + ["-InstallOnly"] * install_only
        parts += ["-Verbose"] * verbose
        return self.powershell(prefix + " ".join(parts), environment)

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
        self.assertEqual(self.calls(), [self.init_call("1", "")])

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
            "Done: Claude Code now goes through the AITP local proxy.",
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

    def test_install_aitp_help(self):
        result = self.powershell(f"irm {self.setup_url()} | iex; Install-Aitp -Help")
        self.assert_ok(result)
        self.assertIn("Usage: Install-Aitp -BaseUrl URL -ApiKey KEY", result.stdout + result.stderr)
        self.assertFalse(self.installed().exists())

    def powershell(self, command: str, environment=None):
        environment = dict(environment or self.environment())
        environment["TEST_KEY"] = KEY
        # A failure must fail the process (a thrown error, never `exit`).
        script = f"$ErrorActionPreference = 'Stop'; try {{ {command} }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); [Environment]::Exit(1) }}"
        return subprocess.run([self.shell, "-NoProfile", "-NonInteractive", "-Command", script], env=environment,
                              capture_output=True, text=True, encoding="utf-8", errors="replace",
                              stdin=subprocess.DEVNULL, timeout=180)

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

    def actions(self) -> list[str]:
        return [" ".join(line[4:] for line in call if line.startswith("arg="))
                for call in self.calls()]

    def test_running_proxies_are_stopped_and_started_again(self):
        self.install_old_with_running_proxies()
        result = self.run_setup()
        self.assert_ok(result)
        # The replaced program's own `stop` output is not shown on success.
        self.assertNotIn("STUB proxy stopped", result.stdout + result.stderr)
        self.assertEqual(self.installed().read_bytes(), self.current)
        self.assertEqual(self.actions()[:2], ["--environment claude stop", "--environment codex stop"])
        self.assertTrue(self.actions()[2].startswith("init "))
        # init starts the Claude proxy; the Codex one is started again.
        self.assertEqual(self.actions()[3:], ["--environment codex start"])
        self.assertEqual(sorted(path.name for path in self.state.iterdir()), ["active-claude", "active-codex"])

    def test_no_start_with_a_running_proxy_reports_it_running(self):
        # The proxy stopped to replace the program is started again, so the
        # summary does not tell the user to start it.
        self.install_old_with_running_proxies()
        result = self.run_setup(no_start=True)
        self.assert_ok(result)
        self.assertIn("Done: Claude Code now goes through the AITP local proxy.", result.stderr)
        self.assertNotIn("setup did not start it", result.stderr)
        self.assertEqual(sorted(path.name for path in self.state.iterdir()), ["active-claude", "active-codex"])

    def test_no_start_with_a_failed_restart_tells_to_start_it(self):
        self.install_old_with_running_proxies()
        environment = self.environment()
        environment["AITP_STUB_FAIL"] = "start"
        result = self.run_setup(no_start=True, environment=environment)
        self.assert_ok(result)
        self.assertEqual(result.stderr.count("warning: aitp --environment claude start exited with 3"), 1)
        self.assertIn("setup did not start it", result.stderr)
        self.assertIn("Next: aitp --environment claude start, then run claude", result.stderr)

    def test_a_failed_setup_starts_the_stopped_proxies_again(self):
        self.install_old_with_running_proxies()
        environment = self.environment()
        environment["AITP_STUB_FAIL"] = "init"
        result = self.run_setup(environment=environment)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("aitp init failed", result.stderr)
        self.assertNotIn(KEY, result.stdout + result.stderr)
        self.assertEqual(self.actions()[-2:], ["--environment claude start", "--environment codex start"])
        self.assertEqual(sorted(path.name for path in self.state.iterdir()), ["active-claude", "active-codex"])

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


if __name__ == "__main__":
    unittest.main()
