#!/usr/bin/env python3
"""Field gate 2: `aitp ui` in Edge (Windows) or Safari (macOS) over WebDriver.

Standard library only; run with ``python3 -I`` (Windows: ``python -X utf8 -I``).
A small W3C WebDriver client drives the browser through its driver program
(``msedgedriver`` / ``safaridriver``) against an isolated `aitp ui`, with the
scenarios of ``scripts/ui_browser_test.js`` that do not need request
interception:

1. launch file -> page -> session exchange: the page logs in, the address
   bar shows no code, the code is refused a second time (``code_gone``);
2. add a provider through the form: saved with its key, the page shows only
   ``****`` and the last four characters;
3. test connection on it: the Gateway receives the new provider's key;
4. switch to it (confirmation dialog): the store's active profile and
   ``aitp profile list`` agree;
5. model mapping through the dialog (Opus -> a model name): saved in the
   profile;
6. reload ends the session: dead page, no login form;
7. a new `aitp ui`: code-entry fallback logs in;
8. a key typed into the provider dialog, then the process stops: the page
   is dead, every input empty and disabled.

The workspace is the one of ``scripts/e2e`` (throwaway HOME / USERPROFILE /
LOCALAPPDATA / APPDATA / AITP_HOME / CLAUDE_CONFIG_DIR / CODEX_HOME, proxy
variables removed, ``AITP_UPSTREAM_PROXY=direct``, ``AITP_SKIP_START=1``, a
mock Gateway, a foreground proxy started and stopped here). The browser runs
with a throwaway profile in the workspace (Edge: headless).

How `aitp ui` is started:

* Linux / macOS: as in ``ui_browser_test.js``, opener shims first on PATH
  record the launch file's path (no browser starts by itself); the browser
  under test opens that file.
* Windows: the opener is ShellExecuteW and cannot be intercepted (it would
  open the user's default browser with the real profile), so `aitp ui
  --no-open` runs in a pseudo console (ConPTY) and prints the address and
  the code as in a terminal. The launch file of scenario 1 is then written
  here with the same HTML `aitp ui` writes (``src/ui/launch.rs``,
  ``html()``); the browser's part (file -> meta refresh -> page -> exchange)
  is the same, `aitp ui`'s own launch file is not.

Usage:
  ui_webdriver.py --aitp PATH --browser edge --driver <msedgedriver.exe> [--edge <msedge.exe>] [--keep]
  ui_webdriver.py --aitp PATH --browser safari [--driver /usr/bin/safaridriver] [--keep]

Exit status: 0 every check passed and the cleanup succeeded; 1 a check
failed; 2 setup error (driver or browser did not start, unsafe
environment); 3 checks passed, cleanup failed; 4 passed, cleanup not
verifiable (macOS, Windows; as scripts/e2e).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import shutil
import socket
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

CODE_RE = re.compile(r"[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}")
# Logged in and the selected environment shown (not still waiting for its first snapshot).
LOGGED_IN = "const s = document.getElementById('strip'); const v = document.getElementById('main').dataset.view; return Boolean(s && !s.hidden && document.querySelector('.brand') && v && v !== 'pending');"
DEAD_TEXT = "const v = document.getElementById('dead'); return v && !v.hidden ? v.innerText : '';"


def by_text(selector: str, text: str) -> str:
    return f"[...document.querySelectorAll({json.dumps(selector)})].find((n) => n.textContent.includes({json.dumps(text)}))"


def click_later(expression: str) -> str:
    # Clicked after the script returned: a confirm() it opens is handled by
    # the session's prompt behaviour ("accept"), not inside this command.
    return f"const n = {expression}; if (!n) throw new Error('missing'); setTimeout(() => n.click(), 0); return true;"


def wait_for(what: str, check, timeout: float = 20.0):
    deadline = time.monotonic() + timeout
    last = None
    while True:
        try:
            value = check()
            if value:
                return value
        except Exception as error:  # noqa: BLE001 - evidence only
            last = error
        if time.monotonic() > deadline:
            raise TimeoutError(f"timed out waiting for {what}" + (f" (last error: {last})" if last else ""))
        time.sleep(0.2)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# ------------------------------------------------------------ WebDriver


class WebDriverError(RuntimeError):
    pass


class WebDriver:
    """W3C WebDriver (classic) over HTTP to a driver on 127.0.0.1."""

    def __init__(self, port: int) -> None:
        self.port = port
        self.session = None

    def call(self, method: str, path: str, body=None, timeout: float = 60):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        data = None if body is None else json.dumps(body).encode()
        conn.request(method, path, body=data, headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        raw = response.read()
        conn.close()
        try:
            value = json.loads(raw or b"{}").get("value")
        except ValueError:
            raise WebDriverError(f"{method} {path}: HTTP {response.status} {raw[:200]!r}") from None
        if response.status != 200:
            error = value.get("error") if isinstance(value, dict) else value
            message = value.get("message", "") if isinstance(value, dict) else ""
            raise WebDriverError(f"{method} {path}: {error}: {message[:300]}")
        return value

    def start(self, capabilities: dict) -> dict:
        value = self.call("POST", "/session", {"capabilities": {"alwaysMatch": capabilities}}, timeout=120)
        self.session = value["sessionId"]
        return value.get("capabilities", {})

    def s(self, method: str, path: str, body=None, timeout: float = 60):
        return self.call(method, f"/session/{self.session}{path}", body, timeout)

    def navigate(self, url: str) -> None:
        self.s("POST", "/url", {"url": url})

    def url(self) -> str:
        return self.s("GET", "/url")

    def refresh(self) -> None:
        self.s("POST", "/refresh", {})

    def js(self, script: str, *args):
        return self.s("POST", "/execute/sync", {"script": script, "args": list(args)})

    def quit(self) -> None:
        if self.session:
            try:
                self.s("DELETE", "", timeout=30)
            finally:
                self.session = None


# ------------------------------------------------- aitp ui in a terminal


class WindowsPty:
    """A program in a pseudo console (ConPTY, Windows 10 1809+): it sees a
    terminal, and its output is read here."""

    def __init__(self, argv: list[str], env: dict, cwd: Path) -> None:
        import ctypes
        from ctypes import wintypes as wt

        self.ctypes = ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k32 = k32

        class COORD(ctypes.Structure):
            _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

        class STARTUPINFOW(ctypes.Structure):
            _fields_ = [
                ("cb", wt.DWORD), ("lpReserved", wt.LPWSTR), ("lpDesktop", wt.LPWSTR), ("lpTitle", wt.LPWSTR),
                ("dwX", wt.DWORD), ("dwY", wt.DWORD), ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD),
                ("dwXCountChars", wt.DWORD), ("dwYCountChars", wt.DWORD), ("dwFillAttribute", wt.DWORD),
                ("dwFlags", wt.DWORD), ("wShowWindow", wt.WORD), ("cbReserved2", wt.WORD),
                ("lpReserved2", ctypes.c_void_p), ("hStdInput", wt.HANDLE), ("hStdOutput", wt.HANDLE),
                ("hStdError", wt.HANDLE),
            ]

        class STARTUPINFOEXW(ctypes.Structure):
            _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]

        class PROCESS_INFORMATION(ctypes.Structure):
            _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE), ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD)]

        k32.CreatePipe.argtypes = [ctypes.POINTER(wt.HANDLE), ctypes.POINTER(wt.HANDLE), ctypes.c_void_p, wt.DWORD]
        k32.CreatePseudoConsole.argtypes = [COORD, wt.HANDLE, wt.HANDLE, wt.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        k32.CreatePseudoConsole.restype = ctypes.c_long
        k32.ClosePseudoConsole.argtypes = [ctypes.c_void_p]
        k32.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.POINTER(ctypes.c_size_t)]
        k32.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
        k32.CreateProcessW.argtypes = [wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p]
        k32.ReadFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
        k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
        k32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
        k32.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
        k32.CloseHandle.argtypes = [wt.HANDLE]
        k32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]

        def check(ok, what):
            if not ok:
                raise OSError(ctypes.get_last_error(), f"{what} failed")

        in_read, in_write, out_read, out_write = wt.HANDLE(), wt.HANDLE(), wt.HANDLE(), wt.HANDLE()
        check(k32.CreatePipe(ctypes.byref(in_read), ctypes.byref(in_write), None, 0), "CreatePipe")
        check(k32.CreatePipe(ctypes.byref(out_read), ctypes.byref(out_write), None, 0), "CreatePipe")
        self.hpc = ctypes.c_void_p()
        result = k32.CreatePseudoConsole(COORD(160, 40), in_read, out_write, 0, ctypes.byref(self.hpc))
        if result != 0:
            raise OSError(f"CreatePseudoConsole: HRESULT {result & 0xFFFFFFFF:#x}")
        k32.CloseHandle(in_read)
        k32.CloseHandle(out_write)
        self.in_write, self.out_read = in_write, out_read
        size = ctypes.c_size_t()
        k32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        self.attrs = ctypes.create_string_buffer(size.value)
        check(k32.InitializeProcThreadAttributeList(self.attrs, 1, 0, ctypes.byref(size)), "InitializeProcThreadAttributeList")
        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016
        check(k32.UpdateProcThreadAttribute(self.attrs, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, self.hpc,
                                            ctypes.sizeof(ctypes.c_void_p), None, None), "UpdateProcThreadAttribute")
        info = STARTUPINFOEXW()
        info.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        # Null standard handles: the child attaches to the pseudo console
        # (without this it inherits this process's redirected handles).
        info.StartupInfo.dwFlags = 0x00000100  # STARTF_USESTDHANDLES
        info.lpAttributeList = ctypes.cast(self.attrs, ctypes.c_void_p)
        block = "".join(f"{k}={v}\0" for k, v in sorted(env.items(), key=lambda item: item[0].upper())) + "\0"
        env_buffer = ctypes.create_unicode_buffer(block, len(block))
        command = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
        self.pi = PROCESS_INFORMATION()
        EXTENDED_STARTUPINFO_PRESENT, CREATE_UNICODE_ENVIRONMENT = 0x00080000, 0x00000400
        check(k32.CreateProcessW(None, command, None, None, False, EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                                 env_buffer, str(cwd), ctypes.byref(info), ctypes.byref(self.pi)), "CreateProcessW")
        self.pid = self.pi.dwProcessId
        self.closed = False
        self.chunks: list[bytes] = []
        self.lock = threading.Lock()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        ctypes = self.ctypes
        buffer = ctypes.create_string_buffer(4096)
        got = ctypes.c_ulong()
        while self.k32.ReadFile(self.out_read, buffer, 4096, ctypes.byref(got), None) and got.value:
            with self.lock:
                self.chunks.append(buffer.raw[: got.value])

    def text(self) -> str:
        with self.lock:
            raw = b"".join(self.chunks).decode("utf-8", "replace")
        return re.sub(r"\x1b\][^\x07]*\x07|\x1b\[[0-9;?]*[ -/]*[@-~]|\r", "", raw)

    def exited(self) -> bool:
        return self.k32.WaitForSingleObject(self.pi.hProcess, 0) == 0

    def stop(self) -> bool:
        """Terminates the program; True when it is gone. The handles are
        closed only once it is gone (a second call retries the wait)."""
        if self.closed:
            return True
        if not self.exited():
            self.k32.TerminateProcess(self.pi.hProcess, 1)
        if self.k32.WaitForSingleObject(self.pi.hProcess, 10000) != 0:
            return False
        self.k32.ClosePseudoConsole(self.hpc)
        self.reader.join(5)
        for handle in (self.in_write, self.out_read, self.pi.hProcess, self.pi.hThread):
            self.k32.CloseHandle(handle)
        self.k32.DeleteProcThreadAttributeList(self.attrs)
        self.closed = True
        return True


class Ui:
    """One `aitp ui` process: its port, its code and (Unix) its launch file."""

    def __init__(self, ws: e2e.Workspace, aitp: str, cleanup: e2e.Cleanup) -> None:
        self.launch: Path | None = None
        self.pty = self.proc = None
        if e2e.IS_WINDOWS:
            self.pty = WindowsPty([aitp, "ui", "--no-open"], ws.env(AITP_SKIP_START="1"), ws.work)
            cleanup.push("aitp ui (pseudo console)", self.stop, self)
            text = wait_for("aitp ui to print its address and code", lambda: (
                lambda t: t if CODE_RE.search(t) and re.search(r"http://127\.0\.0\.1:\d+/", t) else None)(self.pty.text()))
            self.code = CODE_RE.search(text).group(0)
            self.port = int(re.search(r"http://127\.0\.0\.1:(\d+)/", text).group(1))
            return
        opened = ws.root / "opened.log"
        opened.unlink(missing_ok=True)
        self.log = ws.root / f"ui-{uuid.uuid4().hex[:6]}.log"
        with open(self.log, "wb") as log:
            self.proc = cleanup.spawn("aitp ui", [aitp, "ui"], env=ws.env(AITP_SKIP_START="1"), cwd=ws.work,
                                      stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        self.cleanup = cleanup
        self.port = wait_for("aitp ui to print its address", lambda: (
            lambda m: int(m.group(1)) if m else None)(re.match(r"http://127\.0\.0\.1:(\d+)/", self.log.read_text(errors="replace"))))
        self.launch = Path(wait_for("the launch file", lambda: opened.exists() and opened.read_text().strip().splitlines()[-1]))
        self.code = self.launch.read_text(encoding="utf-8").split("#k=", 1)[1].split('"', 1)[0]

    def stop(self) -> None:
        if self.pty is not None:
            if not self.pty.stop():
                raise RuntimeError(f"aitp ui (pid {self.pty.pid}) still runs")
            self.pty = None
        elif self.proc is not None:
            self.cleanup.stop_group("aitp ui", self.proc)
            self.cleanup.forget(self.proc)
            self.proc = None


def exchange_status(port: int, code: str) -> str:
    """A direct exchange attempt as the page makes it: "401 code_gone" once used."""
    origin = f"http://127.0.0.1:{port}"

    def post(path, body):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("POST", path, body=json.dumps(body).encode(), headers={"Origin": origin, "Content-Type": "application/json"})
        response = conn.getresponse()
        data = json.loads(response.read() or b"null")
        conn.close()
        return response.status, data

    def b64(raw):
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    nonce = b64(os.urandom(32))
    status, hello = post("/api/hello", {"nonce": nonce})
    if status != 200:
        return f"hello {status}"
    proof = b64(hmac.new(code.replace("-", "").upper().encode(), f"aitp-ui-code\n{hello['challenge']}\n{nonce}".encode(), hashlib.sha256).digest())
    status, data = post("/api/session", {"nonce": nonce, "challenge": hello["challenge"], "proof": proof})
    return f"{status} {(data or {}).get('error')}"


# --------------------------------------------------------------- browser


def start_browser(args, ws: e2e.Workspace, cleanup: e2e.Cleanup) -> tuple[WebDriver, str]:
    port = free_port()
    log = open(ws.root / "driver.log", "wb")
    if args.browser == "edge":
        argv = [args.driver, f"--port={port}"]
    else:
        argv = [args.driver, "-p", str(port)]
    cleanup.spawn("webdriver", argv, env=ws.env(), cwd=ws.work, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    log.close()
    driver = WebDriver(port)
    wait_for("the driver to listen", lambda: driver.call("GET", "/status", timeout=5) is not None, 30)
    if args.browser == "edge":
        options = {"args": ["--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-sync",
                            "--disable-features=msEdgeSidebarV2,EdgeCollections", f"--user-data-dir={ws.root / 'edge-profile'}"]}
        if args.edge:
            options["binary"] = args.edge
        caps = {"browserName": "MicrosoftEdge", "ms:edgeOptions": options, "unhandledPromptBehavior": "accept"}
    else:
        caps = {"browserName": "safari", "unhandledPromptBehavior": "accept"}
    got = driver.start(caps)
    cleanup.push("webdriver session", driver.quit)
    return driver, f"{got.get('browserName')} {got.get('browserVersion')} on {got.get('platformName')}"


class Results:
    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str]] = []

    def check(self, name: str, run) -> bool:
        try:
            evidence = run() or ""
            self.rows.append(("PASS", name, str(evidence)))
            print(f"[PASS] {name}" + (f"\n       {evidence}" if evidence else ""), flush=True)
            return True
        except Exception as error:  # noqa: BLE001 - reported as a failure
            self.rows.append(("FAIL", name, f"{type(error).__name__}: {error}"))
            print(f"[FAIL] {name}\n       {type(error).__name__}: {error}", flush=True)
            return False


def run(args, cleanup: e2e.Cleanup, base: Path) -> int:
    results = RESULTS
    key_a = f"sk-field-ui-A-{uuid.uuid4().hex}"
    key_b = f"sk-field-ui-B-{uuid.uuid4().hex}"
    gateway = e2e.Gateway("A", base, cleanup, [key_a, key_b])
    ws = e2e.Workspace(base, "ui", cleanup, "foreground")
    if e2e.IS_WINDOWS:
        # Python 3.12.4+ creates mkdir(mode=0o700) directories with a
        # protected ACL that also grants OWNER RIGHTS (S-1-3-4); `aitp ui`
        # counts that as "modifiable by others" and shows only the repair
        # page. Inherit the user profile's ACL instead, as a real home does.
        reset = subprocess.run(["icacls", str(base), "/reset", "/t", "/q"], capture_output=True, text=True, errors="replace")
        if reset.returncode != 0:
            raise e2e.HarnessError(f"icacls /reset failed: {reset.stdout}{reset.stderr}")
    if shutil.which("aitp", path=ws.env()["PATH"]):
        raise e2e.HarnessError("an aitp is on the sanitized PATH")
    aitp = str(base / ("aitp.exe" if e2e.IS_WINDOWS else "aitp"))
    shutil.copy2(args.aitp, aitp)
    print(f"aitp: {aitp} ({e2e.file_sha256(aitp)[:16]}…, {ws.aitp(aitp, '--version').stdout.strip()})")
    ws.init(aitp, gateway.url, key_a)
    ws.start_foreground(aitp)

    def store() -> dict:
        return json.loads((ws.aitp_home / "providers.json").read_text(encoding="utf-8"))

    try:
        driver, browser = start_browser(args, ws, cleanup)
    except Exception as error:
        raise e2e.HarnessError(f"the browser did not start over WebDriver: {error}") from error
    print(f"browser: {browser}")
    ui = Ui(ws, aitp, cleanup)
    print(f"aitp ui: port {ui.port}" + (f", launch file {ui.launch.name}" if ui.launch else ", --no-open in a pseudo console"))

    def logged_in():
        return driver.js(LOGGED_IN)

    def click(expression: str) -> None:
        """Waits for the element (rendering follows the snapshot), then clicks it."""
        wait_for(f"element {expression[:60]}", lambda: driver.js(f"const n = {expression}; return Boolean(n && !n.disabled);"))
        driver.js(click_later(expression))

    def launch_login():
        if ui.launch is None:  # Windows: the same HTML aitp writes (launch.rs html())
            ldir = Path(tempfile.mkdtemp(prefix="ui-launch-", dir=ws.root))
            launch = ldir / "ui-launch-field.html"
            launch.write_text(
                "<!doctype html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\">"
                f"<meta http-equiv=\"refresh\" content=\"0;url=http://127.0.0.1:{ui.port}/#k={ui.code}\"><title>AITP</title></head>"
                "<body><p>正在打开 AITP 管理页…</p></body></html>\n", encoding="utf-8")
            how = "launch file written by the harness (same HTML as aitp's)"
        else:
            launch, how = ui.launch, "aitp's own launch file"
        driver.navigate(launch.as_uri())
        wait_for("the page logged in from the launch file", logged_in, 30)
        href = driver.url()
        if href != f"http://127.0.0.1:{ui.port}/":
            raise AssertionError(f"address bar: {CODE_RE.sub('<code>', href)}")
        status = exchange_status(ui.port, ui.code)
        if status != "401 code_gone":
            raise AssertionError(f"the code a second time: {status}")
        return f"{how}; address bar {href}; the code again -> {status}"

    if not results.check("launch file -> page -> session exchange", launch_login):
        driver.quit()
        return finish(results, cleanup)

    def add_provider():
        click(by_text(".tab", "服务商"))
        click(by_text("button", "新增服务商"))
        wait_for("the provider dialog", lambda: driver.js("return document.getElementById('dlg-provider').open"))
        driver.js("""document.getElementById('f-name').value = 'field-b';
            document.getElementById('f-url').value = arguments[0];
            document.getElementById('f-cred').value = arguments[1];
            setTimeout(() => document.querySelector('#dlg-provider form').requestSubmit(), 0); return true;""", gateway.url, key_b)
        wait_for("the dialog to close after saving", lambda: not driver.js("return document.getElementById('dlg-provider').open"))
        saved = [p for p in store()["providers"] if p["name"] == "field-b"]
        assert saved and saved[0]["credential"] == key_b, "not saved with the key"
        text = driver.js("return document.body.innerText")
        assert key_b not in text, "the key is shown"
        wait_for("the key tail shown", lambda: f"****{key_b[-4:]}" in driver.js("return document.body.innerText"))
        return f"saved; the page shows ****{key_b[-4:]} only"

    def test_connection():
        mark = len(gateway.records())
        click(by_text(".rail-item", "field-b"))
        wait_for("the provider dialog", lambda: driver.js("return document.getElementById('dlg-provider').open"))
        click("document.getElementById('btn-test')")
        text = wait_for("the test result", lambda: (lambda t: t if ("连接正常" in t or "模型列表正常" in t) else None)(
            driver.js("return document.getElementById('dlg-provider').innerText")), 30)
        assert key_b not in text
        click(by_text("#dlg-provider button", "取消"))
        wait_for("the dialog closed", lambda: not driver.js("return document.getElementById('dlg-provider').open"))
        new = [r for r in gateway.records()[mark:] if r["event"] == "request"]
        if not new or any(e2e.auth_hash_of(r) != e2e.key_hash(key_b) for r in new):
            raise AssertionError(f"the test did not reach the Gateway with field-b's key: {[e2e.gateway_evidence(r) for r in new]}")
        line = next((line for line in text.splitlines() if "正常" in line), "")
        return f"{line.strip()}; {len(new)} request(s) at the Gateway, all with field-b's key"

    def switch():
        click(by_text(".tab", "配置"))
        click(by_text(".rail-item", "field-b"))
        wait_for("the switch button", lambda: driver.js("const b = document.getElementById('switch-btn'); return Boolean(b && !b.disabled)"))
        click("document.getElementById('switch-btn')")
        wait_for("the switch confirmation", lambda: driver.js("return document.getElementById('dlg-switch').open"))
        click("document.querySelector('#dlg-switch button[value=\"ok\"]')")
        profile = next(p for p in store()["profiles"] if p["name"] == "field-b")
        wait_for("the switch saved", lambda: store()["active"]["claude"] == profile["id"])
        wait_for("the result shown", lambda: "切换到「field-b」" in driver.js("return document.body.innerText"))
        listed = json.loads(ws.aitp(aitp, "profile", "list", "--json").stdout)
        active = [p["name"] for p in listed["profiles"] if p["active"]]
        assert active == ["field-b"], f"aitp profile list: {active}"
        strip = wait_for("the status bar", lambda: (lambda t: t if "field-b" in t else None)(driver.js("return document.getElementById('strip').innerText")))
        return f"store and `aitp profile list` active = field-b; status bar: {' '.join(strip.split())[:160]}"

    def mapping():
        wait_for("the mapping button", lambda: driver.js("const b = document.getElementById('mapping-btn'); return Boolean(b && !b.disabled)"))
        click("document.getElementById('mapping-btn')")
        wait_for("the mapping dialog", lambda: driver.js("return document.getElementById('dlg-mapping').open"))
        driver.js("""const s = document.getElementById('m-choice-opus'); s.value = 'model'; s.dispatchEvent(new Event('change'));
            document.getElementById('m-model-opus').value = 'field-model';
            setTimeout(() => document.querySelector('#dlg-mapping form').requestSubmit(), 0); return true;""")
        wait_for("the dialog to close after saving", lambda: not driver.js("return document.getElementById('dlg-mapping').open"))
        profile = next(p for p in store()["profiles"] if p["name"] == "field-b")
        assert profile["tiers"]["opus"]["model"] == "field-model", profile.get("tiers")
        wait_for("the tier row", lambda: driver.js("return document.querySelector('#tier-table tr[data-tier=\"opus\"]').innerText.includes('field-model')"))
        return "profile field-b: opus -> field-model"

    def reload_dead():
        driver.refresh()
        text = wait_for("dead after reload", lambda: (lambda t: t if "页面已刷新" in t else None)(driver.js(DEAD_TEXT)))
        assert not driver.js("return Boolean(document.getElementById('code'))"), "a login form after reload"
        return " ".join(text.split())[:120]

    results.check("add a provider through the form", add_provider)
    results.check("test connection on it", test_connection)
    results.check("switch to it (confirmation dialog)", switch)
    results.check("model mapping through the dialog", mapping)
    results.check("reload ends the session (no login form)", reload_dead)
    ui.stop()
    cleanup.forget(ui)

    ui2 = Ui(ws, aitp, cleanup)

    def code_entry():
        driver.navigate(f"http://127.0.0.1:{ui2.port}/")
        wait_for("code entry", lambda: driver.js("return Boolean(document.getElementById('code'))"))
        driver.js("const i = document.getElementById('code'); i.value = arguments[0]; setTimeout(() => i.form.requestSubmit(), 0); return true;", ui2.code)
        wait_for("logged in from the typed code", logged_in)

    def disconnect():
        click(by_text(".tab", "服务商"))
        click(by_text(".rail-item", "field-b"))
        wait_for("the provider dialog", lambda: driver.js("return document.getElementById('dlg-provider').open"))
        driver.js("document.getElementById('f-cred').value = 'sk-typed-before-disconnect-1'; return true;")
        if driver.js("return document.getElementById('f-cred').value") != "sk-typed-before-disconnect-1":
            raise AssertionError("could not type into the key field")
        ui2.stop()
        cleanup.forget(ui2)
        wait_for("dead after the process stopped", lambda: "连接已断开" in driver.js(DEAD_TEXT), 20)
        if not driver.js("return [...document.querySelectorAll('input, textarea')].every((i) => i.value === '' || i.type === 'radio' || i.type === 'checkbox')"):
            raise AssertionError("an input still holds a value")
        if not driver.js("return [...document.querySelectorAll('button, input, textarea, select')].every((n) => n.disabled)"):
            raise AssertionError("a control is still enabled")

    if results.check("code-entry fallback (a new aitp ui)", code_entry):
        results.check("a key typed, then aitp ui stopped: dead page, inputs empty and disabled", disconnect)
    driver.quit()
    return finish(results, cleanup)


RESULTS = Results()


def finish(results: Results, cleanup: e2e.Cleanup) -> int:
    counts = {status: sum(1 for row in results.rows if row[0] == status) for status in ("PASS", "FAIL")}
    return 1 if counts["FAIL"] or not counts["PASS"] else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--aitp", required=True)
    parser.add_argument("--browser", required=True, choices=("edge", "safari"))
    parser.add_argument("--driver", help="msedgedriver / safaridriver (default for safari: /usr/bin/safaridriver)")
    parser.add_argument("--edge", help="msedge.exe (default: the driver's own lookup)")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--tmp-root", help="where to create the workspace (default: the user profile on Windows, "
                        "since %%TEMP%% may grant other groups access and aitp ui then refuses it as repair mode)")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O")
    if args.browser == "safari" and not args.driver:
        args.driver = "/usr/bin/safaridriver"
    if not args.driver:
        parser.error("--driver is required for edge")
    args.aitp = str(Path(args.aitp).resolve())
    e2e.Signals.install()
    cleanup = e2e.Cleanup()
    root = args.tmp_root or (os.environ.get("USERPROFILE") if e2e.IS_WINDOWS else None)
    base = Path(tempfile.mkdtemp(prefix="aitp-field-ui-", dir=root))
    print(f"workspace: {base}")
    # Runs last, after every process was stopped (Linux: /proc check).
    cleanup.push("leftover check", lambda: e2e.verify_nothing_left(cleanup, base))
    status = 2
    try:
        status = run(args, cleanup, base)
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
    if status == 0 and cleanup.failures:
        status = 3
    elif status == 0 and (e2e.IS_WINDOWS or sys.platform == "darwin"):
        status = 4  # as scripts/e2e: leftover processes cannot be verified here
    passed = sum(1 for row in RESULTS.rows if row[0] == "PASS")
    failed = sum(1 for row in RESULTS.rows if row[0] == "FAIL")
    print(f"\nsummary: PASS={passed} FAIL={failed} CLEANUP_FAILED={len(cleanup.failures)} (exit {status})")
    return status


if __name__ == "__main__":
    sys.exit(main())
