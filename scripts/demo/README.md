# Demo: switch providers while Claude Code keeps running

`hot_switch.sh` shows `aitp profile use` in a split terminal view (tmux):
real Claude Code on the left, a second terminal with `aitp` commands on the
right. Two fake providers on loopback answer; every answer starts with
`【来自服务商 A】` or `【来自服务商 B】`.

1. `aitp init` points Claude Code at provider A (before the view opens).
2. Right: `aitp provider add --name B …` saves provider B.
3. Left: `exec claude` (the pane's shell becomes Claude Code) gets a prompt.
   A answers slowly (8 paragraphs, about 8 s).
4. Right, once A's first line is on screen and while A is still streaming:
   `aitp profile use B`.
5. Left: A's answer finishes from A. The next prompt in the same Claude Code
   session is answered by B, with B's key. Nothing is restarted.

The script then prints `PASS`/`FAIL` for what it checked from the fake
providers' logs, the screen and the process table:

- when `profile use` confirmed the switch, A's response had not ended and its
  last line was not on screen (a proxy that buffers the whole response shows
  A's first line only after A has finished, and fails here);
- the screen later shows A's answer up to its last line, and A streamed the
  request carrying the first prompt to the end; no later turn reached A;
- B streamed the request whose last user message is the second prompt to the
  end (matched by request id), and the screen shows B's answer;
- every request to A or B (also for an unknown path, which is listed) carried
  exactly one credential header, `Authorization: Bearer <that provider's key>`;
- the Claude Code process in the left pane (pid, start time, name) is the
  same before the first prompt and at the end.

Exit status: 0 when every check passed, 1 when one failed, 2 for a setup
error, 3 when cleanup failed.

Needs `aitp` 0.2.0 or later (provider profiles), Claude Code, `tmux` and
`python3` (standard library). Tested on Linux with Claude Code 2.1.326; on
macOS not yet. A Claude Code entry that is a `#!/usr/bin/env node` script
gets the directory of `node` on its `PATH`; the script stops if `claude
--version` fails in the isolated environment.

## Run

```bash
# from the repository root; builds target/release/aitp with cargo if it is missing
scripts/demo/hot_switch.sh                     # watch it live in this terminal
scripts/demo/hot_switch.sh --headless          # no terminal: print both panes at the end
scripts/demo/hot_switch.sh --record demo.cast  # record with asciinema (pip install --user asciinema)
```

Options: `--aitp PATH`, `--claude PATH`, `--size COLSxROWS` (default
`140x36`); `--record` and `--headless` exclude each other. A recording is
about 25 s (`asciinema rec -i 1.5`); the script cuts tmux's closing screen
off the end, so it stops on the last frame of the demo. To make a GIF with
[agg](https://github.com/asciinema/agg):

```bash
agg --font-family "DejaVu Sans Mono,Noto Sans Mono CJK SC" --idle-time-limit 1.5 \
    --last-frame-duration 5 demo.cast demo.gif
```

## Isolation

- Everything runs in a new temporary directory. AITP, Claude Code, the
  providers and the tmux server (so both panes) start from an empty
  environment (`env -i`) with an allowlist, as in `sanitized_env()` of
  `scripts/e2e/run_acceptance.py`: `HOME`, `TMPDIR`, `XDG_*`, `AITP_HOME`,
  `CLAUDE_CONFIG_DIR` and `CODEX_HOME` point into it, plus `PATH`, `USER`,
  `LOGNAME`, `SHELL`, `TERM`, `LANG`/`LC_ALL` (UTF-8),
  `AITP_SKIP_START=1`, `AITP_UPSTREAM_PROXY=direct`, `DISABLE_AUTOUPDATER`,
  `DISABLE_TELEMETRY` and `PS1`. Nothing else of your shell gets in (proxy
  variables, `ANTHROPIC_*`, `CLAUDE_CODE_*`, `AWS_*`, `AITP_*`). Your own
  `~/.claude`, `~/.aitp` and `~/.codex` are not read or written.
- tmux runs as a private server on a socket in the temporary directory
  (`-S`), with its own config file; your tmux server is never touched. The
  attaching terminal (live or asciinema) also starts from `env -i`.
- No service is installed. The proxy runs in the foreground mode of
  `scripts/e2e` (`AITP_SKIP_START=1`, started and stopped by the script), and
  on Linux a `systemctl` that always fails comes first on `PATH` (the script
  stops if it does not).
- The providers (`demo_gateway.py`, built on `scripts/e2e/mock_gateway.py`)
  listen on loopback only and accept only their own fake key
  (`sk-demo-a-…`, `sk-demo-b-…`, random per run). No real key is used and
  nothing leaves the machine except what Claude Code itself may try to
  reach.
- The script marks the demo folder as trusted in the temporary
  `.claude.json`, so Claude Code shows no first-run dialog.
- On exit (also on Ctrl-C or an error) it stops its tmux server, then
  signals only its own children (providers, proxy, driver) that it can still
  confirm as its own (parent is the script, start time unchanged), waits for
  each, and sends `SIGKILL` only to one confirmed again right before. On
  Linux it then reports (does not kill) any process still running with the
  temporary `AITP_HOME` as `CLEANUP FAILED` (exit 3), and removes the
  temporary directory.
