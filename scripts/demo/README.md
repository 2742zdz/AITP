# Demo: switch providers while Claude Code keeps running

`hot_switch.sh` shows `aitp profile use` in a split terminal view (tmux):
real Claude Code on the left, a second terminal with `aitp` commands on the
right. Two fake providers on loopback answer; every answer starts with
`【来自服务商 A】` or `【来自服务商 B】`.

1. `aitp init` points Claude Code at provider A (before the view opens).
2. Right: `aitp provider add --name B …` saves provider B.
3. Left: `claude` starts and gets a prompt. A answers slowly (8 paragraphs,
   about 8 s).
4. Right, while A is still streaming: `aitp profile use B`.
5. Left: A's answer finishes from A. The next prompt in the same Claude Code
   session is answered by B, with B's key. Nothing is restarted.

The script then prints `PASS`/`FAIL` for what it checked from the fake
providers' logs and the process table: the switch landed while A was still
streaming, A's stream completed, no later turn reached A, B answered with B's
key, and the Claude Code process is the same one throughout. Exit status: 0
when every check passed, 1 when one failed, 2 for a setup error.

Needs `aitp` 0.2.0 or later (provider profiles), Claude Code, `tmux` and
`python3` (standard library). Tested on Linux with Claude Code 2.1.326.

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

- Everything runs in a new temporary directory: `HOME`, `TMPDIR`,
  `XDG_*`, `AITP_HOME`, `CLAUDE_CONFIG_DIR` and `CODEX_HOME` point into it,
  and proxy variables and Anthropic credentials from your shell are unset.
  Your own `~/.claude`, `~/.aitp` and `~/.codex` are not read or written.
- The tmux server runs with the temporary `HOME` and its own config file,
  and both panes start from the same environment (`bash --norc`).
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
- On exit (also on Ctrl-C or an error) it stops the tmux server it started,
  the providers and the proxy, on Linux kills anything left whose
  `AITP_HOME` is the temporary one, and removes the temporary directory.
