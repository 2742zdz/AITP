# agy offline end-to-end run / agy 离线联调

Runs the real agy program (Google Antigravity CLI, Linux x86_64) against
AITP with stand-ins for Google on a private Docker network that has no route
to the internet. No Google account and no credential is involved: the
authorization codes and tokens are made up, the TLS certificates are
throwaway test CAs created in the work directory. Not part of CI.

用真实的 agy 程序（Linux x86_64）对接 AITP，Google 一侧全部是假服务，跑在一个不通外网
的 Docker 私有网络里。不用任何 Google 账号或凭据：授权码和 token 都是编的，TLS 证书是
在工作目录里临时生成的测试 CA。不进 CI。

## When / 什么时候跑

When agy is updated (before adding a row to
[docs/compatibility.md](../../docs/compatibility.md)), and after changes to
`aitp agy` or the agy part of the proxy. A new refusal such as
`unknown_field` (in the transcript or in `aitp agy status`) means agy now
sends a refresh request AITP does not know.

agy 升级时（在 [docs/compatibility.md](../../docs/compatibility.md) 加行之前），以及
改了 `aitp agy` 或代理的 agy 部分之后。出现新的拒绝原因（如 `unknown_field`）说明 agy
的刷新请求格式变了。

## What it checks / 检查什么

`full.sh`: a login refused over agy's own sign-in, `aitp agy login
--replace` (the code exchanged through AITP), a second login that leaves the
shell files alone, `agy` resolving to the entry in a new login shell, an
expired access token refreshed through AITP, telemetry refused, the service
started again by the entry, `aitp agy status` (agy version, last refresh),
`agy login`/`agy logout` refused through the entry, logout (AITP's
placeholder removed, agy's own sign-in kept), and the uninstall (a `.bashrc`
without a final newline back byte for byte, a hand-edited block kept, the
official agy kept). Each check prints `ok` or `FAIL`; the script exits 1 on
a failure. agy's later `Eligibility check failed … 404` is expected (the
mock does not answer every API).

## How / 怎么跑

Needs Docker and `openssl`; pulls `python:3.11-slim`,
`mitmproxy/mitmproxy:12.3.2` and `ubuntu:24.04` (override the mitmproxy
image with `MITMPROXY_IMAGE`).

1. Get the Linux agy program from Google's official installer on a machine
   you trust, and put the `antigravity` binary in a directory of its own
   (it runs only inside the container, with an empty `HOME` and
   `AGY_CLI_DISABLE_AUTO_UPDATE=1`).
2. Build the Linux `aitp` program to test (for example
   `cargo build --bin aitp`).
3. Run:

```sh
export WORK=/tmp/aitp-agy-e2e          # certificates, logs, the test HOME
scripts/agy-offline-e2e/setup.sh
scripts/agy-offline-e2e/run.sh /path/to/agy-dir target/debug/aitp               # Broker mode (full.sh)
scripts/agy-offline-e2e/run.sh --mode gateway /path/to/agy-dir target/debug/aitp # Gateway mode (gateway.sh)
scripts/agy-offline-e2e/teardown.sh
```

Logs: `$WORK/logs/token-endpoint.log` (grants, field names and lengths
only), `$WORK/logs/mock-google.log` (request lines), the test home in
`$WORK/home-full` (its `.aitp/service.log`).

需要 Docker 和 `openssl`。先在可信的机器上用 Google 官方安装脚本拿到 Linux 版 agy，
把 `antigravity` 放进单独的目录（它只在容器里运行，`HOME` 为空，并设置
`AGY_CLI_DISABLE_AUTO_UPDATE=1`）；构建要测的 Linux 版 `aitp`；然后按上面的命令运行。
每项检查输出 `ok` 或 `FAIL`，有失败时脚本返回 1。agy 最后报 `Eligibility check
failed … 404` 是正常的（假服务没有实现所有接口）。

The scenarios run only through `run.sh`: `full.sh` stops before writing
anything unless it finds the marker variable and the throwaway `HOME` that
`run.sh` sets up in the container. / 场景脚本只能经 `run.sh` 运行：`full.sh`
找不到 `run.sh` 在容器里设置的标记变量和一次性 `HOME` 时，不做任何写操作直接退出。

Never point this at a real account or put real tokens in the work
directory. / 不要用真实账号，也不要把真实 token 放进工作目录。
