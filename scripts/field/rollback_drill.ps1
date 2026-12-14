# Field gate 4 on Windows: upgrade round trip old 0.1.x -> new -> old (key
# changed by the old program) -> new, following README "Going back to 0.1.x".
#
# Windows PowerShell 5.1 or PowerShell 7. Run it as:
#   powershell -NoProfile -ExecutionPolicy Bypass -File <abs path>\scripts\field\rollback_drill.ps1 `
#     -New <abs>\aitp-new.exe -Old <abs>\aitp-windows-x86_64.exe -OldReleaseDir <abs dir> -OldVersion 0.1.7 -Python <abs>\python.exe
#
# -Old must be the release asset itself (its file name is looked up in the
# release's aitp-manifest.json in -OldReleaseDir, which holds every asset
# and aitp-manifest.json.minisig for the signature check).
#
# Isolation: this PowerShell process (and so every child) gets USERPROFILE,
# HOME, LOCALAPPDATA, APPDATA, TEMP/TMP, AITP_HOME, CLAUDE_CONFIG_DIR and
# CODEX_HOME inside a new directory in the user profile, a PATH of only the Windows
# system directories (checked: no aitp on it), no proxy variables,
# AITP_UPSTREAM_PROXY=direct and AITP_SKIP_START=1. The proxy runs in the
# foreground (started and stopped by this script), so nothing is registered
# with Windows: README step 2 (`aitp --environment claude stop` of a
# service) is replaced by stopping that process, and reported as such.
# Every program is started with Start-Process -WindowStyle Hidden -PassThru
# and waited for (an `init` with redirected output in an ssh session can
# otherwise hang). Another proxy program that runs on this machine is never
# touched: only processes started from the new directory are stopped.
#
# Exit status: 0 every check passed; 1 a check failed; 2 setup error.
param(
    [Parameter(Mandatory = $true)][string]$New,
    [Parameter(Mandatory = $true)][string]$Old,
    [Parameter(Mandatory = $true)][string]$OldReleaseDir,
    # The release the old program must belong to (its signed manifest must
    # name it); checked before the old program runs at all.
    [Parameter(Mandatory = $true)][string]$OldVersion,
    [Parameter(Mandatory = $true)][string]$Python,
    # README step 5 also starts Claude Code again (claude -p); set
    # CLAUDE_CODE_GIT_BASH_PATH first. Without it a proxy request stands in.
    [string]$Claude,
    [switch]$Keep
)
$ErrorActionPreference = "Continue"
$Repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$New = (Resolve-Path $New).Path; $Old = (Resolve-Path $Old).Path
$OldReleaseDir = (Resolve-Path $OldReleaseDir).Path; $Python = (Resolve-Path $Python).Path
if ($Claude) { $Claude = (Resolve-Path $Claude).Path }
$script:Pass = 0; $script:Fail = 0
function Pass([string]$t) { $script:Pass++; "[PASS] $t" }
function Fail([string]$t) { $script:Fail++; "[FAIL] $t" }
function Info([string]$t) { "[INFO] $t" }
function Check([string]$t, [bool]$ok) { if ($ok) { Pass $t } else { Fail $t } }

# Under the real profile directory (not %TEMP%), so the files inherit the
# same ACL as a real ~\.claude and ~\.aitp would.
$W = Join-Path $env:USERPROFILE ("aitp-field-rollback-" + [guid]::NewGuid().ToString("N").Substring(0, 10))
$H = Join-Path $W "home"
$Ev = Join-Path $W "evidence"
$null = New-Item -ItemType Directory -Force $H, (Join-Path $H "AppData\Local"), (Join-Path $H "AppData\Roaming"), `
    (Join-Path $W "tmp"), $Ev
$BinDir = Join-Path $H "AppData\Local\AITP\bin"
$null = New-Item -ItemType Directory -Force $BinDir
$Installed = Join-Path $BinDir "aitp.exe"

$env:USERPROFILE = $H; $env:HOME = $H
$env:LOCALAPPDATA = Join-Path $H "AppData\Local"; $env:APPDATA = Join-Path $H "AppData\Roaming"
$env:TEMP = Join-Path $W "tmp"; $env:TMP = $env:TEMP
$env:AITP_HOME = Join-Path $H ".aitp"; $env:CLAUDE_CONFIG_DIR = Join-Path $H ".claude"; $env:CODEX_HOME = Join-Path $H ".codex"
$env:AITP_UPSTREAM_PROXY = "direct"; $env:AITP_SKIP_START = "1"
foreach ($n in "http_proxy", "https_proxy", "all_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "AITP_BINARY_UPDATED") {
    Remove-Item "Env:$n" -ErrorAction SilentlyContinue
}
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\WindowsPowerShell\v1.0"
if (Get-Command aitp -ErrorAction SilentlyContinue) { "STOP: an aitp is on PATH"; exit 2 }

$script:Started = @()
function Start-Hidden([string]$Exe, [string[]]$Arguments, [string]$Tag) {
    $a = @{ FilePath = $Exe; WindowStyle = "Hidden"; PassThru = $true
        RedirectStandardOutput = (Join-Path $Ev "$Tag.out.txt"); RedirectStandardError = (Join-Path $Ev "$Tag.err.txt") }
    if ($Arguments -and $Arguments.Count) { $a.ArgumentList = $Arguments }
    $p = Start-Process @a
    $null = $p.Handle  # keeps ExitCode readable
    $script:Started += $p
    return $p
}
function Invoke-Hidden([string]$Exe, [string[]]$Arguments, [string]$Tag, [hashtable]$Extra = @{}) {
    foreach ($k in $Extra.Keys) { Set-Item "Env:$k" $Extra[$k] }
    try {
        $p = Start-Hidden $Exe $Arguments $Tag
        if (-not $p.WaitForExit(180000)) { & taskkill.exe /T /F /PID $p.Id *> $null; return -1 }
        $p.WaitForExit()
        return $p.ExitCode
    } finally { foreach ($k in $Extra.Keys) { Remove-Item "Env:$k" -ErrorAction SilentlyContinue } }
}
function Out-Text([string]$Tag) { (Get-Content -Raw (Join-Path $Ev "$Tag.out.txt") -ErrorAction SilentlyContinue) + (Get-Content -Raw (Join-Path $Ev "$Tag.err.txt") -ErrorAction SilentlyContinue) }
function Probe([string[]]$Arguments) {
    $out = & $Python -I -B (Join-Path $Repo "scripts\field\probe.py") @Arguments 2>&1
    $code = $LASTEXITCODE
    $failed = $false
    foreach ($line in $out) {
        $s = [string]$line
        if ($s.StartsWith("[PASS]")) { $script:Pass++ } elseif ($s.StartsWith("[FAIL]")) { $script:Fail++; $failed = $true }
        $s
    }
    # A probe that crashed (traceback, no [FAIL] line) must not count as passed.
    if ($code -ne 0 -and -not $failed) { Fail "probe $($Arguments[0]) failed (exit $code)" }
}
function Get-Json([string]$Path) { Get-Content -Raw -Encoding UTF8 $Path | ConvertFrom-Json }
$Config = Join-Path $H ".aitp\config.json"
$Settings = Join-Path $H ".claude\settings.json"
$Store = Join-Path $H ".aitp\providers.json"
function Listen { (Get-Json $Config).listen }
function CaPath { (Get-Json $Config).ca_cert_path }
function Token { (Get-Json $Settings).env.CLAUDE_CODE_OAUTH_TOKEN }
function Sha([string]$Path) { (Get-FileHash -Algorithm SHA256 $Path).Hash.ToLower() }
function Wait-Listening([string]$Listen) {
    $lh, $lport = $Listen.Split(":")
    for ($i = 0; $i -lt 150; $i++) {
        try { $c = New-Object Net.Sockets.TcpClient; $c.Connect($lh, [int]$lport); $c.Close(); return $true } catch { Start-Sleep -Milliseconds 100 }
    }
    return $false
}
function Get-CodexDigest {
    $dir = Join-Path $H ".codex"
    if (-not (Test-Path $dir)) { return "none" }
    $lines = Get-ChildItem -Recurse -File -Force $dir | Where-Object { $_.Name -notlike "*.log" -and $_.Name -notlike "*.lock" } |
        Sort-Object FullName | ForEach-Object { $_.FullName.Substring($H.Length) + " " + (Sha $_.FullName) }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))
    $sha = [Security.Cryptography.SHA256]::Create()
    return ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace "-", "").Substring(0, 16).ToLower()
}
function StoreIds { $o = & $Python -I -B (Join-Path $Repo "scripts\field\probe.py") store-ids --store $Store --whole field-keep; [string]$o }
function Sha-Text([string]$Text) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)) -replace "-", "").ToLower()
}
function CodexRoute {
    $c = (Get-Json $Config).providers.codex
    if (-not $c) { return "none" }
    return (Sha-Text ($c | ConvertTo-Json -Compress -Depth 10)).Substring(0, 16)
}
function Install-Program([string]$Src) {
    Copy-Item $Src $Installed -Force
    if (-not (Test-Path $Installed) -or (Sha $Installed) -ne (Sha $Src)) { throw "STOP: could not install $Src as $Installed" }
}
function ActiveKeyTail {
    $null = Invoke-Hidden $Installed @("provider", "list", "--json") "provider-list-json"
    $j = Get-Content -Raw -Encoding UTF8 (Join-Path $Ev "provider-list-json.out.txt") | ConvertFrom-Json
    ($j.providers | Where-Object { $_.active } | ForEach-Object { $_.key }) -join ","
}
function Verify-Old {
    $asset = Split-Path -Leaf $Old
    $m = Get-Json (Join-Path $OldReleaseDir "aitp-manifest.json")
    $want = $m.assets.$asset.sha256
    if (-not $want -or (Sha $Old) -ne $want -or $m.version -ne $OldVersion) { return $false }
    $null = & $Python -I -B (Join-Path $Repo "scripts\release_manifest.py") verify --manifest (Join-Path $OldReleaseDir "aitp-manifest.json") --dist $OldReleaseDir --version $OldVersion 2>&1
    return ($LASTEXITCODE -eq 0)
}
function Claude-Turn([string]$Label, [string]$Key) {
    if (-not $Claude) { Info "$Label`: no -Claude: the request through the proxy stands in for starting Claude Code"; return }
    # Through probe.py: Claude Code gets the harness's sanitized environment
    # (nothing of this session's own variables).
    Probe @("claude-turn", "--profile", $W, "--claude", $Claude, "--gateway-log", $script:GwLog, "--expect-key", $Key, "--label", $Label)
}

$script:Fg = $null
function Start-Fg([string]$Tag) {
    $script:Fg = Start-Hidden $Installed @() "proxy-$Tag"
    if (-not (Wait-Listening (Listen))) { Fail "$Tag`: foreground proxy listens on $(Listen)" }
}
function Stop-Fg {
    if ($script:Fg) { & taskkill.exe /T /F /PID $script:Fg.Id *> $null; $null = $script:Fg.WaitForExit(10000); $script:Fg = $null }
}
function Init-Installed([string]$Key, [string]$Tag, [hashtable]$Extra = @{}) {
    Invoke-Hidden $Installed @("--environment", "claude", "init", "--base-url", $script:Gw, "--api-key", $Key) "init-$Tag" $Extra
}
$script:Rec = @{}
function Record([string]$Label) {
    $r = @{ listen = (Listen); ca = (CaPath); casha = (Sha (CaPath)); codex = "$(Get-CodexDigest) route=$(CodexRoute)"
        store = $(if (Test-Path $Store) { Sha $Store } else { "none" }) }
    $script:Rec[$Label] = $r
    Info "$Label`: listen=$($r.listen) ca=$($r.ca) ca_sha=$($r.casha.Substring(0,16)) codex=$($r.codex) providers=[$(StoreIds)]"
}
function Same-AsFirst([string]$Label) {
    $f = $script:Rec["s1"]; $r = $script:Rec[$Label]
    Check "$Label`: CA path and sha256 unchanged since step 1" ($r.ca -eq $f.ca -and $r.casha -eq $f.casha)
    Check "$Label`: listen port unchanged since step 1 ($($f.listen) -> $($r.listen))" ($r.listen -eq $f.listen)
    Check "$Label`: Codex files unchanged since step 1" ($r.codex -eq $f.codex)
}
function Request([string]$Key, [string]$Label) {
    Probe @("request", "--config", $Config, "--settings", $Settings, "--gateway-log", $script:GwLog, "--expect-key", $Key, "--label", $Label)
}
function Doctor([string]$Label) {
    $tag = "doctor-" + ($Label -replace "[^A-Za-z0-9]", "_")
    $rc = Invoke-Hidden $Installed @("--environment", "claude", "doctor", "claude") $tag
    $fails = (Out-Text $tag) -split "`r?`n" | Where-Object { $_ -match "^(FAIL|WARN)" }
    # The mock answers GET /health, as doctor expects: doctor must exit 0.
    if ($rc -eq 0) { Pass "$Label`: ``aitp --environment claude doctor claude`` exits 0" }
    else { Fail "$Label`: ``aitp --environment claude doctor claude`` (exit $rc)"; $fails | ForEach-Object { "        $_" } }
}
function Cleanup {
    Stop-Fg
    foreach ($p in $script:Started) { if (-not $p.HasExited) { & taskkill.exe /T /F /PID $p.Id *> $null } }
    # Anything still running from the new directory (never another program's process).
    Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($W + "\", [StringComparison]::OrdinalIgnoreCase) } |
        ForEach-Object { "cleanup: stopping leftover $($_.ProcessId) $($_.Name)"; & taskkill.exe /T /F /PID $_.ProcessId *> $null }
    Start-Sleep -Milliseconds 500
    if ($Keep) { "kept: $W" } else {
        Remove-Item -Recurse -Force $W -ErrorAction SilentlyContinue
        if (Test-Path $W) { "CLEANUP FAILED: could not remove $W"; $script:Fail++ }
    }
}

try {
    function Rand { [guid]::NewGuid().ToString("N").Substring(0, 24) }
    $KA = "sk-field-A-$(Rand)"; $KA2 = "sk-field-A2-$(Rand)"; $KC = "sk-field-C-$(Rand)"; $KM = "sk-field-M-$(Rand)"
    $script:GwLog = Join-Path $W "gateway.jsonl"
    $gw = Start-Hidden $Python @("-I", "-B", (Join-Path $Repo "scripts\e2e\mock_gateway.py"), "--id", "A", "--log", $script:GwLog,
        "--accept-key", $KA, "--accept-key", $KA2, "--accept-key", $KC, "--accept-key", $KM, "--health") "gateway"
    $port = $null
    for ($i = 0; $i -lt 100 -and -not $port; $i++) {
        $m = Select-String -Path (Join-Path $Ev "gateway.out.txt") -Pattern "^READY port=(\d+)" -ErrorAction SilentlyContinue
        if ($m) { $port = $m.Matches[0].Groups[1].Value } else { Start-Sleep -Milliseconds 100 }
    }
    if (-not $port) { "STOP: gateway did not start"; exit 2 }
    $script:Gw = "http://127.0.0.1:$port"
    "workspace: $W (Windows, foreground proxy)"
    if ((Sha $New) -eq (Sha $Old)) { "STOP: new and old are the same file"; exit 2 }
    # The old program is verified before it runs at all (not even --version).
    if (-not (Verify-Old)) { "STOP: $Old is not the signed release $OldVersion of $OldReleaseDir"; exit 2 }
    "old release $OldVersion`: SHA-256, manifest version and signature verified"
    $nv = & $New --version; $ov = & $Old --version
    "new: $New ($nv) sha256=$((Sha $New).Substring(0,16))"
    "old: $Old ($ov) sha256=$((Sha $Old).Substring(0,16))"

    # step 1: old installed
    Install-Program $Old
    Check "s1 (old): init exit 0" ((Init-Installed $KA "s1") -eq 0)
    Check "s1 (old): init-codex exit 0 (Codex config to carry through)" `
        ((Invoke-Hidden $Installed @("init-codex", "--base-url", $script:Gw, "--api-key", $KC) "init-codex") -eq 0)
    Start-Fg "s1"
    Request $KA "s1-old"
    Check "s1: Codex is configured (config.toml present, AITP keeps a Codex route)" `
        ((Test-Path (Join-Path $H ".codex\config.toml")) -and (CodexRoute) -ne "none")
    Record "s1"

    # step 2: upgrade as setup.ps1 does (previous kept, AITP_BINARY_UPDATED=1)
    Stop-Fg
    Copy-Item $Installed (Join-Path $BinDir "aitp-previous.exe") -Force
    Install-Program $New
    Check "s2 (new): init exit 0" ((Init-Installed $KA "s2" @{ AITP_BINARY_UPDATED = "1" }) -eq 0)
    Start-Fg "s2"
    Check "s2 (new): settings.json holds the local secret" ((Token).StartsWith("aitp-local-"))
    Request $KA "s2-new"
    Check "s2 (new): a manual provider field-keep is added" `
        ((Invoke-Hidden $Installed @("provider", "add", "--name", "field-keep", "--base-url", $script:Gw, "--api-key", $KM) "provider-add") -eq 0)
    $ids2 = StoreIds
    Check "s2 (new): providers.json lists the one-click provider and field-keep" ($ids2 -match "field-keep:\w" -and ($ids2 -split " ").Count -ge 2)
    Record "s2"; Same-AsFirst "s2"

    # step 3: back to 0.1.x (README steps 1 to 5)
    Info "README step 1: no Claude Code session is open in this drill"
    Stop-Fg
    Info "README step 2 (foreground proxy): replaced by stopping the foreground proxy; no service is registered"
    if (-not (Verify-Old)) { "STOP: README step 3: $Old no longer matches its signed release manifest"; exit 2 }
    Pass "README step 3: $(Split-Path -Leaf $Old) matches the SHA-256 in its release's aitp-manifest.json and the signature verifies (scripts/release_manifest.py verify)"
    Install-Program $Old
    Check "README step 3: the installed program is now the old release" ((Sha $Installed) -eq (Sha $Old))
    Check "README step 4: ``<install dir>\aitp.exe --environment claude init`` (old program, new key) exits 0" ((Init-Installed $KA2 "s3") -eq 0)
    if ((Out-Text "init-s3") -match "left running") { Fail "README step 4: old init left a running proxy alone ('left running')" }
    Start-Fg "s3"
    Doctor "README step 5 (old program)"
    Claude-Turn "README step 5 (old program)" $KA2
    Check "s3 (old): settings.json holds the new key again (no local secret)" ((Token) -eq $KA2)
    Request $KA2 "s3-old-newkey"
    Record "s3"; Same-AsFirst "s3"
    Check "s3 (old): providers.json byte-identical to step 2 (the old program leaves it alone)" ($script:Rec["s3"].store -eq $script:Rec["s2"].store)

    # step 4a: the new program starts on the old config (no init)
    Stop-Fg
    Install-Program $New
    Start-Fg "s4a"
    $ok = $false
    for ($i = 0; $i -lt 50 -and -not $ok; $i++) { $ok = (Token).StartsWith("aitp-local-"); if (-not $ok) { Start-Sleep -Milliseconds 200 } }
    Check "s4a (new, no init): settings.json holds a local secret again" $ok
    $tail = $KA2.Substring($KA2.Length - 4)
    Check "s4a (new, no init): the active provider carries the key changed under 0.1.x (****$tail)" ((ActiveKeyTail) -eq "****$tail")
    Request $KA2 "s4a-new-start"
    Check "s4a: provider catalogue intact (same ids and names as step 2; field-keep entry byte-equal)" ((StoreIds) -eq $ids2)
    Record "s4a"; Same-AsFirst "s4a"

    # step 4b: the installer path
    Stop-Fg
    Check "s4b (new): init exit 0" ((Init-Installed $KA2 "s4b" @{ AITP_BINARY_UPDATED = "1" }) -eq 0)
    Start-Fg "s4b"
    Request $KA2 "s4b-new-init"
    Check "s4b: provider catalogue intact (same ids and names as step 2; field-keep entry byte-equal)" ((StoreIds) -eq $ids2)
    Record "s4b"; Same-AsFirst "s4b"
    Doctor "s4b (new)"
    Claude-Turn "s4b (new)" $KA2

    foreach ($k in $KA, $KA2, $KC, $KM) {
        $hit = Get-ChildItem $Ev -File | Where-Object { (Get-Content -Raw $_.FullName) -like "*$k*" }
        if ($hit) { Fail "a key appears in command output: $($hit.Name -join ', ')" }
    }
    ""
    "summary: PASS=$script:Pass FAIL=$script:Fail"
} finally {
    Cleanup
}
if ($script:Fail -eq 0 -and $script:Pass -gt 0) { exit 0 } else { exit 1 }
