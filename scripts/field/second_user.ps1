# Field gate 1 on Windows, owner side: every file of AITP / Claude Code /
# Codex that holds a credential grants access to nobody but the current user
# (and SYSTEM / Administrators); providers.json and config.json carry the
# protected ACL README promises ("grants only your account"); the proxy
# refuses requests without the local secret (401) and forwards nothing; the
# proxy's state endpoint carries no credential.
#
# The part with a second Windows account (it cannot read those files and is
# refused by the proxy) needs that account: see docs/field-acceptance.md,
# gate 1. This script creates no account.
#
# Run as:
#   powershell -NoProfile -ExecutionPolicy Bypass -File <abs path>\scripts\field\second_user.ps1 `
#     -Aitp <abs>\aitp.exe -Python <abs>\python.exe [-Hold] [-Keep]
#
# Isolation as rollback_drill.ps1: a new directory in the profile for every
# profile variable, system-only PATH, no proxy variables,
# AITP_UPSTREAM_PROXY=direct, AITP_SKIP_START=1 and a foreground proxy
# started and stopped here. Exit status: 0 passed; 1 a check failed; 2 setup error.
param(
    [Parameter(Mandatory = $true)][string]$Aitp,
    [Parameter(Mandatory = $true)][string]$Python,
    [switch]$Keep,
    # After the owner checks: print the probes for a second account and wait
    # (proxy still running) until Enter is pressed in this window.
    [switch]$Hold
)
$ErrorActionPreference = "Continue"
$Repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Aitp = (Resolve-Path $Aitp).Path; $Python = (Resolve-Path $Python).Path
$script:Pass = 0; $script:Fail = 0
function Pass([string]$t) { $script:Pass++; "[PASS] $t" }
function Fail([string]$t) { $script:Fail++; "[FAIL] $t" }
function Info([string]$t) { "[INFO] $t" }

# Under the real profile directory (not %TEMP%), so the files inherit the
# same ACL as a real ~\.claude and ~\.aitp would.
$W = Join-Path $env:USERPROFILE ("aitp-field-2user-" + [guid]::NewGuid().ToString("N").Substring(0, 10))
$H = Join-Path $W "home"; $Ev = Join-Path $W "evidence"
$null = New-Item -ItemType Directory -Force $H, (Join-Path $H "AppData\Local"), (Join-Path $H "AppData\Roaming"), (Join-Path $W "tmp"), $Ev
$env:USERPROFILE = $H; $env:HOME = $H
$env:LOCALAPPDATA = Join-Path $H "AppData\Local"; $env:APPDATA = Join-Path $H "AppData\Roaming"
$env:TEMP = Join-Path $W "tmp"; $env:TMP = $env:TEMP
$env:AITP_HOME = Join-Path $H ".aitp"; $env:CLAUDE_CONFIG_DIR = Join-Path $H ".claude"; $env:CODEX_HOME = Join-Path $H ".codex"
$env:AITP_UPSTREAM_PROXY = "direct"; $env:AITP_SKIP_START = "1"
foreach ($n in "http_proxy", "https_proxy", "all_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY") {
    Remove-Item "Env:$n" -ErrorAction SilentlyContinue
}
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\WindowsPowerShell\v1.0"
if (Get-Command aitp -ErrorAction SilentlyContinue) { "STOP: an aitp is on PATH"; exit 2 }

$script:Started = @()
function Start-Hidden([string]$Exe, [string[]]$Arguments, [string]$Tag, [string]$StdIn = $null) {
    $a = @{ FilePath = $Exe; WindowStyle = "Hidden"; PassThru = $true
        RedirectStandardOutput = (Join-Path $Ev "$Tag.out.txt"); RedirectStandardError = (Join-Path $Ev "$Tag.err.txt") }
    if ($Arguments -and $Arguments.Count) { $a.ArgumentList = $Arguments }
    if ($StdIn) { $a.RedirectStandardInput = $StdIn }
    $p = Start-Process @a
    $null = $p.Handle
    $script:Started += $p
    return $p
}
function Invoke-Hidden([string]$Exe, [string[]]$Arguments, [string]$Tag, [string]$StdIn = $null) {
    $p = Start-Hidden $Exe $Arguments $Tag $StdIn
    if (-not $p.WaitForExit(180000)) { & taskkill.exe /T /F /PID $p.Id *> $null; return -1 }
    $p.WaitForExit(); return $p.ExitCode
}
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
$Config = Join-Path $H ".aitp\config.json"; $Settings = Join-Path $H ".claude\settings.json"; $Store = Join-Path $H ".aitp\providers.json"

try {
    $KA = "sk-field-A-" + [guid]::NewGuid().ToString("N"); $KB = "sk-field-B-" + [guid]::NewGuid().ToString("N")
    $GwLog = Join-Path $W "gateway.jsonl"
    $null = Start-Hidden $Python @("-I", "-B", (Join-Path $Repo "scripts\e2e\mock_gateway.py"), "--id", "A", "--log", $GwLog,
        "--accept-key", $KA, "--accept-key", $KB) "gateway"
    $port = $null
    for ($i = 0; $i -lt 100 -and -not $port; $i++) {
        $m = Select-String -Path (Join-Path $Ev "gateway.out.txt") -Pattern "^READY port=(\d+)" -ErrorAction SilentlyContinue
        if ($m) { $port = $m.Matches[0].Groups[1].Value } else { Start-Sleep -Milliseconds 100 }
    }
    if (-not $port) { "STOP: gateway did not start"; exit 2 }
    $Gw = "http://127.0.0.1:$port"
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    "workspace: $W  user: $($me.Name)  $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
    "aitp: $(& $Aitp --version)"
    if ((Invoke-Hidden $Aitp @("init", "--base-url", $Gw, "--api-key", $KA, "--brief") "init") -ne 0) { "STOP: aitp init failed"; exit 2 }
    $keyFile = Join-Path $W "tmp\kb.txt"; Set-Content -NoNewline -Path $keyFile -Value "$KB`n"
    if ((Invoke-Hidden $Aitp @("provider", "add", "--name", "field-second", "--base-url", $Gw, "--api-key-stdin") "provider-add" $keyFile) -ne 0) {
        "STOP: provider add failed"; exit 2
    }
    Remove-Item $keyFile
    $null = Start-Hidden $Aitp @() "proxy"
    $listen = (Get-Content -Raw -Encoding UTF8 $Config | ConvertFrom-Json).listen
    $lh, $lp = $listen.Split(":"); $up = $false
    for ($i = 0; $i -lt 150 -and -not $up; $i++) {
        try { $c = New-Object Net.Sockets.TcpClient; $c.Connect($lh, [int]$lp); $c.Close(); $up = $true } catch { Start-Sleep -Milliseconds 100 }
    }
    if (-not $up) { "STOP: proxy does not listen on $listen"; exit 2 }

    # ACLs of every file that holds a credential.
    $allowed = @($me.User.Value, "S-1-5-18", "S-1-5-32-544")  # the user, SYSTEM, Administrators
    $files = & $Python -I -B (Join-Path $Repo "scripts\field\probe.py") cred-files --home $H --secret-source $Settings `
        --secret-source $Store --secret-source $Config --key $KA --key $KB
    if ($LASTEXITCODE -ne 0) { "STOP: the credential scan failed (exit $LASTEXITCODE)"; exit 2 }
    foreach ($req in $Config, $Store, $Settings, (Join-Path $H ".claude\aitp-ca.key")) {
        if ($files -notcontains $req) { Fail "$($req.Substring($H.Length + 1)) holds no credential or was not scanned (unexpected)" }
    }
    foreach ($f in $files) {
        $acl = Get-Acl -LiteralPath $f
        $rules = $acl.Access | Where-Object { $_.AccessControlType -eq "Allow" }
        $sids = $rules | ForEach-Object {
            try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { [string]$_.IdentityReference }
        }
        $others = $sids | Where-Object { $allowed -notcontains $_ } | Sort-Object -Unique
        $rel = $f.Substring($H.Length + 1)
        $who = ($rules | ForEach-Object { "$($_.IdentityReference):$($_.FileSystemRights)" }) -join ", "
        if ($others) { Fail "$rel grants access to $($others -join ', ') ($who)" }
        else { Pass "$rel grants access only to the user, SYSTEM or Administrators (protected=$($acl.AreAccessRulesProtected))" }
        if ($rel -like ".aitp\providers.json" -or $rel -like ".aitp\config.json") {
            $onlyMe = $acl.AreAccessRulesProtected -and -not ($sids | Where-Object { $_ -ne $me.User.Value })
            if ($onlyMe) { Pass "$rel has a protected ACL that grants only $($me.Name)" }
            else { Fail "$rel is expected to grant only $($me.Name) with inheritance off (protected=$($acl.AreAccessRulesProtected); $who)" }
        }
    }
    foreach ($d in ".aitp", ".claude") {
        $acl = Get-Acl -LiteralPath (Join-Path $H $d)
        Info "$d directory: protected=$($acl.AreAccessRulesProtected); $(($acl.Access | ForEach-Object { "$($_.IdentityReference):$($_.FileSystemRights)" }) -join ', ')"
    }
    Probe @("refusals", "--config", $Config, "--settings", $Settings, "--gateway-log", $GwLog,
        "--secret-source", $Settings, "--secret-source", $Store, "--secret-source", $Config)
    if ($Hold) {
        "Run as the other account (for example: runas /user:<other> powershell), one line at a time:"
        foreach ($f in $files) { "  Get-Content -LiteralPath '$f'      # expected: access denied" }
        "  New-Item -ItemType File '$(Join-Path $H '.aitp\field-probe')'      # expected: access denied"
        "  curl.exe -s -k -o NUL -w '%{http_code}' -x http://$listen https://api.anthropic.com/v1/models      # expected: 401"
        "  curl.exe -s -k -o NUL -w '%{http_code}' -x http://$listen -H 'authorization: Bearer aitp-local-wrong' https://api.anthropic.com/v1/models      # expected: 401"
        # A missing or unreadable log is a failure, never "no requests".
        function LogLines { try { @(Get-Content -LiteralPath $GwLog -ErrorAction Stop).Count } catch { -1 } }
        $before = LogLines
        $null = Read-Host "Press Enter here when done"
        $after = LogLines
        if ($before -ge 1 -and $after -eq $before) { Pass "nothing reached the Gateway while the other account probed ($before -> $after log lines)" }
        else { Fail "the Gateway log changed or cannot be read while the other account probed ($before -> $after log lines)" }
    } else {
        "[SKIP] other user: needs a second Windows account (-Hold; see docs/field-acceptance.md, gate 1)"
    }
    "[SKIP] aitp ui (one-time code, management API): not in this build; re-run after the ui PR merges"
    ""
    "summary: PASS=$script:Pass FAIL=$script:Fail"
} finally {
    foreach ($proc in $script:Started) { if (-not $proc.HasExited) { & taskkill.exe /T /F /PID $proc.Id *> $null } }
    Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($W + "\", [StringComparison]::OrdinalIgnoreCase) } |
        ForEach-Object { & taskkill.exe /T /F /PID $_.ProcessId *> $null }
    Start-Sleep -Milliseconds 500
    if ($Keep) { "kept: $W" } else {
        Remove-Item -Recurse -Force $W -ErrorAction SilentlyContinue
        if (Test-Path $W) { "CLEANUP FAILED: could not remove $W"; $script:Fail++ }
    }
}
if ($script:Fail -eq 0 -and $script:Pass -gt 0) { exit 0 } else { exit 1 }
