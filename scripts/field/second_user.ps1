# Field gate 1 on Windows, owner side: every file of AITP / Claude Code /
# Codex that holds a credential grants access to nobody but the current user
# (and SYSTEM / Administrators); providers.json, config.json, settings.json
# and aitp-ca.key carry the protected ACL README promises ("grants only your
# account"); the proxy refuses requests without the local secret (401) and
# forwards nothing; the proxy's state endpoint answers only with the token
# derived from the CA key and carries no credential.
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
# started and stopped here. Exit status: 0 passed; 1 a check failed; 2 setup
# error (STOP); 3 checks passed but the cleanup failed.
param(
    [Parameter(Mandatory = $true)][string]$Aitp,
    [Parameter(Mandatory = $true)][string]$Python,
    [switch]$Keep,
    # After the owner checks: print the probes for a second account and wait
    # (proxy still running) until Enter is pressed in this window.
    [switch]$Hold
)
$ErrorActionPreference = "Continue"
$Repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\..")).Path
$Aitp = (Resolve-Path -LiteralPath $Aitp).Path; $Python = (Resolve-Path -LiteralPath $Python).Path
$script:Pass = 0; $script:Fail = 0
function Pass([string]$t) { $script:Pass++; "[PASS] $t" }
function Fail([string]$t) { $script:Fail++; "[FAIL] $t" }
function Info([string]$t) { "[INFO] $t" }

# Under the real profile directory (not %TEMP%), so the files inherit the
# same ACL as a real ~\.claude and ~\.aitp would.
$W = Join-Path $env:USERPROFILE ("aitp-field-2user-" + [guid]::NewGuid().ToString("N").Substring(0, 10))
$H = Join-Path $W "home"; $Ev = Join-Path $W "evidence"
foreach ($d in $H, (Join-Path $H "AppData\Local"), (Join-Path $H "AppData\Roaming"), (Join-Path $W "tmp"), $Ev) {
    $null = [IO.Directory]::CreateDirectory($d)
}
$env:USERPROFILE = $H; $env:HOME = $H
$env:LOCALAPPDATA = Join-Path $H "AppData\Local"; $env:APPDATA = Join-Path $H "AppData\Roaming"
$env:TEMP = Join-Path $W "tmp"; $env:TMP = $env:TEMP
$env:AITP_HOME = Join-Path $H ".aitp"; $env:CLAUDE_CONFIG_DIR = Join-Path $H ".claude"; $env:CODEX_HOME = Join-Path $H ".codex"
$env:AITP_UPSTREAM_PROXY = "direct"; $env:AITP_SKIP_START = "1"
foreach ($n in "http_proxy", "https_proxy", "all_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY") {
    Remove-Item "Env:$n" -ErrorAction SilentlyContinue
}
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\WindowsPowerShell\v1.0"
if (Get-Command aitp -ErrorAction SilentlyContinue) { Remove-Item -LiteralPath $W -Recurse -Force; "STOP: an aitp is on PATH"; exit 2 }

$script:Started = @()
# Windows command-line quoting (CommandLineToArgvW rules): a path with
# spaces, quotes or brackets reaches the program as one argument.
function Quote-Arg([string]$a) {
    if ($a -ne "" -and $a -notmatch '[\s"]') { return $a }
    $out = '"'; $bs = 0
    foreach ($ch in $a.ToCharArray()) {
        if ($ch -eq [char]'\') { $bs++; continue }
        if ($ch -eq [char]'"') { $out += ('\' * (2 * $bs + 1)) + '"' } else { $out += ('\' * $bs) + $ch }
        $bs = 0
    }
    return $out + ('\' * (2 * $bs)) + '"'
}
$script:CleanupFail = 0
# Stops a process tree started here; a tree that survives taskkill is a
# cleanup failure (exit 3), not ignored.
function Stop-Tree($p, [string]$Label) {
    if ($p.HasExited) { return }
    & taskkill.exe /T /F /PID $p.Id *> $null
    $rc = $LASTEXITCODE
    if (-not $p.WaitForExit(10000)) {
        "CLEANUP FAILED: $Label (pid $($p.Id)) still runs after taskkill (exit $rc)"; $script:CleanupFail++
    }
}
function Start-Hidden([string]$Exe, [string[]]$Arguments, [string]$Tag, [string]$StdIn = $null) {
    $a = @{ FilePath = $Exe; WindowStyle = "Hidden"; PassThru = $true
        RedirectStandardOutput = (Join-Path $Ev "$Tag.out.txt"); RedirectStandardError = (Join-Path $Ev "$Tag.err.txt") }
    if ($Arguments -and $Arguments.Count) { $a.ArgumentList = (($Arguments | ForEach-Object { Quote-Arg $_ }) -join " ") }
    if ($StdIn) { $a.RedirectStandardInput = $StdIn }
    $p = Start-Process @a
    $null = $p.Handle
    $script:Started += $p
    return $p
}
function Invoke-Hidden([string]$Exe, [string[]]$Arguments, [string]$Tag, [string]$StdIn = $null) {
    $p = Start-Hidden $Exe $Arguments $Tag $StdIn
    if (-not $p.WaitForExit(180000)) { Stop-Tree $p "timed out: $Tag" | Out-Host; return -1 }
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
        $m = Select-String -LiteralPath (Join-Path $Ev "gateway.out.txt") -Pattern "^READY port=(\d+)" -ErrorAction SilentlyContinue
        if ($m) { $port = $m.Matches[0].Groups[1].Value } else { Start-Sleep -Milliseconds 100 }
    }
    if (-not $port) { "STOP: gateway did not start"; exit 2 }
    $Gw = "http://127.0.0.1:$port"
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    "workspace: $W  user: $($me.Name)  $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
    "aitp: $(& $Aitp --version)"
    if ((Invoke-Hidden $Aitp @("init", "--base-url", $Gw, "--api-key", $KA, "--brief") "init") -ne 0) { "STOP: aitp init failed"; exit 2 }
    $keyFile = Join-Path $W "tmp\kb.txt"; Set-Content -NoNewline -LiteralPath $keyFile -Value "$KB`n"
    if ((Invoke-Hidden $Aitp @("provider", "add", "--name", "field-second", "--base-url", $Gw, "--api-key-stdin") "provider-add" $keyFile) -ne 0) {
        "STOP: provider add failed"; exit 2
    }
    Remove-Item -LiteralPath $keyFile
    $null = Start-Hidden $Aitp @() "proxy"
    $listen = (Get-Content -LiteralPath $Config -Raw -Encoding UTF8 | ConvertFrom-Json).listen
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
        try { $acl = Get-Acl -LiteralPath $f -ErrorAction Stop } catch { Fail "Get-Acl failed for $f ($($_.Exception.GetType().Name))"; continue }
        $rules = $acl.Access | Where-Object { $_.AccessControlType -eq "Allow" }
        $sids = $rules | ForEach-Object {
            try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { [string]$_.IdentityReference }
        }
        $others = $sids | Where-Object { $allowed -notcontains $_ } | Sort-Object -Unique
        $rel = $f.Substring($H.Length + 1)
        $who = ($rules | ForEach-Object { "$($_.IdentityReference):$($_.FileSystemRights)" }) -join ", "
        if (-not $rules) { Fail "$rel`: no access rule could be read" }
        elseif ($others) { Fail "$rel grants access to $($others -join ', ') ($who)" }
        else { Pass "$rel grants access only to the user, SYSTEM or Administrators (protected=$($acl.AreAccessRulesProtected))" }
        if (@(".aitp\providers.json", ".aitp\config.json", ".claude\settings.json", ".claude\aitp-ca.key") -contains $rel) {
            $onlyMe = $acl.AreAccessRulesProtected -and -not ($sids | Where-Object { $_ -ne $me.User.Value })
            if ($onlyMe) { Pass "$rel has a protected ACL that grants only $($me.Name)" }
            else { Fail "$rel is expected to grant only $($me.Name) with inheritance off (protected=$($acl.AreAccessRulesProtected); $who)" }
        }
    }
    foreach ($d in ".aitp", ".claude") {
        try { $acl = Get-Acl -LiteralPath (Join-Path $H $d) -ErrorAction Stop } catch { Fail "Get-Acl failed for $d"; continue }
        Info "$d directory: protected=$($acl.AreAccessRulesProtected); $(($acl.Access | ForEach-Object { "$($_.IdentityReference):$($_.FileSystemRights)" }) -join ', ')"
    }
    Probe @("refusals", "--config", $Config, "--settings", $Settings, "--gateway-log", $GwLog,
        "--secret-source", $Settings, "--secret-source", $Store, "--secret-source", $Config)
    if ($Hold) {
        "Run as the other account (for example: runas /user:<other> powershell; over ssh: run_as_other.ps1 with other_user_probes.ps1, see docs/field-acceptance.md gate 1c), one line at a time:"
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
    "[SKIP] aitp ui (gate 1d): not automated on Windows (the opener is ShellExecuteW and cannot be intercepted; a real browser would open): see docs/field-acceptance.md, gate 1d"
} finally {
    foreach ($proc in $script:Started) { Stop-Tree $proc "process $($proc.Id)" }
    # Anything still running from the new directory (never another program's process).
    $left = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($W + "\", [StringComparison]::OrdinalIgnoreCase) })
    foreach ($l in $left) { "cleanup: stopping leftover $($l.ProcessId) $($l.Name)"; & taskkill.exe /T /F /PID $l.ProcessId *> $null }
    Start-Sleep -Milliseconds 500
    if (@(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($W + "\", [StringComparison]::OrdinalIgnoreCase) }).Count) {
        "CLEANUP FAILED: processes from $W still run"; $script:CleanupFail++
    }
    if ($Keep) { "kept: $W" } else {
        Remove-Item -LiteralPath $W -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $W) { "CLEANUP FAILED: could not remove $W"; $script:CleanupFail++ }
    }
}
# The summary comes after the cleanup. Exit: 0 every check passed and the
# cleanup succeeded; 1 a check failed; 3 checks passed, cleanup failed.
""
"summary: PASS=$script:Pass FAIL=$script:Fail CLEANUP_FAILED=$script:CleanupFail"
if ($script:Fail -gt 0 -or $script:Pass -eq 0) { exit 1 }
if ($script:CleanupFail -gt 0) { exit 3 }
exit 0
