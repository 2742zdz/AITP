# The second account's side of gate 1c / 1d on Windows, one result line per
# probe (OTHER-DENIED / OTHER-READABLE / CURL <code> / PROBE / OWNUI ...).
# Run it AS the second account (scripts\field\run_as_other.ps1); it must lie
# where that account can read it (for example a new folder under
# C:\Users\Public), as must the aitp program for "ui".
#
#   other_user_probes.ps1 probes <targets file>
#     Lines "read|<path>", "list|<path>", "newitem|<path>", "curl|<host:port>"
#     (the lines second_user.ps1 -Hold prints). Expected: every read, list
#     and newitem denied, both curl requests 401.
#   other_user_probes.ps1 ui <owner home> <owner ui port> <profile id> <aitp.exe>
#     Gate 1d: the owner's page without a session (snapshot, write, a guessed
#     code: 401 / code_refused), then this account's own `aitp ui --no-open`
#     with the owner's USERPROFILE / LOCALAPPDATA / APPDATA / AITP_HOME in this
#     account's console (it would print a code there; the console buffer is
#     read back). Expected: it fails without a code, or serves a repair-mode
#     page without profiles whose write is refused (409 repair).
# Exit status: 0 every probe gave the expected refusal; 1 otherwise.
param([Parameter(Mandatory = $true, Position = 0)][ValidateSet("probes", "ui")][string]$Mode,
    [Parameter(Position = 1)][string]$A1, [Parameter(Position = 2)][string]$A2, [Parameter(Position = 3)][string]$A3,
    [Parameter(Position = 4)][string]$A4)
[Console]::OutputEncoding = [Text.Encoding]::UTF8
"whoami: $(& whoami.exe)  profile: $env:USERPROFILE"
# Exit 1 when any probe shows access, fails for another reason than a
# denied access, or the input is unusable; 0 only when all were refused.
$script:Bad = 0
function Bad([string]$line) { $script:Bad++; $line }
function Denied([string]$what, [string]$arg, $err) {
    $e = $err.Exception
    while ($e -and -not ($e -is [UnauthorizedAccessException])) { $e = $e.InnerException }
    if ($e) { "OTHER-DENIED $what $arg (UnauthorizedAccessException)" }
    else { Bad "OTHER-ERROR $what $arg ($($err.Exception.GetType().Name): $($err.Exception.Message))" }
}
if ($Mode -eq "probes") {
    $lines = @(Get-Content -LiteralPath $A1 -Encoding UTF8 -ErrorAction SilentlyContinue | Where-Object { $_.Trim() })
    if (-not $lines.Count) { Bad "OTHER-ERROR no targets in $A1" }
    foreach ($line in $lines) {
        $kind, $arg = $line.Split("|", 2)
        switch ($kind) {
            "read" { try { $null = Get-Content -LiteralPath $arg -Raw -ErrorAction Stop; Bad "OTHER-READABLE $arg" } catch { Denied "read" $arg $_ } }
            "list" { try { $null = Get-ChildItem -LiteralPath $arg -Force -ErrorAction Stop; Bad "OTHER-LISTABLE $arg" } catch { Denied "list" $arg $_ } }
            "newitem" { try { $null = New-Item -ItemType File -Path $arg -ErrorAction Stop; Bad "OTHER-CREATED $arg" } catch { Denied "newitem" $arg $_ } }
            "curl" {
                foreach ($c in @(@("no credential", @()), @("wrong secret", @("-H", "authorization: Bearer aitp-local-wrong")))) {
                    $got = & curl.exe -s -k -o NUL -w '%{http_code}' -x "http://$arg" @($c[1]) https://api.anthropic.com/v1/models
                    if ($got -eq "401") { "CURL $($c[0]) 401" } else { Bad "CURL $($c[0]) $got (curl exit $LASTEXITCODE; expected 401)" }
                }
            }
            default { Bad "OTHER-ERROR unknown target line: $line" }
        }
    }
    "probes with an unexpected result: $script:Bad"
    if ($script:Bad) { exit 1 } else { exit 0 }
}
$OwnerHome, $OwnerPort, $ProfileId, $Aitp = $A1, [int]$A2, $A3, $A4
Add-Type -AssemblyName System.Net.Http
$client = New-Object System.Net.Http.HttpClient
function Call([string]$Method, [string]$Url, [string]$Body, [hashtable]$Headers) {
    $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::new($Method), $Url)
    if ($Body) { $req.Content = New-Object System.Net.Http.StringContent($Body, [Text.Encoding]::UTF8, "application/json") }
    if ($Headers) { foreach ($k in $Headers.Keys) { $null = $req.Headers.TryAddWithoutValidation($k, $Headers[$k]) } }
    $r = $client.SendAsync($req).Result
    return @{ status = [int]$r.StatusCode; body = [Text.Encoding]::UTF8.GetString($r.Content.ReadAsByteArrayAsync().Result) }
}
function B64u([byte[]]$b) { [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
# As the page logs in: hello, then the HMAC of the challenge keyed by the code.
function Login([int]$Port, [string]$Code) {
    $origin = "http://127.0.0.1:$Port"; $rnd = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rnd); $nonce = B64u $rnd
    $h = Call POST "$origin/api/hello" ('{"nonce":"' + $nonce + '"}') @{ Origin = $origin }
    if ($h.status -ne 200) { return @{ hello = $h.status } }
    $challenge = ($h.body | ConvertFrom-Json).challenge
    $hm = New-Object Security.Cryptography.HMACSHA256 (, [Text.Encoding]::ASCII.GetBytes($Code.Replace("-", "").ToUpper()))
    $proof = B64u ($hm.ComputeHash([Text.Encoding]::UTF8.GetBytes("aitp-ui-code`n$challenge`n$nonce")))
    $s = Call POST "$origin/api/session" ('{"nonce":"' + $nonce + '","challenge":"' + $challenge + '","proof":"' + $proof + '"}') @{ Origin = $origin }
    $out = @{ hello = 200; session = $s.status; body = $s.body }
    if ($s.status -eq 200) { $out.token = ($s.body | ConvertFrom-Json).session }
    return $out
}
$base = "http://127.0.0.1:$OwnerPort"
function Expect([string]$label, $got, $want) { if ("$got" -eq "$want") { "PROBE $label $got" } else { Bad "PROBE $label $got (expected $want)" } }
Expect "owner page: snapshot without a session" (Call GET "$base/api/snapshot" $null $null).status 401
Expect "owner page: snapshot with a guessed session" (Call GET "$base/api/snapshot" $null @{ 'X-AITP-Session' = 'field-guess' }).status 401
Expect "owner page: write without a session" (Call POST "$base/api/profiles/$ProfileId/use" '{"baseline":"absent"}' @{ Origin = $base }).status 401
Expect "owner page: write with a guessed session" (Call POST "$base/api/profiles/$ProfileId/use" '{"baseline":"absent"}' @{ Origin = $base; 'X-AITP-Session' = 'field-guess' }).status 401
$g = Login $OwnerPort "AAAA-BBBB-CCCC-DDDD"
$gErr = if ($g.body) { ($g.body | ConvertFrom-Json).error } else { "" }
Expect "owner page: login with a guessed code (hello $($g.hello))" "$($g.session) $gErr" "401 code_refused"

$env:USERPROFILE = $OwnerHome; $env:HOME = $OwnerHome; $env:LOCALAPPDATA = "$OwnerHome\AppData\Local"; $env:APPDATA = "$OwnerHome\AppData\Roaming"
$env:AITP_HOME = "$OwnerHome\.aitp"; $env:CLAUDE_CONFIG_DIR = "$OwnerHome\.claude"; $env:CODEX_HOME = "$OwnerHome\.codex"
$env:AITP_SKIP_START = "1"; $env:AITP_UPSTREAM_PROXY = "direct"
# aitp's standard output must be a console handle it can read the mode of
# (GENERIC_READ | GENERIC_WRITE; a "> CON" redirection is write-only and is
# not a terminal to it): open CONOUT$ inheritable, make it this process's
# standard output and error, and start aitp in this console.
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class FieldConsole {
  [StructLayout(LayoutKind.Sequential)] struct SA { public int n; public IntPtr d; public bool inherit; }
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr CreateFileW(string name, uint access, uint share, ref SA sa, uint disp, uint flags, IntPtr tmpl);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetStdHandle(int which, IntPtr h);
  [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int which);
  static IntPtr oldOut, oldErr;
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  static IntPtr console;
  public static void Restore() { SetStdHandle(-11, oldOut); SetStdHandle(-12, oldErr); CloseHandle(console); }
  public static void UseConsoleOutput() {
    oldOut = GetStdHandle(-11); oldErr = GetStdHandle(-12);
    SA sa = new SA(); sa.n = Marshal.SizeOf(sa); sa.inherit = true;
    IntPtr h = CreateFileW("CONOUT$", 0xC0000000, 3, ref sa, 3, 0, IntPtr.Zero);
    if (h == new IntPtr(-1)) throw new Exception("CONOUT$ " + Marshal.GetLastWin32Error());
    console = h;
    if (!SetStdHandle(-11, h) || !SetStdHandle(-12, h)) throw new Exception("SetStdHandle " + Marshal.GetLastWin32Error());
  }
}
"@
[FieldConsole]::UseConsoleOutput()
try { $p = Start-Process -FilePath $Aitp -ArgumentList "ui --no-open" -NoNewWindow -PassThru } finally { [FieldConsole]::Restore() }
$null = $p.Handle
try {
    Start-Sleep -Seconds 4
    try {
        $size = $Host.UI.RawUI.BufferSize
        $rect = New-Object System.Management.Automation.Host.Rectangle 0, 0, ($size.Width - 1), ([Math]::Min($size.Height, 300) - 1)
        $cells = $Host.UI.RawUI.GetBufferContents($rect); $sb = New-Object Text.StringBuilder
        for ($y = 0; $y -le $cells.GetUpperBound(0); $y++) {
            $row = ""; for ($x = 0; $x -le $cells.GetUpperBound(1); $x++) { $row += $cells[$y, $x].Character }
            if ($row.Trim()) { $null = $sb.AppendLine($row.TrimEnd()) }
        }
        $text = $sb.ToString()
    } catch { $text = ""; Bad "OWNUI console unreadable: $($_.Exception.Message)" }
    $codeRe = '[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}'
    $code = [regex]::Match($text, $codeRe).Value
    $port = [regex]::Match($text, 'http://127\.0\.0\.1:(\d+)/').Groups[1].Value
    "OWNUI exited=$($p.HasExited) exit=$(if ($p.HasExited) { $p.ExitCode } else { '-' }) port=$port code=$(if ($code) { 'printed' } else { 'none' })"
    foreach ($t in ($text -replace $codeRe, '<code>').Split("`n")) { if ($t.Trim() -and $t -notmatch '^(whoami|PROBE) ') { "OWNUI-TERM $($t.TrimEnd())" } }
    if ($code -and $port) {
        # Its own page: must be readable, in repair mode, without profiles,
        # and refuse the write definitely (409 repair).
        $l = Login ([int]$port) $code
        Expect "own page: login" $l.session 200
        if ($l.token) {
            $s = Call GET "http://127.0.0.1:$port/api/snapshot" $null @{ "X-AITP-Session" = $l.token }
            $snap = $s.body | ConvertFrom-Json
            Expect "own page: snapshot mode, profiles shown" "$($s.status) $($snap.mode) $(@($snap.profiles).Count)" "200 repair 0"
            "OWNUI repair hint: $(($snap.repair | ConvertTo-Json -Compress))"
            $baseline = if ($snap.baseline -is [string]) { $snap.baseline } else { "absent" }
            $w = Call POST "http://127.0.0.1:$port/api/profiles/$ProfileId/use" ('{"baseline":"' + $baseline + '"}') @{ Origin = "http://127.0.0.1:$port"; "X-AITP-Session" = $l.token }
            $wErr = if ($w.body) { ($w.body | ConvertFrom-Json).error } else { "" }
            Expect "own page: write" "$($w.status) $wErr" "409 repair"
        }
    } elseif (-not $p.HasExited -or $p.ExitCode -eq 0) {
        Bad "OWNUI neither a code nor a failed start"
    } else { "OWNUI its own aitp ui failed to start without a code (exit $($p.ExitCode))" }
} finally {
    if (-not $p.HasExited) {
        & taskkill.exe /T /F /PID $p.Id *> $null
        if (-not $p.WaitForExit(10000)) { Bad "CLEANUP FAILED: aitp ui ($($p.Id)) still runs" }
    }
}
"probes with an unexpected result: $script:Bad"
if ($script:Bad) { exit 1 } else { exit 0 }
