# AITP installer for Windows (Windows PowerShell 5.1 or PowerShell 7).
#
#   powershell -c "irm https://aitp.lol/setup.ps1 | iex; Install-Aitp -BaseUrl 'https://gateway.example.com' -ApiKey '<api_key>'"
#
# runs the same from CMD or PowerShell (aitp.lol serves the latest release's
# setup.ps1, https://github.com/2742zdz/AITP/releases/latest/download/setup.ps1).
# Piped into iex, this script only defines the function Install-Aitp: it
# declares no script parameters (iex would reset same-named variables of the
# caller) and keeps everything else inside the function. Run with arguments,
# it calls Install-Aitp with them at once, as in
#
#   & ([scriptblock]::Create((irm https://aitp.lol/setup.ps1))) `
#       -BaseUrl 'https://gateway.example.com' -ApiKey '<api_key>'
#
# (arguments are passed on with @args: use `-Name value`, not `-Name:value`).
# Inside the double quotes of `powershell -c "..."`, CMD expands %NAME% (and
# !NAME! with delayed expansion) and a calling PowerShell expands $ and the
# backtick: for a key with any of " % ! $ ` leave out -ApiKey and type the
# key when asked.
#
# Downloads aitp-manifest.json of the latest GitHub release, checks it,
# downloads the program for this machine from that same release (by its
# version, so a release published meanwhile cannot mix in), checks its size
# and SHA-256 against the manifest, installs it (default
# %LOCALAPPDATA%\AITP\bin\aitp.exe, added to the user PATH), then runs
# `aitp init`, which configures Claude Code and starts (or refreshes) the
# local proxy, and then `aitp migrate`, which moves the local proxies of every
# environment onto the one local service.
#
# Replacing an installed aitp.exe: first the downloaded program runs
# `aitp migrate --stop-for-update --installed-exe <installed aitp.exe>`, which
# stops everything that runs the installed program and prints one line
# `stopped: <environment directory>` for each local proxy it stopped, and
# `stopped-service: <program root>` when it stopped the single service of an
# installed 0.3 program. If it fails (or anything fails before the
# replacement), the installed program starts those again
# (`aitp --instance-dir <directory> start`; `AITP_HOME=<root> aitp
# --environment all start`) and nothing is replaced; its failure message
# carries the reason it reported. `aitp migrate` itself (which starts the
# service) writes straight to the console: no command that may start a
# long-lived process is read through a pipe it could inherit. With
# -InstallOnly, -NoStart or AITP_SKIP_START=1 no migrate command runs: the
# running Claude and Codex proxies are stopped, the program replaced and the
# proxies started again (a failure to start one fails the setup), and the
# summary says to run `aitp migrate`. Windows lets a running program be
# renamed, so a replacement succeeds under a program that still runs: in both
# modes the downloaded program's read-only
# `aitp __check-replaced --installed-exe <installed aitp.exe>` must exit with 0
# (nothing runs from aitp.exe or an .aitp.replace.*.bak it was renamed to)
# after the replacement, and in the second mode also before it. Only exit
# code 0 counts as success, for every command setup runs.
#
# Trust: the manifest and the program are trusted because they come over
# HTTPS from GitHub. This script does not check the manifest's minisign
# signature; `aitp update` does (see README).
#
# -Proxy http://[user:password@]host:port is used only for these downloads
# (WebClient.Proxy); it is never printed or stored, and `aitp init` does not
# get it. AITP's own traffic follows `aitp upstream-proxy` (default: the
# system proxy).
#
# For tests only: -DownloadBase URL (or AITP_SETUP_DOWNLOAD_BASE) reads the
# manifest and the program from one flat directory instead, and
# AITP_SETUP_RELEASES_URL replaces https://github.com/2742zdz/AITP/releases.
#
# Errors are thrown, never `exit`: run as a script block or with iex, `exit`
# would close the user's PowerShell window.

function Install-Aitp {
    param(
        [string]$BaseUrl = "",
        [string]$ApiKey = "",
        [string]$DownloadBase = "",
        [string]$InstallDir = "",
        [switch]$NoStart,
        [switch]$Codex,
        [switch]$CodexOnly,
        [switch]$GrokOnly,
        [switch]$GrokReplace,
        [switch]$Antigravity,
        [switch]$AntigravityOnly,
        [string]$AntigravityApiKey = "",
        [switch]$AntigravityReplace,
        [switch]$InstallOnly,
        [string]$Proxy = "",
        [switch]$Verbose,
        [switch]$Help
    )

    $ErrorActionPreference = "Stop"

    $GitHubReleases = "https://github.com/2742zdz/AITP/releases"
    $ManifestName = "aitp-manifest.json"
    $ManifestLimit = 1048576
    $ProgramMin = 1048576
    $ProgramMax = 67108864
    $VersionPattern = '(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})'
    $EntryPattern = '\{"sha256":"([0-9a-f]{64})","size":(0|[1-9][0-9]{0,9})\}'
    $OnWindows = ($PSVersionTable.PSEdition -ne "Core") -or $IsWindows

    function Write-Setup {
        param([string]$Message)
        [Console]::Error.WriteLine("aitp-setup: $Message")
    }

    # A step shown only with -Verbose.
    function Write-Detail {
        param([string]$Message)
        if ($Verbose) { Write-Setup $Message }
    }

    # A line of the short summary, without the prefix.
    function Write-Note {
        param([string]$Message)
        [Console]::Error.WriteLine($Message)
    }

    function Show-Usage {
        @'
Usage: Install-Aitp -BaseUrl URL -ApiKey KEY [options]

  -BaseUrl URL          The Gateway base URL (passed to `aitp init`).
  -ApiKey KEY           The Gateway API key. Omitted: asked for on the console.
  -InstallDir DIR       Install directory (default: %LOCALAPPDATA%\AITP\bin).
  -NoStart              Configure, but do not start the local proxy (a proxy
                        stopped to replace the program is started again) and
                        do not run `aitp migrate` (run it later).
  -Codex                Also configure Codex (`aitp init-codex`).
  -CodexOnly            Only configure Codex (`aitp init-codex`); do not
                        configure Claude Code, Antigravity or Grok.
  -GrokOnly             Only configure Grok (`aitp init-grok`); do not
                        configure Claude Code, Codex or Antigravity.
  -GrokReplace          Pass --replace to `aitp init-grok` (requires
                        -GrokOnly).
  -AntigravityOnly      Only configure Antigravity Gateway mode
                        (`aitp init-antigravity`); do not configure Claude Code,
                        Codex or Grok.
  -Antigravity          Also configure Antigravity Gateway mode
                        (`aitp init-antigravity`). Requires -AntigravityApiKey.
  -AntigravityApiKey KEY
                        API key for Antigravity Gateway mode (note: visible in
                        process argv while `aitp init-antigravity` runs).
  -AntigravityReplace   Pass --replace to `aitp init-antigravity`.
  -InstallOnly          Only install or update the program; configure nothing
                        and do not run `aitp migrate`
                        (-BaseUrl and -ApiKey are then optional).
  -Proxy URL            Download through this HTTP proxy
                        (http://host:port or http://user:password@host:port).
                        Only for the download: AITP itself then follows
                        `aitp upstream-proxy` (default: the system proxy).
  -Verbose              Show every step (default: a short summary; warnings
                        and errors are always shown).

AITP is downloaded from the latest release of https://github.com/2742zdz/AITP.
Environment (lower precedence than the parameters): AITP_INSTALL_DIR.
'@
    }

    # An absolute http(s) URL without credentials, query, fragment or spaces.
    function Assert-Url {
        param([string]$What, [string]$Url)
        if ($Url -cnotmatch '\Ahttps?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(/[^\s?#]*)?\z') {
            throw "$What is not an http(s) URL without credentials, query or fragment (the value is not shown)."
        }
    }

    # Plain http only to this machine (tests), or with AITP_SETUP_ALLOW_HTTP=1.
    function Assert-DownloadScheme {
        param([string]$Url)
        if ($Url.StartsWith("https://", [StringComparison]::Ordinal)) { return }
        $hostName = ([Uri]$Url).Host
        if (@("127.0.0.1", "localhost", "[::1]", "::1") -contains $hostName) { return }
        if ($env:AITP_SETUP_ALLOW_HTTP -eq "1") { return }
        throw "Refusing to download over plain http from $Url."
    }

    function Get-Sha256 {
        param([string]$Path)
        $algorithm = [Security.Cryptography.SHA256]::Create()
        $stream = [IO.File]::OpenRead($Path)
        try {
            return ([BitConverter]::ToString($algorithm.ComputeHash($stream))).Replace("-", "").ToLowerInvariant()
        }
        finally {
            $stream.Dispose()
            $algorithm.Dispose()
        }
    }

    function Get-AssetName {
        # The native architecture: the registry value is not changed by WOW64 or
        # by x64 emulation on ARM64, unlike the process environment.
        $architecture = ""
        try {
            $architecture = [string](Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" -Name PROCESSOR_ARCHITECTURE -ErrorAction Stop).PROCESSOR_ARCHITECTURE
        }
        catch {
            $architecture = ""
        }
        if ([string]::IsNullOrWhiteSpace($architecture)) {
            $architecture = [string]$env:PROCESSOR_ARCHITEW6432
        }
        if ([string]::IsNullOrWhiteSpace($architecture)) {
            $architecture = [string]$env:PROCESSOR_ARCHITECTURE
        }
        switch ($architecture.Trim().ToUpperInvariant()) {
            "AMD64" { return "aitp-windows-x86_64.exe" }
            "X64" { return "aitp-windows-x86_64.exe" }
            "ARM64" { return "aitp-windows-aarch64.exe" }
            default { throw "Unsupported Windows architecture: '$architecture'." }
        }
    }

    # -Proxy: http://[user:password@]host:port as a WebProxy (credentials
    # percent-decoded). The value is never shown: it may hold a password.
    function New-DownloadProxy {
        param([string]$Url)
        $match = [regex]::Match($Url, '\Ahttp://(?:([A-Za-z0-9._~%!$&''()*+,;=:-]+)@)?([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):([0-9]{1,5})/?\z')
        if (-not $match.Success) {
            throw "-Proxy must be http://host:port or http://user:password@host:port (the value is not shown)."
        }
        $port = [int]$match.Groups[3].Value
        if ($port -lt 1 -or $port -gt 65535) { throw "-Proxy has no valid port (the value is not shown)." }
        # Windows PowerShell 5.1 (.NET Framework) still connects directly to a
        # loopback address (only the test download sources use one).
        $webProxy = New-Object Net.WebProxy -ArgumentList @(("http://" + $match.Groups[2].Value + ":" + $port), $false)
        if ($match.Groups[1].Success) {
            $userInfo = $match.Groups[1].Value
            $colon = $userInfo.IndexOf(':')
            $user = if ($colon -ge 0) { $userInfo.Substring(0, $colon) } else { $userInfo }
            $password = if ($colon -ge 0) { $userInfo.Substring($colon + 1) } else { "" }
            $webProxy.Credentials = New-Object Net.NetworkCredential -ArgumentList @([Uri]::UnescapeDataString($user), [Uri]::UnescapeDataString($password))
        }
        return $webProxy
    }

    # Through $DownloadProxy (Invoke-AitpSetup's, from -Proxy) when set.
    function Save-Url {
        param([string]$Url, [string]$Destination, [long]$Limit)
        $client = New-Object Net.WebClient
        if ($DownloadProxy) { $client.Proxy = $DownloadProxy }
        try {
            $client.DownloadFile($Url, $Destination)
        }
        catch {
            if (-not $DownloadProxy) { throw "Download failed: $Url ($($_.Exception.Message))" }
            # Through -Proxy: no message text that a server or proxy could
            # have supplied (a status description), only the status code or
            # the kind of failure.
            $failure = $_.Exception
            while ($failure -is [Management.Automation.MethodInvocationException] -and $failure.InnerException) { $failure = $failure.InnerException }
            $reason = if ($failure -is [Net.WebException] -and $failure.Response -is [Net.HttpWebResponse]) {
                "HTTP " + [int]$failure.Response.StatusCode
            }
            elseif ($failure -is [Net.WebException]) { [string]$failure.Status }
            else { $failure.GetType().Name }
            throw "Download failed: $Url ($reason, through the proxy given with -Proxy)"
        }
        finally {
            $client.Dispose()
        }
        if ((Get-Item -LiteralPath $Destination).Length -gt $Limit) {
            throw "$Url is larger than $Limit bytes."
        }
    }

    function Compare-Version {
        param([string]$Left, [string]$Right)
        $a = $Left.Split('.'); $b = $Right.Split('.')
        for ($i = 0; $i -lt 3; $i++) {
            $x = [long]$a[$i]; $y = [long]$b[$i]
            if ($x -lt $y) { return -1 }
            if ($x -gt $y) { return 1 }
        }
        return 0
    }

    # Quotes one argument with the CommandLineToArgvW rules (Windows PowerShell
    # 5.1 has only the single-string ProcessStartInfo.Arguments).
    function ConvertTo-Argument {
        param([AllowEmptyString()][string]$Value)
        if ($Value.Length -eq 0) { return '""' }
        if ($Value -notmatch '[\s"]') { return $Value }
        $builder = New-Object Text.StringBuilder
        $null = $builder.Append('"')
        $backslashes = 0
        foreach ($character in $Value.ToCharArray()) {
            if ($character -eq [char]'\') { $backslashes++; continue }
            if ($character -eq [char]'"') {
                $null = $builder.Append([string]::new([char]'\', $backslashes * 2 + 1)).Append('"')
                $backslashes = 0
                continue
            }
            if ($backslashes -gt 0) {
                $null = $builder.Append([string]::new([char]'\', $backslashes))
                $backslashes = 0
            }
            $null = $builder.Append($character)
        }
        $null = $builder.Append([string]::new([char]'\', $backslashes * 2)).Append('"')
        return $builder.ToString()
    }

    # The non-empty lines of a program's messages, trimmed, one per line
    # (what a failure reports as its reason; "" when there is none).
    function Get-Reason {
        param([string[]]$Text)
        $lines = @(@($Text | ForEach-Object { "$_" -split "\r?\n" }) | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -gt 0 })
        return [string]::Join([Environment]::NewLine, [string[]]$lines)
    }

    # Runs the program with its output on this console (not in a pipeline that
    # a detached proxy could keep open) and returns its exit code. -Quiet reads
    # standard output and shows it only on failure: only for commands that
    # start no proxy (`stop`, run by the program being replaced, which may
    # predate --brief); standard error always reaches the console directly.
    # A command that may start a long-lived process (init, start, migrate)
    # never runs with -Quiet or any other redirection: the process it starts
    # could inherit the pipe's write end, and reading it would never end.
    function Invoke-Program {
        param([string]$Path, [string[]]$Arguments, [hashtable]$Environment = @{}, [switch]$Quiet)
        $startInfo = New-Object Diagnostics.ProcessStartInfo
        $startInfo.FileName = $Path
        $startInfo.UseShellExecute = $false
        $startInfo.RedirectStandardOutput = [bool]$Quiet
        if ($Quiet) { $startInfo.StandardOutputEncoding = New-Object Text.UTF8Encoding -ArgumentList $false }
        $startInfo.Arguments = [string]::Join(" ", [string[]]@($Arguments | ForEach-Object { ConvertTo-Argument $_ }))
        foreach ($name in $Environment.Keys) {
            $startInfo.EnvironmentVariables[$name] = [string]$Environment[$name]
        }
        $process = [Diagnostics.Process]::Start($startInfo)
        try {
            $output = if ($Quiet) { $process.StandardOutput.ReadToEnd() } else { "" }
            $process.WaitForExit()
            $code = [int]$process.ExitCode
            if ($code -ne 0 -and $output) { [Console]::Error.Write($output) }
            return $code
        }
        finally {
            $process.Dispose()
        }
    }

    # Whether the local proxy of environment $Product (claude, codex) runs:
    # `aitp --environment <product> status` exits with 0 and reports
    # "service active: yes" (anything else: not known to run).
    function Test-ProxyActive {
        param([string]$Path, [string]$Product)
        try {
            $startInfo = New-Object Diagnostics.ProcessStartInfo
            $startInfo.FileName = $Path
            $startInfo.UseShellExecute = $false
            $startInfo.RedirectStandardOutput = $true
            $startInfo.Arguments = "--environment $Product status"
            $process = [Diagnostics.Process]::Start($startInfo)
            try {
                $output = $process.StandardOutput.ReadToEnd()
                $process.WaitForExit()
                $code = [int]$process.ExitCode
            }
            finally {
                $process.Dispose()
            }
            return ($code -eq 0) -and (@($output -split "\r?\n") -ccontains "service active: yes")
        }
        catch {
            return $false
        }
    }

    # Starts again, once, the proxies this run stopped ($State.Stopped) that do
    # not run now: after a failure, and after `aitp init` (which starts only its
    # own). Entries are environment directories (stopped by `aitp migrate
    # --stop-for-update`: `aitp --instance-dir <directory> start`) or products
    # (stopped by `aitp --environment <product> stop`). The single services
    # it stopped ($State.StoppedServices, program roots from `stopped-service:`
    # lines) are started with `AITP_HOME=<root> aitp --environment all start`.
    # Returns one message per proxy or service that could not be started again
    # (none: nothing).
    function Restore-Proxies {
        if ($State.Stopped.Count -eq 0 -and $State.StoppedServices.Count -eq 0) { return }
        $stopped = @($State.Stopped)
        $State.Stopped.Clear()
        $services = @($State.StoppedServices)
        $State.StoppedServices.Clear()
        $path = $State.Program
        if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
            "the stopped AITP local proxies ($(@($stopped + $services) -join ', ')) cannot be started again: $path is missing"
            return
        }
        foreach ($entry in $stopped) {
            if ($State.ByDirectory) {
                $arguments = @("--instance-dir", $entry, "start")
                $shown = "aitp --instance-dir `"$entry`" start"
            }
            else {
                # Known to run (init started it): skipped; not known: `start`
                # (harmless on a running proxy), whose exit code decides.
                if (Test-ProxyActive $path $entry) { continue }
                $arguments = @("--environment", $entry, "start")
                $shown = "aitp --environment $entry start"
            }
            Write-Detail "starting the AITP local proxy ($entry) again"
            try {
                $code = Invoke-Program $path $arguments
                if ($code -ne 0) { "$shown exited with $code" }
            }
            catch {
                "could not start the AITP local proxy ($entry): $($_.Exception.Message)"
            }
        }
        foreach ($root in $services) {
            $shown = "AITP_HOME=`"$root`" aitp --environment all start"
            Write-Detail "starting the AITP service of $root again"
            try {
                $code = Invoke-Program $path @("--environment", "all", "start") -Environment @{ AITP_HOME = $root }
                if ($code -ne 0) { "$shown exited with $code" }
            }
            catch {
                "could not start the AITP service of ${root}: $($_.Exception.Message)"
            }
        }
    }

    # Restore-Proxies on the way to success: a proxy that cannot be started
    # again fails the setup.
    function Assert-ProxiesRestored {
        $failures = @(Restore-Proxies)
        if ($failures.Count -eq 0) { return }
        foreach ($failure in $failures) { Write-Setup "error: $failure" }
        throw "Not every AITP local proxy stopped to replace the program could be started again (see above); start it with the command shown."
    }

    # `aitp migrate --stop-for-update --installed-exe <installed>`, run by the
    # downloaded program before the installed one is replaced. It starts no
    # proxy, so its standard output (UTF-8) is read: every line
    # `stopped: <environment directory>` goes to $State.Stopped and every line
    # `stopped-service: <program root>` to $State.StoppedServices (started
    # again with the installed program if anything fails before the
    # replacement);
    # its standard error and the rest are the reason of a failure ($State.Reason,
    # shown once, in the failure message); on success standard error is shown
    # and the rest only with -Verbose. Returns its exit code. It starts no
    # process, so reading its output through pipes cannot hang.
    function Invoke-StopForUpdate {
        param([string]$Program, [string]$Installed)
        $startInfo = New-Object Diagnostics.ProcessStartInfo
        $startInfo.FileName = $Program
        $startInfo.UseShellExecute = $false
        $startInfo.RedirectStandardOutput = $true
        $startInfo.StandardOutputEncoding = New-Object Text.UTF8Encoding -ArgumentList $false
        $startInfo.RedirectStandardError = $true
        $startInfo.StandardErrorEncoding = New-Object Text.UTF8Encoding -ArgumentList $false
        $startInfo.Arguments = [string]::Join(" ", [string[]]@(@("migrate", "--stop-for-update", "--installed-exe", $Installed) | ForEach-Object { ConvertTo-Argument $_ }))
        $State.Program = $Installed
        $State.ByDirectory = $true
        try {
            $process = [Diagnostics.Process]::Start($startInfo)
        }
        catch {
            throw "Could not run the downloaded program ($($_.Exception.Message)); nothing was replaced."
        }
        try {
            $errorRead = $process.StandardError.ReadToEndAsync()
            $output = $process.StandardOutput.ReadToEnd()
            $process.WaitForExit()
            $code = [int]$process.ExitCode
            $errors = $errorRead.Result
        }
        finally {
            $process.Dispose()
        }
        $other = New-Object Collections.ArrayList
        # Only complete lines count: the part after the last line break (cut
        # short when the program died) is never taken as a stopped proxy.
        $lines = @($output -split "\n")
        $tail = $lines[$lines.Count - 1].TrimEnd("`r")
        if ($tail.Length -gt 0) {
            if ($tail.StartsWith("stopped", [StringComparison]::Ordinal)) {
                Write-Setup "warning: aitp migrate --stop-for-update ended in an incomplete line '$tail'; that local proxy is not started again by setup (check it with aitp status)"
            }
            else { $null = $other.Add($tail) }
        }
        foreach ($line in @($lines | Select-Object -First ($lines.Count - 1))) {
            $line = $line.TrimEnd("`r")
            if ($line.StartsWith("stopped: ", [StringComparison]::Ordinal) -and $line.Length -gt 9) {
                $stoppedDirectory = $line.Substring(9)
                if (-not $State.Stopped.Contains($stoppedDirectory)) { $null = $State.Stopped.Add($stoppedDirectory) }
                Write-Detail "stopped the AITP local proxy in $stoppedDirectory to replace the program"
            }
            elseif ($line.StartsWith("stopped-service: ", [StringComparison]::Ordinal) -and $line.Length -gt 17) {
                $stoppedRoot = $line.Substring(17)
                if (-not $State.StoppedServices.Contains($stoppedRoot)) { $null = $State.StoppedServices.Add($stoppedRoot) }
                Write-Detail "stopped the AITP service of $stoppedRoot to replace the program"
            }
            elseif ($line.Length -gt 0) { $null = $other.Add($line) }
        }
        # Its reason, for the failure message (shown there once, not also
        # here): what it wrote to standard error, and its other output lines.
        $State.Reason = Get-Reason (@($errors) + @($other))
        if ($code -eq 0) {
            if ($errors) { [Console]::Error.Write($errors) }
            if ($Verbose) { foreach ($line in $other) { [Console]::Error.WriteLine($line) } }
        }
        return $code
    }

    # Whether anything still runs the installed program $Installed (or an old
    # program that Move-Replace renamed aside: Windows lets a running program
    # be renamed, and it goes on running from the .aitp.replace.*.bak):
    # `aitp __check-replaced --installed-exe <installed>`, read-only, run by
    # the downloaded program (never by the one at $Installed). Exit 0: nothing
    # runs from there; anything else (1: something does, its pids on standard
    # output, shown) counts as not checked. Throws $Failure then.
    function Assert-NothingRuns {
        param([string]$Program, [string]$Installed, [string]$Failure, [string]$Then)
        $code = Invoke-Program $Program @("__check-replaced", "--installed-exe", $Installed) -Quiet
        if ($code -eq 1) {
            throw "$Failure (aitp __check-replaced exited with $code; see above). Close the program it names (an aitp claude, aitp logs or aitp ui terminal, or a local proxy), then run $Then."
        }
        if ($code -ne 0) {
            throw "$Failure (aitp __check-replaced exited with ${code}: it could not check; see above). Run $Then."
        }
    }

    # The version an aitp program reports ("aitp X.Y.Z"), or "".
    function Get-ProgramVersion {
        param([string]$Path)
        try {
            $output = (& $Path --version 2>$null | Out-String).Trim()
        }
        catch {
            return ""
        }
        if ($output -cmatch "\Aaitp ($VersionPattern)\z") { return $Matches[1] }
        return ""
    }

    # Replaces $Destination with $Source (same directory), retrying while a
    # process that is shutting down still holds the old program: the old program
    # is renamed aside, the new one renamed into place; if that fails, the old one
    # is renamed back, so $Destination is never left missing unnoticed.
    function Move-Replace {
        param([string]$Source, [string]$Destination, [int]$Attempts = 120)
        for ($attempt = 1; ; $attempt++) {
            $aside = $null
            try {
                if (Test-Path -LiteralPath $Destination -PathType Leaf) {
                    $aside = Join-Path (Split-Path -Parent $Destination) (".aitp.replace." + [guid]::NewGuid().ToString("N") + ".bak")
                    [IO.File]::Move($Destination, $aside)
                }
                [IO.File]::Move($Source, $Destination)
            }
            catch {
                $failure = $_.Exception.Message
                if ($aside -and (Test-Path -LiteralPath $aside -PathType Leaf) -and -not (Test-Path -LiteralPath $Destination)) {
                    try {
                        [IO.File]::Move($aside, $Destination)
                    }
                    catch {
                        throw "Could not replace $Destination ($failure), nor put the previous program back ($($_.Exception.Message)): it is at $aside; rename it to $(Split-Path -Leaf $Destination)."
                    }
                }
                if ($attempt -ge $Attempts) {
                    $outcome = if (Test-Path -LiteralPath $Destination -PathType Leaf) { "the previous program is still installed" } else { "nothing is installed" }
                    throw "Could not replace $Destination ($failure); $outcome. Stop AITP (aitp stop) or close programs started by it, then run setup again."
                }
                Start-Sleep -Milliseconds 250
                continue
            }
            # The old program may still be running (then it stays; uninstall removes it).
            if ($aside) { Remove-Item -LiteralPath $aside -Force -ErrorAction SilentlyContinue }
            return
        }
    }

    # Moves $Source to $Destination (aitp-previous.exe), replacing whatever is
    # there without writing through it: a link is removed, not followed. A
    # failure only loses the copy of the previous program.
    function Set-PreviousProgram {
        param([string]$Source, [string]$Destination)
        try {
            # Deleting a file or a link never follows it; a link to a directory
            # (or an empty directory) goes with Directory.Delete.
            try { [IO.File]::Delete($Destination) } catch { }
            if ([IO.Directory]::Exists($Destination)) {
                try { [IO.Directory]::Delete($Destination, $false) } catch { }
            }
            [IO.File]::Move($Source, $Destination)
        }
        catch {
            Write-Setup "warning: could not keep the previous program at $Destination ($($_.Exception.Message))"
            Remove-Item -LiteralPath $Source -Force -ErrorAction SilentlyContinue
        }
    }

    function Add-UserPath {
        param([string]$Directory)
        $comparison = [StringComparison]::OrdinalIgnoreCase
        $userPath = [string][Environment]::GetEnvironmentVariable("Path", "User")
        $present = $false
        foreach ($part in $userPath.Split(';')) {
            if ($part.Trim().Length -gt 0 -and [string]::Equals($part.TrimEnd('\'), $Directory.TrimEnd('\'), $comparison)) {
                $present = $true
            }
        }
        if (-not $present) {
            $newPath = if ([string]::IsNullOrWhiteSpace($userPath)) { $Directory } else { $userPath.TrimEnd(';') + ";" + $Directory }
            [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
            Write-Detail "added $Directory to your user PATH (new terminals)"
        }
    }

    function Test-OnPath {
        param([string]$Directory)
        foreach ($part in ([string]$env:Path).Split([IO.Path]::PathSeparator)) {
            if ($part.Trim().Length -gt 0 -and
                [string]::Equals($part.TrimEnd('\', '/'), $Directory.TrimEnd('\', '/'), [StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
        return $false
    }

    # Checks the manifest (the canonical form the release writes: one line of
    # sorted, compact JSON) and returns the release entry of $Asset.
    function Read-Manifest {
        param([string]$Path, [string]$Asset)
        $bytes = [IO.File]::ReadAllBytes($Path)
        foreach ($byte in $bytes) {
            if ($byte -ge 0x80) { throw "The manifest is not an AITP release manifest (not ASCII)." }
        }
        $text = [Text.Encoding]::ASCII.GetString($bytes)
        $entries = '"[A-Za-z0-9][A-Za-z0-9._-]*":' + $EntryPattern
        $pattern = '\A\{"assets":\{' + $entries + '(,' + $entries + ')*\},"distribution":"aitp","manifest_schema":1,"version":"(' + $VersionPattern + ')"\}\n\z'
        $match = [regex]::Match($text, $pattern)
        if (-not $match.Success) {
            throw "The manifest is not an AITP release manifest (schema 1, distribution aitp)."
        }
        # Every asset name once (as the release tools and the program require).
        $names = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($name in [regex]::Matches($text, '[{,]"([A-Za-z0-9][A-Za-z0-9._-]*)":\{"sha256"')) {
            if (-not $names.Add($name.Groups[1].Value)) { throw "The manifest lists $($name.Groups[1].Value) twice." }
        }
        $version = [regex]::Match($text, ',"version":"([^"]*)"\}\n\z').Groups[1].Value
        $found = [regex]::Matches($text, '[{,]"' + [regex]::Escape($Asset) + '":' + $EntryPattern)
        if ($found.Count -ne 1) {
            throw "The manifest lists $Asset $($found.Count) times (expected once); this platform may not be released."
        }
        $size = [long]$found[0].Groups[2].Value
        if ($size -lt $ProgramMin -or $size -gt $ProgramMax) {
            throw "The manifest gives $Asset a size of $size bytes, not between $ProgramMin and $ProgramMax."
        }
        return [pscustomobject]@{ Version = $version; Sha256 = $found[0].Groups[1].Value; Size = $size }
    }

    function Invoke-AitpSetup {
        if ($Help) { Show-Usage; return }

        $base = if ($DownloadBase) { $DownloadBase } else { [string]$env:AITP_SETUP_DOWNLOAD_BASE }
        $releases = if ($env:AITP_SETUP_RELEASES_URL) { $env:AITP_SETUP_RELEASES_URL } else { $GitHubReleases }
        $directory = if ($InstallDir) { $InstallDir } else { [string]$env:AITP_INSTALL_DIR }
        $key = $ApiKey
        $agyKey = $AntigravityApiKey
        $hasKey = $ApiKeyGiven
        $hasAgyKey = $AntigravityApiKeyGiven

        # Pre-download validation matrix for platform-selection flags (`B14`).
        if ($InstallOnly) {
            if ($CodexOnly) { throw "-CodexOnly cannot be used with -InstallOnly." }
            if ($GrokOnly) { throw "-GrokOnly cannot be used with -InstallOnly." }
            if ($GrokReplace) { throw "-GrokReplace cannot be used with -InstallOnly." }
            if ($Antigravity) { throw "-Antigravity cannot be used with -InstallOnly." }
            if ($AntigravityOnly) { throw "-AntigravityOnly cannot be used with -InstallOnly." }
            if ($hasAgyKey) { throw "-AntigravityApiKey cannot be used with -InstallOnly." }
            if ($AntigravityReplace) { throw "-AntigravityReplace cannot be used with -InstallOnly." }
        }
        if ($CodexOnly) {
            if ($Codex) { throw "-CodexOnly cannot be used with -Codex." }
            if ($GrokOnly) { throw "-CodexOnly cannot be used with -GrokOnly." }
            if ($GrokReplace) { throw "-CodexOnly cannot be used with -GrokReplace." }
            if ($Antigravity) { throw "-CodexOnly cannot be used with -Antigravity." }
            if ($AntigravityOnly) { throw "-CodexOnly cannot be used with -AntigravityOnly." }
            if ($hasAgyKey) { throw "-CodexOnly cannot be used with -AntigravityApiKey." }
            if ($AntigravityReplace) { throw "-CodexOnly cannot be used with -AntigravityReplace." }
        }
        if ($GrokOnly) {
            if ($Codex) { throw "-GrokOnly cannot be used with -Codex." }
            if ($Antigravity) { throw "-GrokOnly cannot be used with -Antigravity." }
            if ($AntigravityOnly) { throw "-GrokOnly cannot be used with -AntigravityOnly." }
            if ($hasAgyKey) { throw "-GrokOnly cannot be used with -AntigravityApiKey." }
            if ($AntigravityReplace) { throw "-GrokOnly cannot be used with -AntigravityReplace." }
        }
        if (-not $GrokOnly -and $GrokReplace) {
            throw "-GrokReplace requires -GrokOnly."
        }
        if ($AntigravityOnly) {
            if ($Codex) { throw "-AntigravityOnly cannot be used with -Codex." }
            if ($Antigravity) { throw "-AntigravityOnly cannot be used with -Antigravity." }
            if ($hasKey -and $hasAgyKey -and ($key -cne $agyKey)) {
                throw "-ApiKey and -AntigravityApiKey conflict (values not shown)."
            }
        }
        if ($Antigravity -and -not $hasAgyKey) {
            throw "-Antigravity requires -AntigravityApiKey."
        }
        if (-not $Antigravity -and -not $AntigravityOnly) {
            if ($hasAgyKey) { throw "-AntigravityApiKey requires -Antigravity or -AntigravityOnly." }
            if ($AntigravityReplace) { throw "-AntigravityReplace requires -Antigravity or -AntigravityOnly." }
        }

        if (-not $InstallOnly -and [string]::IsNullOrEmpty($BaseUrl)) {
            Show-Usage
            throw "-BaseUrl is required."
        }
        if ($BaseUrl) { Assert-Url "-BaseUrl" $BaseUrl }
        $DownloadProxy = if ($ProxyGiven) { New-DownloadProxy $Proxy } else { $null }
        # The manifest of the latest release; the program comes from the release
        # the manifest names (or, for tests, both from one flat directory).
        if ($base) {
            $base = $base.TrimEnd('/')
            Assert-Url "the download base" $base
            Assert-DownloadScheme $base
            $manifestUrl = "$base/$ManifestName"
            $assetBase = $base
        }
        else {
            $releases = $releases.TrimEnd('/')
            Assert-Url "the releases URL" $releases
            Assert-DownloadScheme $releases
            $manifestUrl = "$releases/latest/download/$ManifestName"
            $assetBase = $null
        }

        if (-not $InstallOnly) {
            if ($AntigravityOnly -and -not $hasAgyKey -and $hasKey) {
                $agyKey = $key
                $hasAgyKey = $true
            }
            if (-not $AntigravityOnly) {
                if ([string]::IsNullOrEmpty($key)) {
                    $secure = Read-Host -AsSecureString "API key for $BaseUrl"
                    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
                    try { $key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
                    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
                }
                if ([string]::IsNullOrWhiteSpace($key)) { throw "The API key is empty." }
                if ($key.Contains("`r") -or $key.Contains("`n")) { throw "The API key must be a single line." }
            }
            if ($Antigravity -or $AntigravityOnly) {
                if ([string]::IsNullOrEmpty($agyKey)) {
                    $secure = Read-Host -AsSecureString "Antigravity Gateway API key for $BaseUrl"
                    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
                    try { $agyKey = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
                    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
                }
                if ([string]::IsNullOrWhiteSpace($agyKey)) { throw "The Antigravity API key is empty." }
                if ($agyKey.Contains("`r") -or $agyKey.Contains("`n")) { throw "The Antigravity API key must be a single line." }
            }
        }

        # AITP_SKIP_START=1 skips the start as -NoStart does. Only a run that
        # configures and starts moves the proxies onto the single service.
        $skipStart = if ($NoStart) { "1" } else { [string]$env:AITP_SKIP_START }
        $migrate = (-not $InstallOnly) -and ($skipStart -ne "1")

        $defaultDirectory = $false
        if ([string]::IsNullOrEmpty($directory)) {
            if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { throw "LOCALAPPDATA is not set; pass -InstallDir." }
            $directory = Join-Path $env:LOCALAPPDATA "AITP\bin"
            $defaultDirectory = $true
        }
        $directory = [IO.Path]::GetFullPath($directory)
        $installPath = Join-Path $directory "aitp.exe"
        $backupPath = Join-Path $directory "aitp-previous.exe"
        $asset = Get-AssetName

        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $work = Join-Path ([IO.Path]::GetTempPath()) ("aitp-setup-" + [guid]::NewGuid().ToString("N"))
        $null = New-Item -ItemType Directory -Path $work
        $staged = $null
        $previous = $null
        $progress = $ProgressPreference
        $ProgressPreference = "SilentlyContinue"
        try {
            Write-Detail "release manifest: $manifestUrl"
            $manifestPath = Join-Path $work $ManifestName
            Save-Url $manifestUrl $manifestPath $ManifestLimit
            $release = Read-Manifest $manifestPath $asset
            if (-not $assetBase) { $assetBase = "$releases/download/v$($release.Version)" }
            Write-Detail "latest release: aitp $($release.Version) ($asset)"

            $null = New-Item -ItemType Directory -Path $directory -Force
            # Old programs an earlier update renamed aside (Move-Replace names)
            # while they still ran: removed once nothing runs them any more (one
            # that still runs cannot be removed and stays). Not when aitp.exe is
            # missing: then such a file may be the only copy of the program.
            if (Test-Path -LiteralPath $installPath -PathType Leaf) {
                foreach ($aside in @(Get-ChildItem -LiteralPath $directory -Filter ".aitp.replace.*.bak" -Force -File -ErrorAction SilentlyContinue)) {
                    if ($aside.Name -cmatch '\A\.aitp\.replace\.[0-9a-f]{32}\.bak\z') {
                        Remove-Item -LiteralPath $aside.FullName -Force -ErrorAction SilentlyContinue
                    }
                }
            }
            if (Test-Path -LiteralPath $installPath -PathType Container) { throw "Not a file: $installPath" }
            $installed = Test-Path -LiteralPath $installPath -PathType Leaf
            if ($installed -and ((Get-Item -LiteralPath $installPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Refusing to install over a link: $installPath"
            }

            $updated = $false
            $finalVersion = $release.Version
            if ($installed -and (Get-Sha256 $installPath) -ceq $release.Sha256) {
                Write-Detail "aitp $($release.Version) is already installed at $installPath; download skipped"
            }
            else {
                $installedVersion = if ($installed) { Get-ProgramVersion $installPath } else { "" }
                if ($installedVersion -and (Compare-Version $installedVersion $release.Version) -gt 0) {
                    Write-Detail "aitp $installedVersion at $installPath is newer than $($release.Version); keeping it"
                    $finalVersion = $installedVersion
                }
                else {
                    $candidate = Join-Path $work $asset
                    Write-Detail "downloading $assetBase/$asset ($($release.Size) bytes)"
                    if (-not $Verbose) { Write-Note "Installing AITP $($release.Version) ..." }
                    Save-Url "$assetBase/$asset" $candidate $release.Size
                    $size = (Get-Item -LiteralPath $candidate).Length
                    if ($size -ne $release.Size) {
                        throw "$asset has $size bytes, the manifest says $($release.Size); nothing installed."
                    }
                    if ((Get-Sha256 $candidate) -cne $release.Sha256) {
                        throw "$asset does not match the manifest's SHA-256; nothing installed."
                    }
                    if (-not $OnWindows) { & chmod 0755 $candidate }
                    if ((Get-ProgramVersion $candidate) -cne $release.Version) {
                        throw "The downloaded program does not report version $($release.Version); nothing installed."
                    }

                    # Everything that can fail on its own happens before any proxy
                    # is stopped: the new program staged, the old one copied.
                    $staged = Join-Path $directory (".aitp.install." + [guid]::NewGuid().ToString("N") + ".exe")
                    [IO.File]::Copy($candidate, $staged, $false)
                    if (-not $OnWindows) { & chmod 0755 $staged }
                    if ($installed) {
                        $previous = Join-Path $directory (".aitp.install." + [guid]::NewGuid().ToString("N") + ".exe")
                        [IO.File]::Copy($installPath, $previous, $false)
                        if ($migrate) {
                            # The new program stops everything that runs the
                            # installed one (and records which proxies ran, for
                            # `aitp migrate`); on failure the installed program
                            # starts again what it stopped, and nothing is replaced.
                            Write-Detail "stopping what runs $installPath (aitp migrate --stop-for-update)"
                            $code = Invoke-StopForUpdate $candidate $installPath
                            if ($code -ne 0) {
                                $reason = $State.Reason
                                $said = if ($reason) { ":$([Environment]::NewLine)$reason$([Environment]::NewLine)" } else { " without a reason. " }
                                # Only what it reported stopped is started again
                                # (and said to be).
                                $stoppedAny = ($State.Stopped.Count + $State.StoppedServices.Count) -gt 0
                                $failures = @(Restore-Proxies)
                                foreach ($failure in $failures) { Write-Setup "error: $failure" }
                                $outcome = if ($failures.Count) { "not every local proxy it reported stopped could be started again (see above). An environment may still not be running" }
                                elseif ($stoppedAny) { "the local proxies it reported stopped were started again" }
                                else { "it reported nothing stopped" }
                                throw "aitp migrate --stop-for-update failed (exit $code)${said}Nothing was replaced and $outcome. Fix what it reported, then run the setup command again."
                            }
                        }
                        else {
                            # A running proxy holds aitp.exe open: stop the ones that
                            # run (Restore-Proxies starts them again at the end, if
                            # `aitp init` has not).
                            $State.Program = $installPath
                            $State.ByDirectory = $false
                            $productsToStop = New-Object Collections.ArrayList
                            foreach ($p in @("claude", "codex")) { $null = $productsToStop.Add($p) }
                            if (($Antigravity -or $AntigravityOnly -or $GrokOnly) -and -not $productsToStop.Contains("default")) {
                                $null = $productsToStop.Add("default")
                            }
                            foreach ($product in $productsToStop) {
                                if (-not (Test-ProxyActive $installPath $product)) { continue }
                                Write-Detail "stopping the AITP local proxy ($product) to replace the program"
                                if (-not $State.Stopped.Contains($product)) { $null = $State.Stopped.Add($product) }
                                $code = Invoke-Program $installPath @("--environment", $product, "stop") -Quiet:(-not $Verbose)
                                # Not known to be stopped: nothing is replaced; the
                                # finally of Install-Aitp starts again what was
                                # stopped, with the installed program.
                                if ($code -ne 0) {
                                    throw "aitp --environment $product stop exited with $code; nothing was replaced. Run setup again (or stop it with aitp --environment $product stop first)."
                                }
                            }
                            # Renaming a running program succeeds on Windows (the
                            # old one goes on running unnoticed): a program still
                            # running from aitp.exe is checked for first (the
                            # stop above covers only the Claude and Codex proxies).
                            Assert-NothingRuns $candidate $installPath "Not replaced: $installPath is still running" "the setup command again"
                        }
                    }
                    Move-Replace $staged $installPath
                    $staged = $null
                    if ($previous) {
                        Set-PreviousProgram $previous $backupPath
                        $previous = $null
                    }
                    if ($installed) {
                        if ($migrate) {
                            # `aitp migrate` starts again what ran: the stopped
                            # proxies are not started with the replaced program.
                            $State.Stopped.Clear()
                            $State.StoppedServices.Clear()
                            $State.MigratePending = $true
                        }
                        # Anything that started from the old program meanwhile
                        # runs on from the renamed file.
                        $then = "the setup command again"
                        Assert-NothingRuns $candidate $installPath "The previous program still runs after the update" $then
                    }
                    $updated = $true
                    if ($installedVersion) {
                        Write-Detail "updated $installPath from aitp $installedVersion to $($release.Version) (previous program: $backupPath)"
                    }
                    else {
                        Write-Detail "installed aitp $($release.Version) at $installPath"
                    }
                }
            }
        }
        finally {
            $ProgressPreference = $progress
            if ($staged) { Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue }
            if ($previous) { Remove-Item -LiteralPath $previous -Force -ErrorAction SilentlyContinue }
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }

        # `aitp uninstall` removes the default directory's user PATH entry; a
        # custom directory's entry is left to the user, so it is not added here.
        if ($defaultDirectory -and $OnWindows) { Add-UserPath $directory }
        $onPath = Test-OnPath $directory
        if (-not $onPath) { $env:Path = $directory + [IO.Path]::PathSeparator + $env:Path }

        # The current console does not see a user PATH added just now.
        $newTerminal = if ($defaultDirectory -and -not $onPath) { "  (in a new terminal)" } else { "" }
        $upstream = if ($CodexOnly) { "aitp --environment codex upstream-proxy http://host:port" }
        elseif ($GrokOnly -or $AntigravityOnly) { "aitp --environment default upstream-proxy http://host:port" }
        elseif ($Codex -and $Antigravity) { "aitp upstream-proxy http://host:port and aitp --environment default upstream-proxy http://host:port" }
        elseif ($Codex) { "aitp upstream-proxy http://host:port" }
        elseif ($Antigravity) { "aitp --environment claude upstream-proxy http://host:port and aitp --environment default upstream-proxy http://host:port" }
        else { "aitp --environment claude upstream-proxy http://host:port" }
        $after = if ($InstallOnly) { " after aitp init" } else { "" }
        $proxyHint = "Proxy: -Proxy was used for the download only; to send AITP's own traffic through a proxy${after}: $upstream$newTerminal"
        if ($InstallOnly) {
            Assert-ProxiesRestored
            Write-Note "Done: AITP $finalVersion is installed (nothing configured)."
            if (-not $defaultDirectory -and -not $onPath) {
                Write-Setup "$directory is not on your PATH; add it to run aitp by name"
            }
            Write-Note "Next: aitp migrate$newTerminal"
            if ($ProxyGiven) { Write-Note $proxyHint }
            return
        }
        # aitp prints only warnings; the summary below says the rest.
        $brief = if ($Verbose) { @() } else { @("--brief") }
        $firstInit = $true
        $environment = @{ AITP_BINARY_UPDATED = "0"; AITP_SKIP_START = $skipStart }
        if ($CodexOnly) {
            Write-Detail "configuring Codex (aitp init-codex)"
            $environment.AITP_BINARY_UPDATED = if ($firstInit -and $updated) { "1" } else { "0" }
            $firstInit = $false
            $State.InitArgs = @("init-codex", "--base-url", $BaseUrl, "--api-key", $key) + $brief
            $code = Invoke-Program $installPath $State.InitArgs $environment
            $State.InitArgs = $null
            if ($code -ne 0) { throw "aitp init-codex failed (exit $code)." }
        }
        elseif ($GrokOnly) {
            Write-Detail "configuring Grok (aitp init-grok)"
            $environment.AITP_BINARY_UPDATED = if ($firstInit -and $updated) { "1" } else { "0" }
            $firstInit = $false
            $replaceArg = if ($GrokReplace) { @("--replace") } else { @() }
            $State.InitArgs = @("init-grok", "--base-url", $BaseUrl, "--api-key", $key) + $replaceArg + $brief
            $code = Invoke-Program $installPath $State.InitArgs $environment
            $State.InitArgs = $null
            if ($code -ne 0) { throw "aitp init-grok failed (exit $code)." }
        }
        elseif (-not $AntigravityOnly) {
            Write-Detail "configuring Claude Code (aitp init)"
            $environment.AITP_BINARY_UPDATED = if ($firstInit -and $updated) { "1" } else { "0" }
            $firstInit = $false
            $State.InitArgs = @("init", "--base-url", $BaseUrl, "--api-key", $key) + $brief
            $code = Invoke-Program $installPath $State.InitArgs $environment
            $State.InitArgs = $null
            if ($code -ne 0) { throw "aitp init failed (exit $code)." }
            if ($Codex) {
                Write-Detail "configuring Codex (aitp init-codex)"
                $environment.AITP_BINARY_UPDATED = if ($firstInit -and $updated) { "1" } else { "0" }
                $firstInit = $false
                $State.InitArgs = @("init-codex", "--base-url", $BaseUrl, "--api-key", $key) + $brief
                $code = Invoke-Program $installPath $State.InitArgs $environment
                $State.InitArgs = $null
                if ($code -ne 0) { throw "aitp init-codex failed (exit $code)." }
            }
        }
        $key = $null
        if ($Antigravity -or $AntigravityOnly) {
            Write-Detail "configuring Antigravity Gateway mode (aitp init-antigravity)"
            $environment.AITP_BINARY_UPDATED = if ($firstInit -and $updated) { "1" } else { "0" }
            $firstInit = $false
            $replaceArg = if ($AntigravityReplace) { @("--replace") } else { @() }
            $State.InitArgs = @("init-antigravity", "--base-url", $BaseUrl, "--api-key", $agyKey) + $replaceArg + $brief
            $code = Invoke-Program $installPath $State.InitArgs $environment
            $State.InitArgs = $null
            if ($code -ne 0) { throw "aitp init-antigravity failed (exit $code)." }
        }
        $agyKey = $null

        if ($migrate) {
            # Moves every environment's local proxy onto the one local service
            # (and starts again what ran before the update) and reports each
            # environment. Only exit code 0 counts.
            Write-Detail "checking the single local service and migrating older proxies if needed (aitp migrate)"
            # Not through a pipe: the service it starts would inherit the
            # pipe's write end and setup would never finish. Its reason
            # reaches the console directly, once.
            $code = Invoke-Program $installPath @("migrate")
            $State.MigratePending = $false
            if ($code -ne 0) {
                # The exit code is in the error thrown below, once.
                Write-Setup "error: setup is NOT complete; once the reason aitp migrate printed above is fixed, run:"
                Write-Setup "error:   aitp migrate$newTerminal"
                throw "aitp migrate failed (exit $code); see the reason it printed above."
            }
            Write-Note "Done: AITP is installed and its local service runs; each environment's state (and whether anything was migrated) is in the report above."
            $started = $true
        }
        else {
            # AITP_SKIP_START=1 skips the start as -NoStart does; a proxy this
            # run stopped to replace the program is started again first, once
            # (a failure fails the setup), so the summary describes what really
            # runs.
            Assert-ProxiesRestored
            $checkEnv = if ($CodexOnly) { "codex" } elseif ($GrokOnly -or $AntigravityOnly) { "default" } else { "claude" }
            $started = ($skipStart -ne "1") -or (Test-ProxyActive $installPath $checkEnv)
            if ($CodexOnly -and -not $started) { Write-Note "Done: Codex is set up for the AITP local proxy; setup did not start it." }
            elseif ($CodexOnly) { Write-Note "Done: Codex now goes through the AITP local proxy." }
            elseif ($GrokOnly -and -not $started) { Write-Note "Done: Grok is set up for the AITP local proxy; setup did not start it." }
            elseif ($GrokOnly) { Write-Note "Done: Grok is ready." }
            elseif ($AntigravityOnly -and -not $started) { Write-Note "Done: Antigravity Gateway mode is set up; setup did not start it." }
            elseif ($AntigravityOnly) { Write-Note "Done: Antigravity Gateway mode is ready." }
            elseif ($started) { Write-Note "Done: Claude Code now goes through the AITP local proxy." }
            else { Write-Note "Done: Claude Code is set up for the AITP local proxy; setup did not start it." }
        }
        if (-not $defaultDirectory -and -not $onPath) {
            Write-Setup "$directory is not on your PATH; add it to run aitp by name"
        }
        if (-not $migrate) { Write-Note "Next: aitp migrate$newTerminal" }
        # Only what was configured: a bare `start` also refreshes a separately
        # selected Codex environment's running proxy.
        if ($CodexOnly) {
            if (-not $started) { Write-Note "Next: aitp --environment codex start, then run aitp codex$newTerminal" }
            else { Write-Note "Next: run codex$newTerminal (or aitp codex)" }
        }
        elseif ($GrokOnly) {
            if (-not $started) { Write-Note "Next: aitp --environment default start, then run grok (new terminals) or aitp grok$newTerminal" }
            else { Write-Note "Next: run grok (new terminals) or aitp grok$newTerminal" }
        }
        elseif ($AntigravityOnly) {
            if (-not $started) { Write-Note "Next: aitp --environment default start, then run agy$newTerminal" }
            else { Write-Note "Next: run agy$newTerminal (or aitp agy)" }
        }
        elseif (-not $started -and ($Codex -or $Antigravity)) { Write-Note "Next: aitp start, then run claude$newTerminal" }
        elseif (-not $started) { Write-Note "Next: aitp --environment claude start, then run claude$newTerminal" }
        else { Write-Note "Next: run claude" }
        if ($Codex) { Write-Note "Codex: run aitp codex$newTerminal" }
        if ($Antigravity) { Write-Note "Antigravity: run agy$newTerminal (or aitp agy)" }
        Write-Note "Check: aitp doctor    Remove: aitp uninstall$newTerminal"
        Write-Note "Manage providers: aitp ui$newTerminal"
        if ($ProxyGiven) { Write-Note $proxyHint }
    }

    # The proxies this run stopped to replace the program, started again however
    # the run ends (a hashtable: the functions change its contents, never the
    # variable). MigratePending: the program was replaced after
    # `aitp migrate --stop-for-update`, and `aitp migrate` has not run yet.
    $State = @{ Stopped = New-Object Collections.ArrayList; StoppedServices = New-Object Collections.ArrayList; Program = $null; ByDirectory = $false; MigratePending = $false; Reason = ""; InitArgs = $null }
    # -Proxy / -ApiKey / -AntigravityApiKey given, even empty (an empty value
    # is refused, never ignored). Captured here because $PSBoundParameters inside
    # Invoke-AitpSetup refers to the inner function's parameters.
    $ProxyGiven = $PSBoundParameters.ContainsKey("Proxy")
    $ApiKeyGiven = $PSBoundParameters.ContainsKey("ApiKey")
    $AntigravityApiKeyGiven = $PSBoundParameters.ContainsKey("AntigravityApiKey")
    # Windows PowerShell 5.1 shows an uncaught `throw "<text>"` with the text
    # again as its error id (and as the target in its category line), so the
    # reason appeared twice. Thrown on as a record with a short id and no
    # target, it is shown once; the exception (its message) and the failure
    # of the command are the same.
    function New-SetupError {
        param([Exception]$Exception, $Details)
        $record = New-Object Management.Automation.ErrorRecord -ArgumentList @(
            $Exception, "AitpSetupFailed", [Management.Automation.ErrorCategory]::NotSpecified, $null)
        if ($Details) { $record.ErrorDetails = $Details }
        $record
    }
    $completed = $false
    try {
        Invoke-AitpSetup
        $completed = $true
    }
    catch [Management.Automation.PipelineStoppedException] { throw }
    catch { throw (New-SetupError $_.Exception $_.ErrorDetails) }
    finally {
        $ApiKey = $null
        $AntigravityApiKey = $null
        if ($State.InitArgs) {
            for ($i = 0; $i -lt $State.InitArgs.Count; $i++) { $State.InitArgs[$i] = $null }
            $State.InitArgs = $null
        }
        # On a failure the error that ended the setup stays the one thrown;
        # a proxy that cannot be started again is shown as well.
        $failures = @(Restore-Proxies)
        foreach ($failure in $failures) { Write-Setup "error: $failure" }
        if ($State.MigratePending) {
            Write-Setup "error: setup is NOT complete and the local proxies stopped for the update are not running; once the problem is fixed, run the setup command again (it ends with aitp migrate)"
        }
        if ($completed -and $failures.Count) {
            throw (New-SetupError (New-Object Management.Automation.RuntimeException -ArgumentList "Not every AITP local proxy stopped to replace the program could be started again (see above)."))
        }
    }
}

# Run with arguments, or as a file ($PSCommandPath is empty inside iex, even
# when iex runs in a script file): install now (no arguments: the usage and
# a failure, as before). Piped into iex: only Install-Aitp is defined.
if ($args.Count -gt 0 -or $PSCommandPath) {
    Install-Aitp @args
}
# Piped into iex: Install-Aitp is defined, silently (the documented line
# calls it right away; Install-Aitp -Help shows the options).
