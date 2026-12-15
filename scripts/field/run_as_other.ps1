# Runs a PowerShell script as another local Windows account, non-interactively
# (for the second-account steps of gate 1c / 1d over ssh).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File <abs>\scripts\field\run_as_other.ps1 `
#     -User <name> -PasswordFile <file> -Script <abs script readable by that account> [-ScriptArgs a,b,c]
#
# Start-Process -Credential from an ssh session alone fails with 0xC0000142
# (the new logon cannot open the session's window station). This script
# grants the account access to the window station and desktop this process
# runs in (over OpenSSH: those of the ssh logon session), starts the script
# with -Credential -LoadUserProfile, prints its output and exit status, and
# writes the saved ACLs back (exit 3 if that fails). Nothing global changes:
# no user right (a scheduled task with a stored password would add "Log on
# as a batch job"), no group membership, no service. Limits: -ScriptArgs is
# split at commas; the password file is read without surrounding spaces.
#
# The account itself (create it before, delete it and its profile after)
# is the operator's: this script never creates or deletes one.
param(
    [Parameter(Mandatory = $true)][string]$User,
    [Parameter(Mandatory = $true)][string]$PasswordFile,
    [Parameter(Mandatory = $true)][string]$Script,
    [string[]]$ScriptArgs = @(),
    [int]$TimeoutSec = 120
)
$ErrorActionPreference = "Stop"
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices; using System.Security.AccessControl; using System.Security.Principal;
public static class FieldWinSta {
  [DllImport("user32.dll", SetLastError=true)] static extern IntPtr GetProcessWindowStation();
  [DllImport("user32.dll", SetLastError=true)] static extern IntPtr GetThreadDesktop(uint id);
  [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
  [DllImport("user32.dll", SetLastError=true)] static extern bool GetUserObjectSecurity(IntPtr h, ref int si, byte[] sd, int len, out int need);
  [DllImport("user32.dll", SetLastError=true)] static extern bool SetUserObjectSecurity(IntPtr h, ref int si, byte[] sd);
  public static IntPtr Station() { return GetProcessWindowStation(); }
  public static IntPtr Desktop() { return GetThreadDesktop(GetCurrentThreadId()); }
  // The object's DACL as it is (self-relative security descriptor).
  public static byte[] Read(IntPtr h) {
    int si = 4; int need; GetUserObjectSecurity(h, ref si, null, 0, out need);
    byte[] buf = new byte[need];
    if (!GetUserObjectSecurity(h, ref si, buf, need, out need)) throw new Exception("GetUserObjectSecurity " + Marshal.GetLastWin32Error());
    return buf;
  }
  public static void Write(IntPtr h, byte[] sd) {
    int si = 4; if (!SetUserObjectSecurity(h, ref si, sd)) throw new Exception("SetUserObjectSecurity " + Marshal.GetLastWin32Error());
  }
  // The saved DACL plus one allow entry for the account in front.
  public static void Grant(IntPtr h, byte[] saved, string sid, int mask) {
    var sd = new RawSecurityDescriptor(saved, 0);
    sd.DiscretionaryAcl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, mask, new SecurityIdentifier(sid), false, null));
    byte[] outb = new byte[sd.BinaryLength]; sd.GetBinaryForm(outb, 0);
    Write(h, outb);
  }
}
"@
$account = Get-LocalUser -Name $User
if (@(Get-LocalGroupMember -SID "S-1-5-32-544" | Where-Object { $_.SID -eq $account.SID }).Count) {
    "STOP: $User is an administrator; the second account must be a standard user"; exit 2
}
$ScriptArgs = @($ScriptArgs | ForEach-Object { $_ -split "," })
$password = ConvertTo-SecureString ((Get-Content -LiteralPath $PasswordFile -Raw).Trim()) -AsPlainText -Force
$credential = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$User", $password)
$out = Join-Path $env:TEMP ("aitp-field-other-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".txt")
$code = 1
$p = $null
# Window station: WINSTA_ALL_ACCESS | standard rights; desktop: DESKTOP_ALL | standard rights.
$objects = @(@{ Name = "window station"; Handle = [FieldWinSta]::Station(); Mask = 0x000F037F },
    @{ Name = "desktop"; Handle = [FieldWinSta]::Desktop(); Mask = 0x000F01FF })
foreach ($o in $objects) { $o.Saved = [FieldWinSta]::Read($o.Handle); $o.Changed = $false }
try {
    foreach ($o in $objects) { $o.Changed = $true; [FieldWinSta]::Grant($o.Handle, $o.Saved, $account.SID.Value, $o.Mask) }
    $argv = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$Script`"") + ($ScriptArgs | ForEach-Object { "`"$_`"" })
    $p = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $credential -LoadUserProfile `
        -WorkingDirectory "$env:SystemRoot\Temp" -ArgumentList $argv -RedirectStandardOutput $out -RedirectStandardError "$out.err" -NoNewWindow -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { "TIMEOUT after $TimeoutSec s"; $code = 124 }
    else { $code = $p.ExitCode }
    Get-Content -LiteralPath $out -Encoding UTF8 -ErrorAction SilentlyContinue
    $err = Get-Content -LiteralPath "$out.err" -Raw -ErrorAction SilentlyContinue
    if ($err) { "stderr: $err" }
    "exit status of the script as ${User}: $code"
} finally {
    # Each step on its own: one failure must not skip the others.
    if ($p -and -not $p.HasExited) {
        & taskkill.exe /T /F /PID $p.Id *> $null
        if (-not $p.WaitForExit(10000)) { "CLEANUP FAILED: the script's process $($p.Id) still runs"; $code = 3 }
    }
    foreach ($o in $objects) {
        if (-not $o.Changed) { continue }
        try { [FieldWinSta]::Write($o.Handle, $o.Saved) } catch { "CLEANUP FAILED: could not restore the $($o.Name) ACL ($($_.Exception.Message))"; $code = 3 }
    }
    Remove-Item -LiteralPath $out, "$out.err" -ErrorAction SilentlyContinue
}
exit $code
