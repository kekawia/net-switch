# End-to-end Windows installer, 0.3.x -> 1.0 migration, rollback, upgrade, and
# uninstall verification suite against real released 0.3.0, 0.3.1, and 0.3.2
# installers on disposable GitHub-hosted x64 and ARM64 runners.
[CmdletBinding()]
param(
  [ValidateSet('x64', 'arm64')] [string] $Arch = 'x64',
  [ValidateSet('installer', 'compare', 'scoreboard')] [string] $Qualification = 'installer',
  # Pull requests run the installer cases as three jobs side by side: the seven
  # migration, fresh-install, folder and failed-start cases, the eleven
  # signed-update outcomes, and the seven updater deaths. Every other run takes
  # all of them in one job.
  [ValidateSet('all', 'migration', 'signed-updates', 'updater-deaths')] [string] $Cases = 'all'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
  throw 'This destructive installer and migration suite runs only on disposable GitHub-hosted Windows runners.'
}
if ($Cases -ne 'all' -and $Qualification -ne 'installer') {
  throw "-Cases picks installer cases; a $Qualification run takes the whole suite."
}
$signedOnly = $Cases -in 'signed-updates', 'updater-deaths'
if ($Qualification -ne 'installer') {
  # Hosted Windows runners launch workflow shells at BelowNormal (priority 6),
  # while Windows SCM starts the installed 1.0 service at Normal (priority 8).
  # Raise the qualification harness to Normal so 0.3.2, 1.0, TestISP and the
  # traffic generator share CPU equally as they do on a real desktop.
  [Diagnostics.Process]::GetCurrentProcess().PriorityClass = [Diagnostics.ProcessPriorityClass]::Normal
}

. (Join-Path $PSScriptRoot 'build-common.ps1')

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Administrator privileges are required.'
}

$hostArch = Get-NativeArchitecture
if ($hostArch -ne $Arch) {
  throw "Requested -Arch $Arch on a $hostArch Windows runner."
}
$goArch = if ($Arch -eq 'arm64') { 'arm64' } else { 'amd64' }

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$dist = Join-Path $repoRoot 'dist'
$cache = Get-BuildCache $dist
$pins = Get-Content -LiteralPath (Join-Path $repoRoot 'packaging/versions.json') -Raw | ConvertFrom-Json
$ispNetworkScript = Join-Path $repoRoot 'tests/windows/testisp/network.ps1'

$diagDir = Join-Path $dist "installer-logs-$Arch"
New-Item -ItemType Directory -Force -Path $diagDir | Out-Null

$baseTemp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$tempRoot = Join-Path $baseTemp ("netswitch-installer-suite-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tempRoot | Out-Null

$appDir = Join-Path $env:ProgramFiles 'Net Switch'
$machineData = Join-Path $env:ProgramData 'Net Switch'
$engineData = Join-Path $env:ProgramData 'Net Switch Engine Ownership'
$userData = Join-Path $env:LOCALAPPDATA 'Net Switch'
$runKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$policyRegPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy'
$tempUserName = 'NSMigrUser'
$tempProfileSid = $null

function Save-SuiteDiagnostics([string] $Label) {
  $safe = ($Label -replace '[^A-Za-z0-9._-]', '_')
  $dest = Join-Path $diagDir $safe
  New-Item -ItemType Directory -Force -Path $dest | Out-Null
  foreach ($src in @(
    (Join-Path $machineData 'migration-journal.json'),
    (Join-Path $machineData 'update-journal.json'),
    (Join-Path $machineData 'netswitch.log'),
    (Join-Path $machineData 'netswitch-engine.log'),
    (Join-Path $machineData 'NetSwitch.log'),
    (Join-Path $machineData 'NetSwitchEngine.log'),
    (Join-Path $machineData 'netswitch-update.log'),
    (Join-Path $machineData 'settings.json'),
    (Join-Path $machineData 'windows-undo.json'),
    (Join-Path $userData 'server.log'),
    (Join-Path $userData 'launch.log')
  )) {
    if (Test-Path -LiteralPath $src -PathType Leaf) {
      Copy-Item -LiteralPath $src -Destination (Join-Path $dest ([IO.Path]::GetFileName($src))) -Force -ErrorAction SilentlyContinue
    }
  }
  $updateStages = Join-Path $appDir 'updates\staging'
  if (Test-Path -LiteralPath $updateStages -PathType Container) {
    Get-ChildItem -LiteralPath $updateStages -Recurse -Filter 'install-*.log' -File | ForEach-Object {
      Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $dest ($_.Directory.Name + '-' + $_.Name)) -Force
    }
  }
  foreach ($name in @('NetSwitch','NetSwitchEngine')) { & sc.exe queryex $name }
  Get-CimInstance Win32_Process -Filter "Name = 'netswitch.exe' OR Name = 'netswitch-engine.exe' OR Name = 'netswitchctl.exe' OR Name = 'netswitch-desktop.exe'" -ErrorAction SilentlyContinue |
    Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine | Format-List
}

function Wait-Until([string] $Description, [int] $Seconds, [scriptblock] $Condition) {
  $deadline = (Get-Date).AddSeconds($Seconds)
  $lastErr = $null
  while ((Get-Date) -lt $deadline) {
    try {
      $val = & $Condition
      if ($val) { return $val }
    } catch {
      $lastErr = $_.Exception.Message
    }
    Start-Sleep -Milliseconds 300
  }
  $suffix = if ($lastErr) { " (last error: $lastErr)" } else { '' }
  throw "Timed out after ${Seconds}s waiting for: ${Description}${suffix}"
}

function Invoke-LegacyApi([int] $Port, [string] $Token, [string] $Method, [string] $Path, $Body = $null, [int] $TimeoutSec = 30) {
  $headers = @{ 'X-Token' = $Token }
  $uri = "http://127.0.0.1:${Port}${Path}"
  if ($null -ne $Body) {
    $json = $Body | ConvertTo-Json -Depth 6 -Compress
    return Invoke-RestMethod -Method $Method -Uri $uri -Headers $headers -ContentType 'application/json' -Body $json -TimeoutSec $TimeoutSec
  }
  return Invoke-RestMethod -Method $Method -Uri $uri -Headers $headers -TimeoutSec $TimeoutSec
}

function Start-LegacyInstalledServer {
  $nodeExe = Join-Path $env:ProgramFiles 'Net Switch\runtime\node.exe'
  $serverMjs = Join-Path $env:ProgramFiles 'Net Switch\server.mjs'
  if (-not (Test-Path -LiteralPath $nodeExe -PathType Leaf)) { throw "Missing legacy node.exe at $nodeExe" }
  if (-not (Test-Path -LiteralPath $serverMjs -PathType Leaf)) { throw "Missing legacy entrypoint at $serverMjs" }
  $serverJson = Join-Path $userData 'server.json'
  Remove-Item -LiteralPath $serverJson -Force -ErrorAction SilentlyContinue
  $procArgs = @(
    "`"$serverMjs`"",
    '--user-data', "`"$userData`"",
    '--machine-data', "`"$machineData`""
  )
  Start-Process -FilePath $nodeExe -ArgumentList $procArgs -WorkingDirectory $appDir -WindowStyle Hidden | Out-Null
  return Wait-Until '0.3.x server /api/ping' 60 {
    if (-not (Test-Path -LiteralPath $serverJson -PathType Leaf)) { return $null }
    $sess = Get-Content -LiteralPath $serverJson -Raw | ConvertFrom-Json
    $ping = Invoke-LegacyApi -Port ([int]$sess.port) -Token ([string]$sess.token) -Method 'GET' -Path '/api/ping' -TimeoutSec 3
    if ($ping.ok) { return $sess }
    return $null
  }
}

# A stop that ran past its bound ends as a failed stop, after the service wrote
# every goroutine to its own log (internal/service, stopOverrun). Twice on
# 2026-11-27 Control's stop hung here for 90 minutes and left no evidence.
function Assert-NoStopOverrun([string] $When) {
  foreach ($name in @('NetSwitch', 'NetSwitchEngine')) {
    $log = Join-Path $machineData "$name.log"
    if (-not (Test-Path -LiteralPath $log -PathType Leaf)) { continue }
    $hit = Select-String -LiteralPath $log -Pattern 'service stop overran' -SimpleMatch | Select-Object -Last 1
    if (-not $hit) { continue }
    $lines = @(Get-Content -LiteralPath $log)
    $from = [Math]::Max(0, $hit.LineNumber - 100)
    Write-Host "STOP OVERRUN: $name $When. Its log from line $($from + 1):"
    $lines[$from..($lines.Count - 1)] | ForEach-Object { Write-Host $_ }
    Copy-Item -LiteralPath $log -Destination (Join-Path $diagDir "stop-overrun-$name.log") -Force -ErrorAction SilentlyContinue
    throw "$name did not finish stopping $When; its goroutines are above."
  }
}

function Reset-CleanSlate {
  foreach ($svcName in @('NetSwitchEngine', 'NetSwitch')) {
    if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
      Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    }
  }
  Assert-NoStopOverrun 'during clean-slate reset'
  foreach ($svcName in @('NetSwitchEngine', 'NetSwitch')) {
    if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
      & sc.exe delete $svcName | Out-Null
    }
  }
  foreach ($procName in @('netswitch-desktop', 'netswitch-engine', 'netswitch', 'NetSwitchTray', 'net-switch-helper')) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  }
  Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" -ErrorAction SilentlyContinue | Where-Object {
    $_.ExecutablePath -and $_.ExecutablePath.StartsWith($appDir, [StringComparison]::OrdinalIgnoreCase)
  } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  foreach ($taskName in @('\Net Switch\Sign-in', '\Net Switch\Server')) {
    & schtasks.exe /Delete /TN $taskName /F 2>$null | Out-Null
  }
  & schtasks.exe /Delete /TN '\Net Switch' /F 2>$null | Out-Null
  Remove-ItemProperty -LiteralPath $runKeyPath -Name 'NetSwitch' -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 500
  foreach ($dir in @($appDir, $machineData, $userData)) {
    if (Test-Path -LiteralPath $dir) {
      & takeown.exe /F $dir /R /D Y 2>$null | Out-Null
      & icacls.exe $dir /grant '*S-1-5-32-544:(OI)(CI)F' /T /C /Q 2>$null | Out-Null
      Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}

function Assert-TaskPresent([string] $TaskName, [bool] $Expected) {
  $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\schtasks.exe') -ArgumentList @('/Query', '/TN', "`"$TaskName`"") -WindowStyle Hidden -Wait -PassThru
  $exists = ($p.ExitCode -eq 0)
  if ($exists -ne $Expected) {
    throw "Expected scheduled task $TaskName present=$Expected, got $exists (exit $($p.ExitCode))."
  }
}

function Invoke-SilentInstaller([string] $ExePath, [string] $LogName, [string[]] $ExtraArgs = @(), [switch] $AllowFailure) {
  $logPath = Join-Path $diagDir $LogName
  $allArgs = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "`"/LOG=$logPath`"") + $ExtraArgs
  $p = Start-Process -FilePath $ExePath -ArgumentList $allArgs -Wait -PassThru
  if (-not $AllowFailure -and $p.ExitCode -ne 0) {
    $tail = if (Test-Path -LiteralPath $logPath) { (Get-Content -LiteralPath $logPath -Tail 40) -join "`n" } else { '<no log>' }
    throw "Installer $ExePath failed with exit $($p.ExitCode). Log tail:`n$tail"
  }
  return [pscustomobject]@{ ExitCode = $p.ExitCode; LogPath = $logPath }
}

# What people see and click, which a silent run never shows. Net Switch and its
# uninstaller both ask in Windows' own message boxes.
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
namespace NetSwitchSuite {
  public static class Screen {
    delegate bool Each(IntPtr window, IntPtr unused);
    [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr unused);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, Each each, IntPtr unused);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr window);
    [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr a, IntPtr b);
    [DllImport("user32.dll")] static extern bool PostMessage(IntPtr window, uint message, IntPtr a, IntPtr b);
    [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr window);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder text, int size);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder text, int size);
    static string Text(IntPtr window) { var s = new StringBuilder(4000); GetWindowText(window, s, 4000); return s.ToString(); }
    static bool Is(IntPtr window, params string[] kinds) { var s = new StringBuilder(100); GetClassName(window, s, 100); return Array.IndexOf(kinds, s.ToString()) >= 0; }
    // A message box, or the installer's own window.
    static IntPtr Box(string title) {
      var found = IntPtr.Zero;
      EnumWindows((w, _) => { if (IsWindowVisible(w) && Is(w, "#32770", "TWizardForm") && Text(w) == title) found = w; return found == IntPtr.Zero; }, IntPtr.Zero);
      return found;
    }
    static List<IntPtr> Inside(IntPtr box, params string[] kinds) {
      var all = new List<IntPtr>();
      if (box != IntPtr.Zero) EnumChildWindows(box, (w, _) => { if (Is(w, kinds)) all.Add(w); return true; }, IntPtr.Zero);
      return all;
    }
    // The words in the open box with this title; none when it isn't open.
    public static string Words(string title) { return string.Join(" ", Inside(Box(title), "Static").ConvertAll(Text)).Trim(); }
    // The button that Enter presses.
    public static string Preselected(string title) {
      var buttons = Inside(Box(title), "Button");
      int id = (int)((long)SendMessage(Box(title), 0x0400, IntPtr.Zero, IntPtr.Zero) & 0xFFFF); // DM_GETDEFID
      var button = buttons.Count == 1 ? buttons[0] : buttons.Find(b => GetDlgCtrlID(b) == id);
      return button == IntPtr.Zero ? "" : Text(button).Replace("&", "");
    }
    public static bool Press(string title, string label) {
      // While the installer waits for its helper, its window takes no presses
      // and its buttons don't say so.
      if (!IsWindowEnabled(Box(title))) return false;
      var button = Inside(Box(title), "Button", "TNewButton").Find(b => IsWindowVisible(b) && IsWindowEnabled(b) && Text(b).Replace("&", "") == label);
      return button != IntPtr.Zero && PostMessage(button, 0x00F5, IntPtr.Zero, IntPtr.Zero); // BM_CLICK
    }
  }
}
'@
function Answer-Message([string] $Title, [string] $Says, [string] $Answer, [string] $Preselected = $Answer, [int] $Seconds = 60) {
  $words = Wait-Until "a message that says '$Says'" $Seconds {
    $open = [NetSwitchSuite.Screen]::Words($Title)
    if ($open.Contains($Says)) { return $open }
    if ($open) { throw "this is open instead: $open" }
  }
  $default = [NetSwitchSuite.Screen]::Preselected($Title)
  if ($default -ne $Preselected) { throw "Enter would answer '$default', not '$Preselected', to: $words" }
  if (-not [NetSwitchSuite.Screen]::Press($Title, $Answer)) { throw "No '$Answer' to press at: $words" }
  Wait-Until "that message closes after $Answer" 15 { [NetSwitchSuite.Screen]::Words($Title) -ne $words } | Out-Null
  Write-Host "  answered $Answer to: $words"
}

# Control's workers run from folders of their own. The next Control clears up
# after the last one, but after an uninstall there is none.
function Assert-NoWorkerFolders {
  $left = @(Get-ChildItem -Path (Join-Path $env:ProgramData 'NetSwitchWorker-*') -Force -ErrorAction SilentlyContinue)
  if ($left.Count) { throw "The uninstaller left $($left.FullName -join ', ')" }
}

# Uninstalls by hand, as from Windows' Settings, and deletes the settings too.
function Invoke-UninstallerByHand([string] $LogName) {
  $logPath = Join-Path $diagDir $LogName
  Start-Process -FilePath (Join-Path $appDir 'unins000.exe') -ArgumentList "`"/LOG=$logPath`""
  Answer-Message 'Net Switch Uninstall' 'Are you sure you want to completely remove Net Switch' 'Yes' -Preselected 'No'
  Answer-Message 'Net Switch Uninstall' 'Undo the Windows settings Net Switch changed' 'Yes'
  Answer-Message 'Net Switch Uninstall' 'Also delete your lines, app choices and usage?' 'Yes' -Preselected 'No'
  Answer-Message 'Net Switch Uninstall' 'Net Switch was successfully removed from your computer.' 'OK' -Seconds 90
  Wait-Until "$appDir goes" 25 { -not (Test-Path -LiteralPath $appDir) } | Out-Null
  Assert-NoWorkerFolders
  return $logPath
}

function Invoke-SilentUninstaller([string] $LogName) {
  $unins = Join-Path $appDir 'unins000.exe'
  if (-not (Test-Path -LiteralPath $unins -PathType Leaf)) {
    throw "Missing uninstaller at $unins"
  }
  $logPath = Join-Path $diagDir $LogName
  $p = Start-Process -FilePath $unins -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "`"/LOG=$logPath`"") -Wait -PassThru
  if ($p.ExitCode -ne 0) {
    $tail = if (Test-Path -LiteralPath $logPath) { (Get-Content -LiteralPath $logPath -Tail 40) -join "`n" } else { '<no log>' }
    throw "Uninstaller failed with exit $($p.ExitCode). Log tail:`n$tail"
  }
  try {
    Wait-Until 'uninstaller removes Program Files\Net Switch' 25 {
      -not (Test-Path -LiteralPath $appDir)
    } | Out-Null
  } catch {
    $left = @(Get-ChildItem -LiteralPath $appDir -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
      '{0} ({1})' -f $_.FullName.Substring($appDir.Length), $(if ($_.PSIsContainer) { 'folder' } else { "$($_.Length) bytes" })
    })
    throw "The uninstaller left $appDir behind, holding: $(if ($left.Count) { $left -join '; ' } else { 'nothing' })"
  }
  Assert-NoWorkerFolders
  return $logPath
}

# Sets one folder's own rights and leaves what is in it alone: icacls and
# Set-Acl would go through every file on C:\.
Add-Type -Namespace NetSwitchSuite -Name Rights -MemberDefinition @'
[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl, int revision, out IntPtr descriptor, IntPtr size);
[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
static extern bool SetFileSecurity(string path, int what, IntPtr descriptor);
public static void Set(string path, string dacl) {
  IntPtr descriptor;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptor(dacl, 1, out descriptor, IntPtr.Zero) || !SetFileSecurity(path, 4, descriptor))
    throw new System.ComponentModel.Win32Exception();
}
'@

# V: as Windows 10 and 11 make a second drive, where everybody may change
# things. Windows Server, which most of these jobs run on, makes it tighter.
function New-SecondDrive {
  $disk = Join-Path $tempRoot 'second-drive.vhdx'
  $steps = Join-Path $tempRoot 'second-drive.txt'
  [IO.File]::WriteAllLines($steps, @("create vdisk file=`"$disk`" maximum=900 type=expandable", "select vdisk file=`"$disk`"",
    'attach vdisk', 'create partition primary', 'format fs=ntfs quick', 'assign letter=V'))
  & diskpart.exe /s $steps | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "diskpart could not make a second drive (exit $LASTEXITCODE)" }
  [NetSwitchSuite.Rights]::Set('V:\', 'D:(A;OICI;0x1301bf;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
}
function Remove-SecondDrive {
  $disk = Join-Path $tempRoot 'second-drive.vhdx'
  if (-not (Test-Path -LiteralPath $disk)) { return }
  $steps = Join-Path $tempRoot 'second-drive.txt'
  [IO.File]::WriteAllLines($steps, @("select vdisk file=`"$disk`"", 'detach vdisk'))
  & diskpart.exe /s $steps | Out-Null
  Remove-Item -LiteralPath $disk -Force -ErrorAction SilentlyContinue
}

Write-Host "=== Warming up Windows PowerShell 5.1 before timed migration checks ==="
& (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()' | Write-Host

$candidateVersion = if ($Qualification -ne 'installer' -and $env:NETSWITCH_M6_VERSION) { $env:NETSWITCH_M6_VERSION } else { '1.0.0' }
if ($Qualification -eq 'scoreboard') {
  # The version this checkout gets first in tests/scoreboard/installed.ps1,
  # which builds the other installers itself.
  $candidateVersion = if ($env:SCOREBOARD_ORDER -eq 'candidate-first') { '0.99.50' } else { '0.99.60' }
}
if ($signedOnly) {
  # The signed-update cases install only test-signed-updates.ps1's two test
  # builds: build its base here instead, and the rig takes wintun.dll from it.
  $candidateVersion = '1.0.10'
  & (Join-Path $PSScriptRoot 'build-windows-installer.ps1') -Arch $Arch -Version $candidateVersion -UpdateTestFixture
} else {
  & (Join-Path $PSScriptRoot 'build-windows-installer.ps1') -Arch $Arch -Version $candidateVersion
}
$setup100 = Join-Path $dist "NetSwitch-Setup-$candidateVersion-$Arch.exe"
if ($Qualification -eq 'installer' -and -not $signedOnly) {
  & (Join-Path $PSScriptRoot 'build-windows-installer.ps1') -Arch $Arch -Version '1.0.1'
}
$setup101 = Join-Path $dist "NetSwitch-Setup-1.0.1-$Arch.exe"

$legacyPins = @{
  '0.3.0' = if ($Arch -eq 'arm64') {
    [pscustomobject]@{ file = 'NetSwitch-Setup-0.3.0-arm64.exe'; url = 'https://github.com/kekawia/net-switch/releases/download/v0.3.0/NetSwitch-Setup-0.3.0-arm64.exe'; sha256 = '47b58347ba7d14432bae31eb1a1b5c34b946a407c26647caafca0fbb560d1bce' }
  } else {
    [pscustomobject]@{ file = 'NetSwitch-Setup-0.3.0-x64.exe'; url = 'https://github.com/kekawia/net-switch/releases/download/v0.3.0/NetSwitch-Setup-0.3.0-x64.exe'; sha256 = '31f2883e4e939f362afe263f19aad5da2f6e995e111c51f839fc3a723229515f' }
  }
  '0.3.1' = if ($Arch -eq 'arm64') {
    [pscustomobject]@{ file = 'NetSwitch-Setup-0.3.1-arm64.exe'; url = 'https://github.com/kekawia/net-switch/releases/download/v0.3.1/NetSwitch-Setup-0.3.1-arm64.exe'; sha256 = 'cadbfccc00410da9999924249b1a1670227fb6bc499b9c55239c45de245a0ca3' }
  } else {
    [pscustomobject]@{ file = 'NetSwitch-Setup-0.3.1-x64.exe'; url = 'https://github.com/kekawia/net-switch/releases/download/v0.3.1/NetSwitch-Setup-0.3.1-x64.exe'; sha256 = '824b939526d4ac251d570b66de046aca4186811f387d6072fc132ff291a5f28f' }
  }
  '0.3.2' = if ($Arch -eq 'arm64') {
    [pscustomobject]@{ file = 'NetSwitch-Setup-0.3.2-arm64.exe'; url = 'https://github.com/kekawia/net-switch/releases/download/v0.3.2/NetSwitch-Setup-0.3.2-arm64.exe'; sha256 = '32ee2fb156e76392cca550a9078684f1b2ee1440c15487a41967c96da92d7b11' }
  } else {
    [pscustomobject]@{ file = 'NetSwitch-Setup-0.3.2-x64.exe'; url = 'https://github.com/kekawia/net-switch/releases/download/v0.3.2/NetSwitch-Setup-0.3.2-x64.exe'; sha256 = '0193582d10fcede15f3119b3ec72a20dfad7ad94b87f8465b5e90e835865791b' }
  }
}

if ($Qualification -eq 'installer' -and -not $signedOnly) {
  $setup030 = Get-Artifact $legacyPins['0.3.0'] $cache
  $setup031 = Get-Artifact $legacyPins['0.3.1'] $cache
}
if (-not $signedOnly) {
  $setup032 = Get-Artifact $legacyPins['0.3.2'] $cache
}

$goRoot = Join-Path (Join-Path $cache "go-$($pins.go.version)") $pins.go.archiveRoot
$goExe = Join-Path $goRoot 'bin\go.exe'
$ispBinDir = Join-Path $dist "testisp-$Arch"
New-Item -ItemType Directory -Force -Path $ispBinDir | Out-Null
$ispExe = Join-Path $ispBinDir 'testisp.exe'

$savedGoEnv = @{
  GOROOT = $env:GOROOT
  GOTOOLCHAIN = $env:GOTOOLCHAIN
  GOARCH = $env:GOARCH
  CGO_ENABLED = $env:CGO_ENABLED
  GOFLAGS = $env:GOFLAGS
}
try {
  $env:GOROOT = $goRoot
  $env:GOTOOLCHAIN = 'local'
  $env:GOARCH = $goArch
  $env:CGO_ENABLED = '0'
  $env:GOFLAGS = '-mod=vendor -p=2'
  & $goExe build -C $repoRoot -o $ispExe ./tests/windows/testisp
  if ($LASTEXITCODE -ne 0) { throw "Failed to compile testisp.exe (exit $LASTEXITCODE)." }
} finally {
  foreach ($k in $savedGoEnv.Keys) { [Environment]::SetEnvironmentVariable($k, $savedGoEnv[$k], 'Process') }
}
Copy-Item -LiteralPath (Join-Path $dist "stage-$candidateVersion-$Arch\wintun.dll") -Destination (Join-Path $ispBinDir 'wintun.dll') -Force

$ispProcs = @()
$echoProc = $null
$origPolicyExists = $false
$origPolicyVal = $null
if (Test-Path -LiteralPath $policyRegPath) {
  $prop = Get-ItemProperty -LiteralPath $policyRegPath -Name 'fMinimizeConnections' -ErrorAction SilentlyContinue
  if ($null -ne $prop -and $prop.PSObject.Properties['fMinimizeConnections']) {
    $origPolicyExists = $true
    $origPolicyVal = [int]$prop.fMinimizeConnections
  }
}

try {
  Write-Host "=== Starting two-line TestISP gateway rig ($Arch) ==="
  $uplink = (& pwsh.exe -NoProfile -ExecutionPolicy Bypass -File $ispNetworkScript -Action inspect | ConvertFrom-Json)
  Write-Host ("Uplink: index={0} alias={1} ip={2}" -f $uplink.index, $uplink.alias, $uplink.address)

  $ispToken = ([Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N'))
  $env:TESTISP_TOKEN = $ispToken

  $primaryStatePath = Join-Path $tempRoot 'isp-primary.json'
  $secondaryStatePath = Join-Path $tempRoot 'isp-secondary.json'

  $pPrimary = Start-Process -FilePath $ispExe -ArgumentList @('serve', '--uplink-index', "$($uplink.index)", '--uplink-ip', "$($uplink.address)", '--state', "`"$primaryStatePath`"", '--role', 'primary') -WindowStyle Hidden -PassThru
  $ispProcs += $pPrimary
  $primaryIsp = Wait-Until 'primary TestISP ready' 30 {
    if (-not (Test-Path -LiteralPath $primaryStatePath -PathType Leaf)) { return $null }
    $s = Get-Content -LiteralPath $primaryStatePath -Raw | ConvertFrom-Json
    if ($s.index -gt 0) { return $s }
    return $null
  }
  $env:TESTISP_ROLE = 'primary'
  $env:TESTISP_INDEX = "$($primaryIsp.index)"
  & pwsh.exe -NoProfile -ExecutionPolicy Bypass -File $ispNetworkScript -Action configure | Out-Null

  $pSecondary = Start-Process -FilePath $ispExe -ArgumentList @('serve', '--uplink-index', "$($uplink.index)", '--uplink-ip', "$($uplink.address)", '--state', "`"$secondaryStatePath`"", '--role', 'secondary') -WindowStyle Hidden -PassThru
  $ispProcs += $pSecondary
  $secondaryIsp = Wait-Until 'secondary TestISP ready' 30 {
    if (-not (Test-Path -LiteralPath $secondaryStatePath -PathType Leaf)) { return $null }
    $s = Get-Content -LiteralPath $secondaryStatePath -Raw | ConvertFrom-Json
    if ($s.index -gt 0) { return $s }
    return $null
  }
  $env:TESTISP_ROLE = 'secondary'
  $env:TESTISP_INDEX = "$($secondaryIsp.index)"
  & pwsh.exe -NoProfile -ExecutionPolicy Bypass -File $ispNetworkScript -Action configure | Out-Null
  Remove-Item Env:TESTISP_ROLE, Env:TESTISP_INDEX, Env:TESTISP_TOKEN -ErrorAction SilentlyContinue

  $echoPortFile = Join-Path $tempRoot 'echo-port.txt'
  $echoScriptPath = Join-Path $tempRoot 'echo-server.js'
  $echoStderrPath = Join-Path $diagDir 'echo-stderr.log'
  $echoJs = @'
const http = require('node:http');
const fs = require('node:fs');
const host = process.argv[2];
const portFile = process.argv[3];
const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ nonce: u.searchParams.get('nonce') || '' }));
});
server.listen(0, host, () => {
  fs.writeFileSync(portFile, String(server.address().port));
});
setInterval(() => {}, 60000);
'@
  [IO.File]::WriteAllText($echoScriptPath, $echoJs, [Text.UTF8Encoding]::new($false))
  $echoProc = Start-Process -FilePath 'node.exe' -ArgumentList @("`"$echoScriptPath`"", "`"$($uplink.address)`"", "`"$echoPortFile`"") -RedirectStandardError $echoStderrPath -WindowStyle Hidden -PassThru
  $echoPort = [int](Wait-Until 'local HTTP echo server port' 15 {
    if ($echoProc.HasExited) {
      $errDetail = if (Test-Path -LiteralPath $echoStderrPath -PathType Leaf) { (Get-Content -LiteralPath $echoStderrPath -Raw).Trim() } else { '' }
      throw "echo server exited early (code $($echoProc.ExitCode)): $errDetail"
    }
    if (Test-Path -LiteralPath $echoPortFile -PathType Leaf) {
      $txt = (Get-Content -LiteralPath $echoPortFile -Raw).Trim()
      if ($txt -match '^\d+$') { return $txt }
    }
    return $null
  })
  $echoTarget = "198.19.128.2:$echoPort"
  $ispHeaders = @{ Authorization = "Bearer $ispToken" }
  $targetsBody = (@{ ports = @($echoPort) } | ConvertTo-Json -Compress)
  Invoke-RestMethod -Method POST -Uri "$($primaryIsp.control)/targets" -Headers $ispHeaders -ContentType 'application/json' -Body $targetsBody -TimeoutSec 5 | Out-Null
  Invoke-RestMethod -Method POST -Uri "$($secondaryIsp.control)/targets" -Headers $ispHeaders -ContentType 'application/json' -Body $targetsBody -TimeoutSec 5 | Out-Null

  function Assert-RoutedEcho([string] $Tag, $Isp=$primaryIsp, [switch] $ViaCurl) {
    $beforeStats = Invoke-RestMethod -Method GET -Uri "$($Isp.control)/stats" -Headers $ispHeaders -TimeoutSec 5
    $beforeCount = 0
    if ($beforeStats.destinations -and $beforeStats.destinations.PSObject.Properties[$echoTarget]) {
      $beforeCount = [int64]$beforeStats.destinations.PSObject.Properties[$echoTarget].Value
    }
    $nonce = [Guid]::NewGuid().ToString('N')
    if ($ViaCurl) {
      $replyText = & (Join-Path $env:SystemRoot 'System32\curl.exe') --silent --show-error --fail --noproxy '*' --max-time 10 "http://${echoTarget}/echo?nonce=${nonce}"
      if ($LASTEXITCODE -ne 0) { throw "[$Tag] Pinned curl echo failed with exit $LASTEXITCODE" }
      $reply = ($replyText -join "`n") | ConvertFrom-Json
    } else {
      $reply = Invoke-RestMethod -Method GET -Uri "http://${echoTarget}/echo?nonce=${nonce}" -TimeoutSec 10
    }
    if ($reply.nonce -ne $nonce) {
      throw "[$Tag] Routed HTTP echo nonce mismatch: expected '$nonce', got '$($reply.nonce)'."
    }
    $afterStats = Invoke-RestMethod -Method GET -Uri "$($Isp.control)/stats" -Headers $ispHeaders -TimeoutSec 5
    $afterCount = 0
    if ($afterStats.destinations -and $afterStats.destinations.PSObject.Properties[$echoTarget]) {
      $afterCount = [int64]$afterStats.destinations.PSObject.Properties[$echoTarget].Value
    }
    if ($afterCount -le $beforeCount) {
      throw "[$Tag] $($Isp.alias) destination counter for $echoTarget did not advance ($beforeCount -> $afterCount)."
    }
    Write-Host "[$Tag] Verified live routed HTTP traffic via $($Isp.alias) ($beforeCount -> $afterCount)"
  }

  if ($Qualification -eq 'scoreboard') {
    . (Join-Path $repoRoot 'tests/scoreboard/installed.ps1')
    return
  }
  if ($Qualification -ne 'installer') {
    . (Join-Path $repoRoot 'tests/m6/installed.ps1')
    return
  }
  if ($signedOnly) {
    . (Join-Path $PSScriptRoot 'test-signed-updates.ps1')
    return
  }
  $passedCases = 0
  $utf8NoBom = [Text.UTF8Encoding]::new($false)

  # =========================================================================
  # CASE 1: Real v0.3.0 -> 1.0.0 migration (legacy schema, tasks, pins, usage)
  # =========================================================================
  Write-Host "=== CASE 1: v0.3.0 -> 1.0.0 migration and clean uninstall ==="
  Reset-CleanSlate
  Invoke-SilentInstaller -ExePath $setup030 -LogName 'case1-install-0.3.0.log' | Out-Null
  if (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Net Switch\server.mjs') -PathType Leaf)) {
    throw 'Case 1: v0.3.0 did not install legacy entrypoint'
  }

  New-Item -ItemType Directory -Force -Path $userData | Out-Null
  $pinnedExe = Join-Path $env:SystemRoot 'System32\curl.exe'
  $legacy030Settings = [ordered]@{
    mainAlias = $primaryIsp.alias
    mainGuid = $primaryIsp.guid
    secondAlias = $secondaryIsp.alias
    secondGuid = $secondaryIsp.guid
    secondLabel = 'Backup Hotspot'
    secondKind = 'phone'
    secondApps = @($pinnedExe)
    combine = $true
    combineMode = 'manual'
    checkForUpdates = $false
  } | ConvertTo-Json -Depth 5
  [IO.File]::WriteAllText((Join-Path $userData 'settings.json'), $legacy030Settings, $utf8NoBom)

  $sess030 = Start-LegacyInstalledServer
  Invoke-LegacyApi -Port ([int]$sess030.port) -Token ([string]$sess030.token) -Method 'POST' -Path '/api/settings' -Body @{ autostart = $true } | Out-Null
  Assert-TaskPresent -TaskName '\Net Switch\Server' -Expected $true
  Assert-TaskPresent -TaskName '\Net Switch\Sign-in' -Expected $true
  Invoke-LegacyApi -Port ([int]$sess030.port) -Token ([string]$sess030.token) -Method 'POST' -Path '/api/quit' -Body @{} | Out-Null
  Start-Sleep -Seconds 1

  # Re-seed pure 0.2/0.3.0 mainAlias/secondAlias schema + usage record while server is stopped
  # so 1.0's Go settings migrator converts the legacy keys directly during Phase 4.
  [IO.File]::WriteAllText((Join-Path $userData 'settings.json'), $legacy030Settings, $utf8NoBom)
  $beforeUserSettingsBytes = [IO.File]::ReadAllBytes((Join-Path $userData 'settings.json'))
  $legacy030Usage = '{"periods":{"aa":{"period":"2026-11","rx":1024,"tx":2048}}}'
  [IO.File]::WriteAllText((Join-Path $userData 'usage.json'), $legacy030Usage, $utf8NoBom)

  Invoke-SilentInstaller -ExePath $setup100 -LogName 'case1-migrate-1.0.0.log' -ExtraArgs @('/TASKS=desktopicon') | Out-Null

  $current1 = (Get-Content -LiteralPath (Join-Path $appDir 'current') -Raw).Trim()
  if ($current1 -ne 'app-1.0.0') { throw "Case 1: expected {app}\current == 'app-1.0.0', got '$current1'" }
  foreach ($removedRel in @(
    'Net Switch\server.mjs',
    'Net Switch\launch.ps1',
    'Net Switch\tray.ps1',
    'Net Switch\runtime',
    'Net Switch\engine',
    'Net Switch\lib',
    'Net Switch\tools'
  )) {
    if (Test-Path -LiteralPath (Join-Path $env:ProgramFiles $removedRel)) {
      throw "Case 1: legacy 0.3.0 path '$removedRel' remained after commit"
    }
  }
  Assert-TaskPresent -TaskName '\Net Switch\Server' -Expected $false
  Assert-TaskPresent -TaskName '\Net Switch\Sign-in' -Expected $false

  $runVal1 = (Get-ItemProperty -LiteralPath $runKeyPath -Name 'NetSwitch' -ErrorAction Stop).NetSwitch
  $expectedRunVal = "`"$appDir\netswitch-desktop.exe`" --background"
  if ($runVal1 -ne $expectedRunVal) {
    throw "Case 1: expected HKCU Run NetSwitch='$expectedRunVal', got '$runVal1'"
  }
  $startMenuLnk = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Net Switch.lnk'
  $desktopLnk = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Net Switch.lnk'
  if (-not (Test-Path -LiteralPath $startMenuLnk -PathType Leaf)) { throw "Case 1: missing Start Menu shortcut $startMenuLnk" }
  if (-not (Test-Path -LiteralPath $desktopLnk -PathType Leaf)) { throw "Case 1: missing Desktop shortcut $desktopLnk" }

  $afterUserSettingsBytes = [IO.File]::ReadAllBytes((Join-Path $userData 'settings.json'))
  if ([Convert]::ToBase64String($beforeUserSettingsBytes) -ne [Convert]::ToBase64String($afterUserSettingsBytes)) {
    throw 'Case 1: original %LOCALAPPDATA%\Net Switch\settings.json was mutated during migration'
  }

  $ctl100 = Join-Path $appDir 'app-1.0.0\netswitchctl.exe'
  $status1 = (& $ctl100 status | ConvertFrom-Json)
  if ($status1.pending -or $status1.routing -ne 'off') {
    throw "Case 1: unexpected status after migration: $($status1 | ConvertTo-Json -Compress)"
  }
  $migratedSettings1 = Get-Content -LiteralPath (Join-Path $machineData 'settings.json') -Raw | ConvertFrom-Json
  if ($migratedSettings1.lines.Count -ne 2 -or $migratedSettings1.lines[0].alias -ne $primaryIsp.alias -or $migratedSettings1.lines[1].alias -ne $secondaryIsp.alias) {
    throw "Case 1: migrated lines mismatch: $($migratedSettings1.lines | ConvertTo-Json -Compress)"
  }
  $secondLineId1 = $migratedSettings1.lines[1].id
  if ($migratedSettings1.appLines.PSObject.Properties[$pinnedExe].Value -ne $secondLineId1) {
    throw "Case 1: app pin for $pinnedExe was not migrated to second line $secondLineId1"
  }

  Invoke-SilentUninstaller -LogName 'case1-uninstall-1.0.0.log' | Out-Null
  if (Get-Service -Name 'NetSwitch' -ErrorAction SilentlyContinue) { throw 'Case 1: NetSwitch service survived uninstall' }
  if (Get-Service -Name 'NetSwitchEngine' -ErrorAction SilentlyContinue) { throw 'Case 1: NetSwitchEngine service survived uninstall' }
  if (-not (Test-Path -LiteralPath (Join-Path $userData 'settings.json') -PathType Leaf)) {
    throw 'Case 1: %LOCALAPPDATA%\Net Switch\settings.json was not retained across uninstall'
  }
  if ((Get-ItemProperty -LiteralPath $runKeyPath).PSObject.Properties['NetSwitch']) { throw 'Case 1: Windows still opens Net Switch at sign-in after uninstalling' }

  # An uninstall that asks nobody keeps the lines and app choices, and
  # installing again goes on with them.
  Invoke-SilentInstaller -ExePath $setup100 -LogName 'case1-install-again.log' | Out-Null
  $kept1 = Get-Content -LiteralPath (Join-Path $machineData 'settings.json') -Raw | ConvertFrom-Json
  if (($kept1.lines | ConvertTo-Json -Compress) -ne ($migratedSettings1.lines | ConvertTo-Json -Compress) -or
      $kept1.appLines.PSObject.Properties[$pinnedExe].Value -ne $secondLineId1) {
    throw "Case 1: installing again lost the lines or app choices: $($kept1 | ConvertTo-Json -Depth 5 -Compress)"
  }
  if ((Get-ItemProperty -LiteralPath $runKeyPath -Name 'NetSwitch' -ErrorAction Stop).NetSwitch -ne $expectedRunVal) {
    throw 'Case 1: Windows does not open Net Switch at sign-in after installing again'
  }
  Start-Process -FilePath (Join-Path $appDir 'netswitch-desktop.exe') -ArgumentList '--background'
  Wait-Until 'routing on with the lines from before' 60 { (& $ctl100 status | ConvertFrom-Json).routing -eq 'on' } | Out-Null
  # curl is the app this case put on the second line.
  Assert-RoutedEcho 'Case 1 (installed again)' $secondaryIsp -ViaCurl
  $passedCases += 1
  Write-Host 'CASE 1 PASS'

  # =========================================================================
  # CASE 2: Real v0.3.1 -> 1.0.0 fault-injected rollback + live routing cutover
  # =========================================================================
  Write-Host "=== CASE 2: v0.3.1 -> 1.0.0 pre-commit rollback + live routing cutover ==="
  Reset-CleanSlate
  Invoke-SilentInstaller -ExePath $setup031 -LogName 'case2-install-0.3.1.log' | Out-Null

  New-Item -ItemType Directory -Force -Path $userData | Out-Null
  New-Item -ItemType Directory -Force -Path $machineData | Out-Null
  $settings031 = [ordered]@{
    lines = @(
      [ordered]@{ id = 'aa01'; alias = $primaryIsp.alias; guid = $primaryIsp.guid; label = 'Primary Fibre'; kind = 'wired'; metered = $false; strict = $false; cap = $null; weight = 1 },
      [ordered]@{ id = 'bb02'; alias = $secondaryIsp.alias; guid = $secondaryIsp.guid; label = 'Backup LTE'; kind = 'phone'; metered = $true; strict = $false; cap = [ordered]@{ bytes = 5000000000; period = 'month'; resetDay = 5 }; weight = 1 }
    )
    appLines = [ordered]@{}
    combine = $false
    combineMode = 'auto'
    checkForUpdates = $false
  } | ConvertTo-Json -Depth 6
  [IO.File]::WriteAllText((Join-Path $userData 'settings.json'), $settings031, $utf8NoBom)

  # Apply a real fMinimizeConnections Windows policy change and record original value in windows-undo.json
  New-Item -Path $policyRegPath -Force | Out-Null
  Set-ItemProperty -LiteralPath $policyRegPath -Name 'fMinimizeConnections' -Value 0 -Type DWord
  $undoValueField = if ($origPolicyExists) { $origPolicyVal } else { $null }
  $undo031 = (@{ metrics = @{}; policy = @{ value = $undoValueField } } | ConvertTo-Json -Depth 4 -Compress)
  [IO.File]::WriteAllText((Join-Path $machineData 'windows-undo.json'), $undo031, $utf8NoBom)
  [IO.File]::WriteAllText((Join-Path $machineData 'windows-undo.json.bak'), $undo031, $utf8NoBom)

  $sess031 = Start-LegacyInstalledServer
  Invoke-LegacyApi -Port ([int]$sess031.port) -Token ([string]$sess031.token) -Method 'POST' -Path '/api/settings' -Body @{ autostart = $true } | Out-Null
  Invoke-LegacyApi -Port ([int]$sess031.port) -Token ([string]$sess031.token) -Method 'POST' -Path '/api/routing' -Body @{ on = $true } | Out-Null
  Wait-Until '0.3.1 routing status == on' 30 {
    $st = Invoke-LegacyApi -Port ([int]$sess031.port) -Token ([string]$sess031.token) -Method 'GET' -Path '/api/state' -TimeoutSec 5
    return ($st.routing.status -eq 'on')
  } | Out-Null

  # Inject pre-commit fault at Phase 5 ('healthy') after 1.0 services start and verify!
  $env:NETSWITCH_MIGRATE_FAULT_PHASE = 'healthy'
  try {
    $faultRun = Invoke-SilentInstaller -ExePath $setup100 -LogName 'case2-fault-rollback.log' -AllowFailure
  } finally {
    Remove-Item Env:NETSWITCH_MIGRATE_FAULT_PHASE -ErrorAction SilentlyContinue
  }
  if ($faultRun.ExitCode -eq 0) {
    throw 'Case 2: Setup unexpectedly succeeded despite NETSWITCH_MIGRATE_FAULT_PHASE=healthy'
  }
  $faultLogText = Get-Content -LiteralPath $faultRun.LogPath -Raw
  if ($faultLogText -notmatch 'injected migration fault at phase healthy') {
    $faultTail = (Get-Content -LiteralPath $faultRun.LogPath -Tail 30) -join "`n"
    throw "Case 2: Setup failed before reaching NETSWITCH_MIGRATE_FAULT_PHASE=healthy:`n$faultTail"
  }

  if (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Net Switch\server.mjs') -PathType Leaf)) {
    throw 'Case 2: legacy entrypoint missing after pre-commit rollback'
  }
  if (Test-Path -LiteralPath (Join-Path $appDir 'current')) {
    throw 'Case 2: {app}\current marker exists after pre-commit rollback'
  }
  if (Test-Path -LiteralPath (Join-Path $appDir 'app-1.0.0')) {
    throw 'Case 2: uncommitted {app}\app-1.0.0 directory remained after rollback'
  }
  if (Get-Service -Name 'NetSwitch' -ErrorAction SilentlyContinue) {
    throw 'Case 2: NetSwitch 1.0 service remained registered after rollback'
  }
  if (Get-Service -Name 'NetSwitchEngine' -ErrorAction SilentlyContinue) {
    throw 'Case 2: NetSwitchEngine 1.0 service remained registered after rollback'
  }
  if (-not (Test-Path -LiteralPath (Join-Path $machineData 'windows-undo.json') -PathType Leaf)) {
    throw 'Case 2: windows-undo.json was lost from %ProgramData%\Net Switch on rollback'
  }
  Assert-TaskPresent -TaskName '\Net Switch\Server' -Expected $true
  Assert-TaskPresent -TaskName '\Net Switch\Sign-in' -Expected $true

  # Verify 0.3.1 server and live routing were automatically restarted by rollback!
  Wait-Until '0.3.1 server restarted with routing.status == on after rollback' 45 {
    $serverJson = Join-Path $userData 'server.json'
    if (-not (Test-Path -LiteralPath $serverJson -PathType Leaf)) { return $false }
    $restartedSess = Get-Content -LiteralPath $serverJson -Raw | ConvertFrom-Json
    $st = Invoke-LegacyApi -Port ([int]$restartedSess.port) -Token ([string]$restartedSess.token) -Method 'GET' -Path '/api/state' -TimeoutSec 5
    return ($st.routing.status -eq 'on')
  } | Out-Null
  Write-Host 'Case 2: Verified full pre-commit rollback and automatic 0.3.1 routing restart'

  # Now migrate over live 0.3.1 routing, and stop in the middle of the commit:
  # {app}\current already names 1.0.0 and the journal says "committing", but
  # 0.3.1's files are still there. This stands in for a crash, so nothing rolls back.
  $env:NETSWITCH_MIGRATE_FAULT_PHASE = 'committing'
  try {
    $crashRun = Invoke-SilentInstaller -ExePath $setup100 -LogName 'case2-commit-interrupted.log' -AllowFailure
  } finally {
    Remove-Item Env:NETSWITCH_MIGRATE_FAULT_PHASE -ErrorAction SilentlyContinue
  }
  $crashLogText = Get-Content -LiteralPath $crashRun.LogPath -Raw
  if ($crashRun.ExitCode -eq 0 -or $crashLogText -notmatch 'injected migration fault at phase committing') {
    $crashTail = (Get-Content -LiteralPath $crashRun.LogPath -Tail 30) -join "`n"
    throw "Case 2: Setup did not stop at NETSWITCH_MIGRATE_FAULT_PHASE=committing (exit $($crashRun.ExitCode)):`n$crashTail"
  }
  $journalPath = Join-Path $machineData 'migration-journal.json'
  $interruptedPhase = (Get-Content -LiteralPath $journalPath -Raw | ConvertFrom-Json).phase
  if ($interruptedPhase -ne 'committing') {
    throw "Case 2: expected the interrupted journal to say 'committing', got '$interruptedPhase'"
  }
  if (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Net Switch\server.mjs') -PathType Leaf)) {
    throw 'Case 2: the interrupted commit already removed the 0.3.1 entrypoint, so the rerun would not exercise recovery'
  }
  if (-not (Get-Service -Name 'NetSwitch' -ErrorAction SilentlyContinue)) {
    throw 'Case 2: the NetSwitch 1.0 service is missing after an interrupted commit'
  }
  # From here the machine store is the live 1.0 store. Change the old profile's
  # copy: a rerun that rolled back and migrated again would bring this label in.
  $profileSettingsPath = Join-Path $userData 'settings.json'
  $staleProfile = (Get-Content -LiteralPath $profileSettingsPath -Raw).Replace('Backup LTE', 'Stale Profile Label')
  [IO.File]::WriteAllText($profileSettingsPath, $staleProfile, $utf8NoBom)

  # The rerun must finish the commit: remove 0.3.1 and keep the live store.
  Invoke-SilentInstaller -ExePath $setup100 -LogName 'case2-migrate-1.0.0.log' | Out-Null
  if ((Get-Content -LiteralPath (Join-Path $appDir 'current') -Raw).Trim() -ne 'app-1.0.0') {
    throw 'Case 2: expected {app}\current == app-1.0.0 after real migration'
  }
  $finishedPhase = (Get-Content -LiteralPath $journalPath -Raw | ConvertFrom-Json).phase
  if ($finishedPhase -ne 'committed') {
    throw "Case 2: expected the journal to say 'committed' after the rerun, got '$finishedPhase'"
  }
  # Installed paths, written as in case 1: a bare 'lib' or 'server.mjs' here
  # would read as this repository's own file to the CI reader graph.
  foreach ($removedRel in @(
    'Net Switch\server.mjs',
    'Net Switch\runtime',
    'Net Switch\engine',
    'Net Switch\lib'
  )) {
    if (Test-Path -LiteralPath (Join-Path $env:ProgramFiles $removedRel)) {
      throw "Case 2: 0.3.1 path '$removedRel' remained after the rerun finished the commit"
    }
  }
  Assert-TaskPresent -TaskName '\Net Switch\Server' -Expected $false
  $storeLabels2 = @((Get-Content -LiteralPath (Join-Path $machineData 'settings.json') -Raw | ConvertFrom-Json).lines | ForEach-Object { $_.label })
  if ($storeLabels2 -notcontains 'Backup LTE' -or $storeLabels2 -contains 'Stale Profile Label') {
    throw "Case 2: the rerun replaced the live 1.0 settings with the old profile's: $($storeLabels2 -join ', ')"
  }
  Write-Host 'Case 2: Verified an interrupted commit is finished, not rolled back'
  if (-not (Test-Path -LiteralPath (Join-Path $machineData 'windows-undo.json') -PathType Leaf)) {
    throw 'Case 2: windows-undo.json was not preserved in 1.0 machine store'
  }
  $ctl100 = Join-Path $appDir 'app-1.0.0\netswitchctl.exe'
  Wait-Until '1.0 routing == on after migrating live 0.3.1 session' 30 {
    $st = (& $ctl100 status | ConvertFrom-Json)
    return ($st.routing -eq 'on' -and -not [string]::IsNullOrWhiteSpace($st.engineInstanceId))
  } | Out-Null
  Assert-RoutedEcho 'Case 2 (1.0.0 post-migration)'
  $passedCases += 1
  Write-Host 'CASE 2 PASS'

  # =========================================================================
  # CASE 3: 1.0.0 -> 1.0.1 versioned upgrade, launcher delegation & undo restore
  # =========================================================================
  Write-Host "=== CASE 3: 1.0.0 -> 1.0.1 versioned upgrade and uninstall with Windows Undo ==="
  # A desktop that loses Control starts it again as soon as it can, which
  # during an upgrade is the moment the installer has created the new
  # service, before the install's journal exists. Do that here on purpose:
  # the upgrade must still pass its health check.
  $earlyStart = Start-Job -ScriptBlock {
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetSwitch'
    $deadline = (Get-Date).AddMinutes(3)
    while ((Get-Date) -lt $deadline) {
      $image = (Get-ItemProperty -LiteralPath $key -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
      if ("$image" -like '*app-1.0.1*') {
        & sc.exe start NetSwitch | Out-Null
        return "started at $([DateTime]::UtcNow.ToString('o')) (sc exit $LASTEXITCODE)"
      }
      Start-Sleep -Milliseconds 10
    }
    return 'the 1.0.1 service never appeared'
  }
  Invoke-SilentInstaller -ExePath $setup101 -LogName 'case3-upgrade-1.0.1.log' | Out-Null
  $earlyResult = Receive-Job -Job $earlyStart -Wait -AutoRemoveJob
  Write-Host "Case 3: early Control start: $earlyResult"
  if ("$earlyResult" -notlike 'started at*(sc exit 0)') { throw "Case 3: the early Control start did not happen: $earlyResult" }

  $current3 = (Get-Content -LiteralPath (Join-Path $appDir 'current') -Raw).Trim()
  if ($current3 -ne 'app-1.0.1') { throw "Case 3: expected {app}\current == 'app-1.0.1', got '$current3'" }

  $delegatedVer = (& (Join-Path $appDir 'netswitch-desktop.exe') --version | Out-String).Trim()
  if ($LASTEXITCODE -ne 0 -or $delegatedVer -ne 'netswitch-desktop v1.0.1') {
    throw "Case 3: expected top-level launcher --version == 'netswitch-desktop v1.0.1', got '$delegatedVer' (exit $LASTEXITCODE)"
  }

  $ctl101 = Join-Path $appDir 'app-1.0.1\netswitchctl.exe'
  Wait-Until '1.0.1 routing == on after upgrade' 30 {
    $st = (& $ctl101 status | ConvertFrom-Json)
    return ($st.routing -eq 'on')
  } | Out-Null
  Assert-RoutedEcho 'Case 3 (1.0.1 post-upgrade)'

  # The engine makes a folder of its own when routing starts.
  if (-not (Test-Path -LiteralPath $engineData)) { throw "Case 3: routing is on without $engineData" }

  # Until 1.2.4 the services were gone before anybody had answered.
  $running3 = (Get-CimInstance Win32_Service -Filter "Name = 'NetSwitch'").ProcessId
  Start-Process -FilePath (Join-Path $appDir 'unins000.exe')
  Answer-Message 'Net Switch Uninstall' 'Are you sure you want to completely remove Net Switch' 'No'
  Wait-Until 'the uninstaller ends after No' 15 { -not (Get-Process -Name '_unins*') } | Out-Null
  if ((Get-CimInstance Win32_Service -Filter "Name = 'NetSwitch'").ProcessId -ne $running3) { throw 'Case 3: No to uninstalling still stopped Net Switch' }
  Assert-RoutedEcho 'Case 3 (after No to uninstalling)'

  $uninsLog3 = Invoke-UninstallerByHand -LogName 'case3-uninstall-1.0.1.log'
  $uninsText3 = Get-Content -LiteralPath $uninsLog3 -Raw
  if ($uninsText3 -notmatch 'Net Switch restore-windows result: 0') {
    throw "Case 3: uninstall log did not record successful native restore-windows:`n$uninsText3"
  }
  foreach ($left in $machineData, $engineData, 'HKLM:\SOFTWARE\NetSwitch.ControlDirectoryCertificates.v1') {
    if (Test-Path -LiteralPath $left) { throw "Case 3: $left was not cleaned up after successful restore-windows" }
  }

  $restoredProp = if (Test-Path -LiteralPath $policyRegPath) {
    Get-ItemProperty -LiteralPath $policyRegPath -Name 'fMinimizeConnections' -ErrorAction SilentlyContinue
  } else { $null }
  $hasNow = ($null -ne $restoredProp -and $restoredProp.PSObject.Properties['fMinimizeConnections'])
  if ($origPolicyExists) {
    if (-not $hasNow -or [int]$restoredProp.fMinimizeConnections -ne $origPolicyVal) {
      throw "Case 3: fMinimizeConnections was not restored to $origPolicyVal"
    }
  } else {
    if ($hasNow) {
      throw "Case 3: fMinimizeConnections remained set ($($restoredProp.fMinimizeConnections)) instead of being deleted"
    }
  }
  $passedCases += 1
  Write-Host 'CASE 3 PASS'

  # =========================================================================
  # CASE 4: Real v0.3.2 -> 1.0.0 multi-profile conflict refusal & /PROFILE=
  # =========================================================================
  Write-Host "=== CASE 4: v0.3.2 -> 1.0.0 multi-profile conflict detection and /PROFILE= selection ==="
  Reset-CleanSlate
  Invoke-SilentInstaller -ExePath $setup032 -LogName 'case4-install-0.3.2.log' | Out-Null

  New-Item -ItemType Directory -Force -Path $userData | Out-Null
  $profileOneSettings = [ordered]@{
    lines = @(
      [ordered]@{ id = 'aa11'; alias = $primaryIsp.alias; label = 'Runner Admin Fibre'; kind = 'wired'; metered = $false; strict = $false; cap = $null; weight = 1 }
    )
    appLines = [ordered]@{}
    combine = $false
    combineMode = 'auto'
    checkForUpdates = $false
  } | ConvertTo-Json -Depth 5
  [IO.File]::WriteAllText((Join-Path $userData 'settings.json'), $profileOneSettings, $utf8NoBom)

  # 14 characters at most: net.exe asks for confirmation above that, and on a
  # runner nobody answers ("No valid response was provided").
  $randPwd = 'Ns!' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '9aA'
  $netOutput = & net.exe user $tempUserName $randPwd /add 2>&1
  if ($LASTEXITCODE -ne 0) { throw "Case 4: failed to create temporary local user ${tempUserName}: $netOutput" }
  $tempSidObj = ([Security.Principal.NTAccount]$tempUserName).Translate([Security.Principal.SecurityIdentifier])
  $tempProfileSid = $tempSidObj.Value

  $secondProfileDir = Join-Path $tempRoot 'second-profile'
  $secondUserData = Join-Path $secondProfileDir 'AppData\Local\Net Switch'
  New-Item -ItemType Directory -Force -Path $secondUserData | Out-Null
  $profileTwoSettings = [ordered]@{
    lines = @(
      [ordered]@{ id = 'cc22'; alias = $secondaryIsp.alias; label = 'Second Account LTE'; kind = 'phone'; metered = $true; strict = $false; cap = $null; weight = 1 }
    )
    appLines = [ordered]@{}
    combine = $true
    combineMode = 'manual'
    checkForUpdates = $false
  } | ConvertTo-Json -Depth 5
  $secondSettingsPath = Join-Path $secondUserData 'settings.json'
  [IO.File]::WriteAllText($secondSettingsPath, $profileTwoSettings, $utf8NoBom)
  & icacls.exe $secondUserData /setowner "*$tempProfileSid" /T /C /Q | Out-Null

  $profileListReg = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$tempProfileSid"
  New-Item -Path $profileListReg -Force | Out-Null
  New-ItemProperty -LiteralPath $profileListReg -Name 'ProfileImagePath' -Value $secondProfileDir -PropertyType ExpandString -Force | Out-Null

  $stageCtl = Join-Path $dist "stage-1.0.0-$Arch\netswitchctl.exe"
  $profDiscovery = (& $stageCtl migrate-profiles --app-dir $appDir | ConvertFrom-Json)
  if (-not $profDiscovery.conflict) {
    throw "Case 4: expected migrate-profiles conflict=true, got: $($profDiscovery | ConvertTo-Json -Depth 5 -Compress)"
  }

  # Silent install WITHOUT /PROFILE= must fail pre-flight without stopping or modifying v0.3.2!
  $conflictRun = Invoke-SilentInstaller -ExePath $setup100 -LogName 'case4-conflict-refused.log' -AllowFailure
  if ($conflictRun.ExitCode -eq 0) {
    throw 'Case 4: silent migration unexpectedly succeeded without /PROFILE= when multiple profiles conflict'
  }
  if (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Net Switch\server.mjs') -PathType Leaf)) {
    throw 'Case 4: legacy entrypoint was modified despite pre-flight profile conflict refusal'
  }

  # Silent install WITH /PROFILE=<secondSID> must succeed and import the second profile's settings!
  Invoke-SilentInstaller -ExePath $setup100 -LogName 'case4-migrate-selected-profile.log' -ExtraArgs @("/PROFILE=$tempProfileSid") | Out-Null
  $migratedSettings4 = Get-Content -LiteralPath (Join-Path $machineData 'settings.json') -Raw | ConvertFrom-Json
  if ($migratedSettings4.lines.Count -ne 1 -or $migratedSettings4.lines[0].label -ne 'Second Account LTE') {
    throw "Case 4: expected Second Account LTE from /PROFILE=$tempProfileSid, got: $($migratedSettings4.lines | ConvertTo-Json -Compress)"
  }

  Invoke-SilentUninstaller -LogName 'case4-uninstall-1.0.0.log' | Out-Null
  $passedCases += 1
  Write-Host 'CASE 4 PASS'

  # =========================================================================
  # CASE 5: Fresh 1.0.0 install, then uninstall, leaves no Net Switch folder
  # =========================================================================
  # Cases 1-4 begin as 0.3.x installs, whose Inno created and recorded {app}
  # and {app}\assets. On a fresh install netswitchctl creates both before Inno
  # copies anything, so only NetSwitch.iss's [UninstallDelete] entries remove them.
  Write-Host "=== CASE 5: fresh 1.0.0 install and uninstall leave nothing in Program Files ==="
  Reset-CleanSlate
  Invoke-SilentInstaller -ExePath $setup100 -LogName 'case5-install-1.0.0.log' | Out-Null
  if (-not (Test-Path -LiteralPath (Join-Path $appDir 'assets\net-switch.ico') -PathType Leaf)) {
    throw 'Case 5: the fresh install has no icon in {app}\assets'
  }
  if (-not (Get-Service -Name 'NetSwitch' -ErrorAction SilentlyContinue)) { throw 'Case 5: NetSwitch service missing after a fresh install' }
  Invoke-SilentUninstaller -LogName 'case5-uninstall-1.0.0.log' | Out-Null
  if (Get-Service -Name 'NetSwitch' -ErrorAction SilentlyContinue) { throw 'Case 5: NetSwitch service survived uninstall' }
  if (Get-Service -Name 'NetSwitchEngine' -ErrorAction SilentlyContinue) { throw 'Case 5: NetSwitchEngine service survived uninstall' }
  $passedCases += 1
  Write-Host 'CASE 5 PASS'

  # =========================================================================
  # CASE 6: A second drive, an open folder on it, and an opened-up C: drive
  # =========================================================================
  Write-Host "=== CASE 6: folders and drives Net Switch does and doesn't install in ==="
  . (Join-Path $PSScriptRoot 'test-installer-folders.ps1')
  $passedCases += 1
  Write-Host 'CASE 6 PASS'

  # =========================================================================
  # CASE 7: A service that can't start, and a time zone nobody listed
  # =========================================================================
  Write-Host "=== CASE 7: what people see when Net Switch's service can't start ==="
  . (Join-Path $PSScriptRoot 'test-installer-failed-start.ps1')
  $passedCases += 1
  Write-Host 'CASE 7 PASS'

  if ($passedCases -ne 7) {
    throw "Expected 7 passed installer cases, got $passedCases"
  }
  Write-Host "INSTALLER SUITE SUMMARY ($Arch): $passedCases/7 cases passed"
  if ($Cases -eq 'all') {
    . (Join-Path $PSScriptRoot 'test-signed-updates.ps1')
  }
} catch {
  Save-SuiteDiagnostics 'failure'
  throw
} finally {
  Remove-Item Env:NETSWITCH_MIGRATE_FAULT_PHASE, Env:TESTISP_ROLE, Env:TESTISP_INDEX, Env:TESTISP_TOKEN -ErrorAction SilentlyContinue
  if ($tempProfileSid) {
    Remove-Item -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$tempProfileSid" -Recurse -Force -ErrorAction SilentlyContinue
  }
  & net.exe user $tempUserName /delete 2>$null | Out-Null
  if ($origPolicyExists) {
    New-Item -Path $policyRegPath -Force -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -LiteralPath $policyRegPath -Name 'fMinimizeConnections' -Value $origPolicyVal -Type DWord -ErrorAction SilentlyContinue
  } else {
    Remove-ItemProperty -LiteralPath $policyRegPath -Name 'fMinimizeConnections' -ErrorAction SilentlyContinue
  }
  Reset-CleanSlate
  if ($echoProc -and -not $echoProc.HasExited) {
    Stop-Process -Id $echoProc.Id -Force -ErrorAction SilentlyContinue
  }
  foreach ($p in $ispProcs) {
    if ($p -and -not $p.HasExited) {
      Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
      $p.WaitForExit(10000) | Out-Null
    }
  }
  Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
  # The clean-up ignores its tools' results (schtasks exits 1 when the task is
  # already gone), and a CI step exits with the last tool's code. A failed
  # case has thrown already; don't let clean-up decide a passing run.
  $global:LASTEXITCODE = 0
}
