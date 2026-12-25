# Dot-sourced by test-windows-installer.ps1 as its case 6: which folders and
# drives Net Switch installs in, what it says about the others, and that it can
# always be removed.

function Assert-Installed([string] $When) {
  Wait-Until "Control runs $When" 30 { (Get-Service -Name 'NetSwitch' -ErrorAction SilentlyContinue).Status -eq 'Running' } | Out-Null
}
function Assert-Gone([string] $When) {
  foreach ($name in 'NetSwitch', 'NetSwitchEngine') {
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw "Case 6: $name survived uninstalling $When" }
  }
}
function Assert-Refused([string] $Exe, [string] $LogName, [string[]] $ExtraArgs, [string] $Says) {
  $run = Invoke-SilentInstaller -ExePath $Exe -LogName $LogName -ExtraArgs $ExtraArgs -AllowFailure
  if ($run.ExitCode -eq 0) { throw "Case 6: $LogName installed anyway" }
  if (-not (Select-String -LiteralPath $run.LogPath -SimpleMatch "PrepareToInstall failed: $Says" -Quiet)) {
    throw "Case 6: $LogName doesn't say '$Says':`n$((Get-Content -LiteralPath $run.LogPath -Tail 30) -join "`n")"
  }
}
# Opens Net Switch while it can't run. The launcher then stays, with a message
# that waits for an answer nobody gives here.
function Open-Blocked([string] $Why) {
  $launcher = Start-Process -FilePath (Join-Path $appDir 'netswitch-desktop.exe') -PassThru
  Wait-Until "a message says $Why" 20 {
    $launcher.Refresh()
    if ($launcher.HasExited) { throw "the launcher ended with $($launcher.ExitCode)" }
    $launcher.MainWindowTitle -eq 'Net Switch'
  } | Out-Null
  return $launcher
}

# The command Windows keeps for removing Net Switch quietly. winget runs it too,
# and nobody is there to answer a question.
function Invoke-QuietUninstall {
  $command = (Get-ItemProperty -LiteralPath 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{3ECce0AD-AE44-4768-8219-2C15C098976C}_is1').QuietUninstallString
  if ($command -notmatch '^"(?<exe>[^"]+)" (?<arguments>.+)$') { throw "Case 6: Windows has another quiet uninstall now: $command" }
  $uninstall = Start-Process -FilePath $Matches.exe -ArgumentList $Matches.arguments -PassThru
  $null = $uninstall.Handle # or its exit code is lost
  if (-not $uninstall.WaitForExit(90000)) {
    Get-Process | Where-Object MainWindowTitle | ForEach-Object { Write-Host "  still open: $($_.ProcessName): $($_.MainWindowTitle)" }
    Stop-Process -Id $uninstall.Id -Force
    throw 'Case 6: the quiet uninstall waits for an answer'
  }
  if ($uninstall.ExitCode -ne 0) { throw "Case 6: the quiet uninstall ended with $($uninstall.ExitCode)" }
  Wait-Until "$appDir goes with it" 25 { -not (Test-Path -LiteralPath $appDir) } | Out-Null
}

Reset-CleanSlate
New-SecondDrive
try {
  & {
    $appDir = 'V:\Net Switch'
    Invoke-SilentInstaller -ExePath $setup100 -LogName 'case6-second-drive.log' -ExtraArgs "`"/DIR=$appDir`"" | Out-Null
    Assert-Installed 'from the second drive'
    Invoke-QuietUninstall
    Assert-Gone 'from the second drive'
  }

  # One folder deeper, everybody may move that folder away with ours in it.
  Assert-Refused $setup100 'case6-open-folder.log' '"/DIR=V:\Games\Net Switch"' "Any program on this PC can change V:\Games, so a harmful one could replace Net Switch's files. Install it in V:\Net Switch instead."
  if (Test-Path -LiteralPath 'V:\Games') { throw 'Case 6: the refused install left V:\Games behind' }

  # In a folder with somebody's own files, installing would lock those as well.
  New-Item -ItemType Directory -Path 'V:\Games' | Out-Null
  Set-Content -LiteralPath 'V:\Games\save.txt' -Value 'level 1'
  $rights = (Get-Acl -LiteralPath 'V:\Games\save.txt').Sddl
  Assert-Refused $setup100 'case6-other-files.log' '/DIR=V:\Games' "V:\Games has other files in it, and with Net Switch there only administrators could change them. Install it in V:\Net Switch instead."
  if ((Get-Acl -LiteralPath 'V:\Games\save.txt').Sddl -ne $rights) { throw 'Case 6: the refused install changed who may change V:\Games\save.txt' }
} finally {
  Remove-SecondDrive
}

# Net Switch's message says to run the installer again, so the same version has
# to repair whatever happened to its files, also while that message is open.
$version = Join-Path $appDir 'app-1.0.0'
$engine = Join-Path $version 'netswitch-engine.exe'
function Assert-Repaired([string] $LogName, [string] $After) {
  Invoke-SilentInstaller -ExePath $setup100 -LogName $LogName | Out-Null
  Assert-Installed "after $After"
  # The launcher checks every file before it answers.
  $answer = (& (Join-Path $appDir 'netswitch-desktop.exe') --version | Out-String).Trim()
  if ($answer -ne 'netswitch-desktop v1.0.0') { throw "Case 6: the launcher still refuses after ${After}: '$answer'" }
  $open = @(& icacls.exe $appDir /T /C /Q | Select-String -Pattern 'BUILTIN\\Users:\S*\((F|M|W)\)')
  if ($open) { throw "Case 6: everybody can still change files after ${After}: $($open -join '; ')" }
}
Invoke-SilentInstaller -ExePath $setup100 -LogName 'case6-usual-folder.log' | Out-Null
Assert-Installed 'from the usual folder'

& icacls.exe $appDir /grant '*S-1-5-32-545:(OI)(CI)F' /T /Q | Out-Null
Remove-Item -LiteralPath $engine -Force
foreach ($file in 'LICENSE', 'netswitch.exe.0123456789abcdef.tmp') { [IO.File]::WriteAllText((Join-Path $version $file), 'damaged, or left by an interrupted repair') }
foreach ($file in 'current', 'netswitch-desktop.exe', 'app-1.0.0\LICENSE', 'unins000.exe', 'unins000.dat') { (Get-Item -LiteralPath (Join-Path $appDir $file)).IsReadOnly = $true }
$message = Open-Blocked 'its own folder was changed'
Assert-Repaired 'case6-repair-files.log' 'its files and their rights were changed'
if (-not $message.HasExited) { throw 'Case 6: the message outlived the repair' }

Stop-Service -Name 'NetSwitch' -Force
Wait-Until 'Control stops before its folder goes' 20 { (Get-Service -Name 'NetSwitch').Status -eq 'Stopped' } | Out-Null
Remove-Item -LiteralPath $version -Recurse -Force
Assert-Repaired 'case6-repair-folder.log' 'its whole folder was deleted'

# Deleted in Explorer while it ran: Windows keeps only what is in use.
Remove-Item -LiteralPath $engine, (Join-Path $appDir 'current') -Force
Assert-Repaired 'case6-repair-current.log' 'most of it was deleted while it ran'

# A tool or a guide opens up the whole C: drive while Net Switch is installed.
# Its services won't run from there any more, and it still has to go.
$drive = $env:SystemDrive + '\'
$asWindowsMadeIt = 'D:' + ((Get-Acl -LiteralPath $drive).Sddl -replace '^.*?D:' -replace 'S:.*$')
[NetSwitchSuite.Rights]::Set($drive, $asWindowsMadeIt + '(A;OICI;FA;;;BU)')
try {
  Assert-Refused $setup101 'case6-c-open.log' @() "Any program on this PC can change the $env:SystemDrive drive itself, so a harmful one could replace Net Switch's files. Windows doesn't come that way, so a tool or a guide probably changed it. How to fix it: https://"
  $null = Open-Blocked 'C: is open'
  Invoke-UninstallerByHand -LogName 'case6-c-open-uninstall.log' | Out-Null
  Assert-Gone 'with C: open'
  foreach ($folder in $machineData, $engineData) {
    if (Test-Path -LiteralPath $folder) { throw "Case 6: $folder survived uninstalling with C: open" }
  }
} finally {
  [NetSwitchSuite.Rights]::Set($drive, $asWindowsMadeIt)
}
