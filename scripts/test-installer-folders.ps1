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
  if (Test-Path -LiteralPath $machineData) { throw "Case 6: $machineData survived uninstalling $When" }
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

Reset-CleanSlate
New-SecondDrive
try {
  & {
    $appDir = 'V:\Net Switch'
    Invoke-SilentInstaller -ExePath $setup100 -LogName 'case6-second-drive.log' -ExtraArgs "`"/DIR=$appDir`"" | Out-Null
    Assert-Installed 'from the second drive'
    Invoke-SilentUninstaller -LogName 'case6-second-drive-uninstall.log' | Out-Null
    Assert-Gone 'from the second drive'
  }

  # One folder deeper, everybody may move that folder away with ours in it.
  Assert-Refused $setup100 'case6-open-folder.log' '"/DIR=V:\Games\Net Switch"' "Any program on this PC can change V:\Games, so a harmful one could replace Net Switch's files. Install it in V:\Net Switch instead."
  if (Test-Path -LiteralPath 'V:\Games') { throw 'Case 6: the refused install left V:\Games behind' }
} finally {
  Remove-SecondDrive
}

# Somebody changes the rights of Net Switch's own files. Its message says to run
# the installer again, so that has to work while the message is on the screen.
Invoke-SilentInstaller -ExePath $setup100 -LogName 'case6-usual-folder.log' | Out-Null
Assert-Installed 'from the usual folder'
& icacls.exe (Join-Path $appDir 'current') /grant '*S-1-5-32-545:F' | Out-Null
$message = Open-Blocked 'its own folder was changed'
Invoke-SilentInstaller -ExePath $setup100 -LogName 'case6-repair.log' | Out-Null
if (-not $message.HasExited) { throw 'Case 6: the message outlived the repair' }
Assert-Installed 'after the repair'

# A tool or a guide opens up the whole C: drive while Net Switch is installed.
# Its services won't run from there any more, and it still has to go.
$drive = $env:SystemDrive + '\'
$asWindowsMadeIt = 'D:' + ((Get-Acl -LiteralPath $drive).Sddl -replace '^.*?D:' -replace 'S:.*$')
[NetSwitchSuite.Rights]::Set($drive, $asWindowsMadeIt + '(A;OICI;FA;;;BU)')
try {
  Assert-Refused $setup101 'case6-c-open.log' @() "Any program on this PC can change the $env:SystemDrive drive itself, so a harmful one could replace Net Switch's files. Windows doesn't come that way, so a tool or a guide probably changed it. How to fix it: https://"
  $null = Open-Blocked 'C: is open'
  Invoke-SilentUninstaller -LogName 'case6-c-open-uninstall.log' | Out-Null
  Assert-Gone 'with C: open'
} finally {
  [NetSwitchSuite.Rights]::Set($drive, $asWindowsMadeIt)
}
