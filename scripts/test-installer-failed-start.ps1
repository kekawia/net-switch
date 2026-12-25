# Dot-sourced by test-windows-installer.ps1 as its case 7. Until 1.2.4 a service
# that couldn't start left people with nothing: a click on Net Switch did
# nothing, and a first install that failed left its services and files behind.
# It was found through the time zones Windows added for Canada in October 2026,
# whose names Net Switch didn't know.

# Windows starts this program instead of Net Switch's service, which then ends
# at once, as when an antivirus blocks it.
$blocked = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\netswitch.exe'
function Block-Service {
  New-Item -Path $blocked -Force | Out-Null
  Set-ItemProperty -LiteralPath $blocked -Name 'Debugger' -Value "$env:SystemRoot\System32\cmd.exe /c exit 1"
}
function Unblock-Service { Remove-Item -LiteralPath $blocked -Recurse -Force -ErrorAction SilentlyContinue }

$zones = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones'
$zone = 'Net Switch Test Standard Time'
$usualZone = (Get-TimeZone).Id

Reset-CleanSlate
try {
  Block-Service
  $failed = Invoke-SilentInstaller -ExePath $setup100 -LogName 'case7-first-install-fails.log' -AllowFailure
  if ($failed.ExitCode -eq 0) { throw 'Case 7: the install passed without a service' }
  $said = (Select-String -LiteralPath $failed.LogPath -Pattern 'PrepareToInstall failed: (.*)$' | Select-Object -First 1).Matches[0].Groups[1].Value
  Write-Host "  the installer said: $said"
  if (-not $said.StartsWith("Net Switch couldn't be installed, so everything it copied was removed again. Restart your PC and run the installer again. Details: ")) {
    throw "Case 7: the installer said: $said"
  }
  foreach ($name in 'NetSwitch', 'NetSwitchEngine') {
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw "Case 7: the failed install left the service $name" }
  }
  foreach ($folder in $appDir, $machineData, $engineData) {
    if (Test-Path -LiteralPath $folder) {
      throw "Case 7: the failed install left $folder with $((Get-ChildItem -LiteralPath $folder -Recurse -Force -Name) -join ', ')"
    }
  }
  Unblock-Service

  Copy-Item -LiteralPath (Join-Path $zones 'W. Europe Standard Time') -Destination (Join-Path $zones $zone) -Recurse
  & tzutil.exe /s $zone
  if ($LASTEXITCODE -ne 0 -or (& tzutil.exe /g) -ne $zone) { throw "Case 7: Windows didn't take the new time zone" }
  Invoke-SilentInstaller -ExePath $setup100 -LogName 'case7-new-time-zone.log' | Out-Null
  Wait-Until 'Control runs in a time zone nobody listed' 30 { (Get-Service -Name 'NetSwitch').Status -eq 'Running' } | Out-Null

  Stop-Service -Name 'NetSwitch' -Force
  Block-Service
  $open = Join-Path $appDir 'netswitch-desktop.exe'
  $clicked = Get-Date
  Start-Process -FilePath $open
  Answer-Message 'Net Switch' "Net Switch can't open, because its background service doesn't start." 'No' -Preselected 'Yes' -Seconds 90
  Write-Host "  told and answered $([int]((Get-Date) - $clicked).TotalSeconds) s after opening Net Switch"

  # Opening it again asks at once instead of at the next try, and once the
  # service can start again, that is all it takes.
  Unblock-Service
  Start-Process -FilePath $open
  Wait-Until 'opening Net Switch starts the service again' 15 { (Get-Service -Name 'NetSwitch').Status -eq 'Running' } | Out-Null
} finally {
  Unblock-Service
  & tzutil.exe /s $usualZone
  Remove-Item -LiteralPath (Join-Path $zones $zone) -Recurse -Force -ErrorAction SilentlyContinue
}
