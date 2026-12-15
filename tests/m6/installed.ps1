# Run from the guarded, disposable Windows installer rig after both gateways
# have been configured. The workload client/server use the runner's Node binary.
$m6Root=Join-Path $repoRoot 'tests/m6'
$m6Driver=Join-Path $m6Root 'traffic.mjs'
$m6Profile=Join-Path $m6Root 'accounting/cpu.wprp'
$m6Reader=Join-Path $repoRoot 'dist/m6-reader/M6Cpu.exe'
$m6Node=(Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
$m6PortFile=Join-Path $tempRoot 'm6-port'
$m6Server=Start-Process -FilePath $m6Node -ArgumentList @('--max-old-space-size=2048',"`"$m6Driver`"",'serve',$uplink.address,"`"$m6PortFile`"") -PassThru -WindowStyle Hidden
try {
  $m6Port=[int](Wait-Until 'M6 responder ready' 20 {
    if ($m6Server.HasExited) { throw 'M6 responder exited during setup' }
    if (Test-Path -LiteralPath $m6PortFile) { return [int](Get-Content -Raw $m6PortFile) }
    return $null
  })
  $m6Target="198.19.128.2:$m6Port"
  $ports=@{ports=@($echoPort,$m6Port)}|ConvertTo-Json -Compress
  foreach ($isp in @($primaryIsp,$secondaryIsp)) {
    Invoke-RestMethod -Method POST -Uri "$($isp.control)/targets" -Headers $ispHeaders -ContentType 'application/json' -Body $ports -TimeoutSec 5 | Out-Null
  }
  . (Join-Path $m6Root 'measure.ps1')
  # Verify exited-child CPU visibility before observing either product.
  & wpr.exe -start "$m6Profile!NetSwitchCPU.Light" -filemode
  if ($LASTEXITCODE -ne 0) {throw 'Calibration trace could not start'}
  try {
    & $m6Reader calibrate "$tempRoot/calibration.json"
    if ($LASTEXITCODE -ne 0) {throw 'Calibration child failed'}
  } finally {
    & wpr.exe -stop "$tempRoot/calibration.etl"
    if ($LASTEXITCODE -ne 0) { throw 'Calibration trace could not stop' }
  }
  & $m6Reader "$tempRoot/calibration.etl" "$tempRoot/calibration.json" "$tempRoot/calibration-cpu.json"
  if ($LASTEXITCODE -ne 0) {throw 'Exited-child CPU calibration failed'}
  Reset-CleanSlate
  Invoke-SilentInstaller -ExePath $setup032 -LogName 'm6-baseline.log' | Out-Null
  $null=New-Item -Force -ItemType Directory -Path $userData
  $settings=@{lines=@(@{id='aa01';alias=$primaryIsp.alias;guid=$primaryIsp.guid;label='Main';kind='wired';metered=$false;weight=1},@{id='bb02';alias=$secondaryIsp.alias;guid=$secondaryIsp.guid;label='Second';kind='wired';metered=$false;weight=1});appLines=@{};combine=$false;checkForUpdates=$false}
  [IO.File]::WriteAllText((Join-Path $userData 'settings.json'),($settings|ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
  $oldSession=Start-LegacyInstalledServer
  Invoke-LegacyApi -Port $oldSession.port -Token $oldSession.token -Method POST -Path '/api/routing' -Body @{on=$true} | Out-Null
  Wait-Until 'released product routing' 40 { (Invoke-LegacyApi -Port $oldSession.port -Token $oldSession.token -Method GET -Path '/api/state').routing.status -eq 'on' } | Out-Null
  $legacyTray=Join-Path $appDir 'tray/NetSwitchTray.exe'
  Start-Process $legacyTray -ArgumentList @('-DataDir',"`"$userData`"") -WindowStyle Hidden
  Assert-RoutedEcho 'M6 released product'
  # compare.mjs judges each product by its median of three rounds.
  $m6Rounds=1..3
  foreach ($n in $m6Rounds) { Measure-M6Product "baseline-$n" '0.3.2' $setup032 }
  # A real installed migration preserves these exact gateways and default line.
  Invoke-SilentInstaller -ExePath $setup100 -LogName 'm6-candidate.log' | Out-Null
  Start-Process (Join-Path $appDir 'netswitch-desktop.exe') -ArgumentList @('--resume','--background') -WindowStyle Hidden
  $ctl=Join-Path $appDir "app-$candidateVersion/netswitchctl.exe"
  Wait-Until 'installed candidate routing with connected desktop' 45 {
    $text=& $ctl status
    if ($LASTEXITCODE -eq 0) {
      $s=$text | ConvertFrom-Json
      return ($s.routing -eq 'on' -and $s.desktopPID -gt 0 -and $s.engineInstanceId)
    }
    return $false
  } | Out-Null
  Assert-RoutedEcho 'M6 installed candidate'
  $observer=Join-Path (Split-Path $ctl) 'netswitch-worker.exe'
  $observerHash=(Get-FileHash -LiteralPath $observer -Algorithm SHA256).Hash
  $workerProof=Wait-Until 'installed stream executable and its two private copies are active' 25 {
    $members=@(Get-M6ProductProcesses)
    if (!($members | Where-Object { $_.ExecutablePath -eq $observer })) {return $false}
    $copies=@($members | Where-Object { $_.ExecutablePath -and [IO.Path]::GetFileName($_.ExecutablePath) -eq 'worker.exe' } |
      Where-Object { (Get-FileHash -LiteralPath $_.ExecutablePath -Algorithm SHA256).Hash -eq $observerHash })
    if ($copies.Count -lt 2) {return $false}
    return @{sha256=$observerHash.ToLowerInvariant();privateCopies=$copies.Count;arch=$Arch}
  }
  $workerProof | ConvertTo-Json | Set-Content -LiteralPath "$diagDir/m6-worker-proof.json"
  foreach ($n in $m6Rounds) { Measure-M6Product "candidate-$n" $candidateVersion $setup100 }
  & $m6Node --max-old-space-size=2048 (Join-Path $m6Root 'compare.mjs') $diagDir "$diagDir/m6-comparison.json"
  if ($LASTEXITCODE -ne 0) {throw 'Performance comparison failed'}
} finally {
  if (!$m6Server.HasExited) { $m6Server.Kill(); $m6Server.WaitForExit() }
}
