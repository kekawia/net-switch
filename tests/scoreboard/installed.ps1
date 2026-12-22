# Speed scoreboard: dot-sourced by scripts/test-windows-installer.ps1
# -Qualification scoreboard on a disposable hosted runner, after both TestISP
# gateways are up. Measures, on one runner and in one job:
#   floor     the same traffic with no Net Switch installed;
#   base      the tree in $env:SCOREBOARD_BASE_DIR (normally main);
#   candidate this checkout.
# $env:SCOREBOARD_ORDER picks which product goes first (base-first or
# candidate-first); a second job runs the other order. Every result lands in
# dist/installer-logs-<arch>/scoreboard/.
$m6Root=Join-Path $repoRoot 'tests/m6'
$m6Driver=Join-Path $m6Root 'traffic.mjs'
$m6Profile=Join-Path $m6Root 'accounting/cpu.wprp'
$m6Reader=Join-Path $repoRoot 'dist/m6-reader/M6Cpu.exe'
$m6Node=(Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
$sbDriver=Join-Path $repoRoot 'tests/scoreboard/traffic.mjs'
$sbOut=Join-Path $diagDir 'scoreboard'
$null=New-Item -ItemType Directory -Force -Path $sbOut
$sbParts=if ($env:SCOREBOARD_PARTS) { $env:SCOREBOARD_PARTS -split ',' } else { @('data','idle','upload','game','gap','failover','outage','wake','tray','restore') }
$baseDir=[IO.Path]::GetFullPath($env:SCOREBOARD_BASE_DIR)
if (!(Test-Path -LiteralPath (Join-Path $baseDir 'scripts/build-windows-installer.ps1'))) { throw "No base tree at $baseDir" }

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SbNative {
  [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr process);
  [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr process);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string name);
  [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);
  public static IntPtr Find(string cls) { return FindWindowW(cls, null); }
  // Milliseconds from posting one tray select to the panel being visible, or -1.
  public static double Toggle(IntPtr tray, bool wantVisible, int timeoutMs) {
    var watch = System.Diagnostics.Stopwatch.StartNew();
    PostMessageW(tray, 0x8001, (IntPtr)(100 | (100 << 16)), (IntPtr)(0x0400 | (0x4E53 << 16)));
    while (watch.ElapsedMilliseconds < timeoutMs) {
      IntPtr panel = FindWindowW("NetSwitchFlyoutWindow", null);
      if ((panel != IntPtr.Zero && IsWindowVisible(panel)) == wantVisible) return watch.Elapsed.TotalMilliseconds;
      System.Threading.Thread.SpinWait(2000);
    }
    return -1;
  }
}
'@

function Now-Ms { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
function Write-Sb([string]$name, $value) {
  $value | ConvertTo-Json -Depth 10 | Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $sbOut $name)
}
function Start-SbNode([string[]]$arguments, [string]$exe=$m6Node) {
  $info=[Diagnostics.ProcessStartInfo]::new($exe)
  $info.UseShellExecute=$false
  $info.CreateNoWindow=$true
  $info.RedirectStandardError=$true
  $info.Environment['M6_TCP_READER']=$m6Reader
  $info.Environment['M6_TCP_UPLINK']=[string]$uplink.address
  foreach ($a in @('--max-old-space-size=2048') + $arguments) { $info.ArgumentList.Add($a) }
  $proc=[Diagnostics.Process]::Start($info)
  return [pscustomobject]@{Process=$proc;Errors=$proc.StandardError.ReadToEndAsync()}
}
function Wait-SbNode($client, [int]$seconds, [string]$what) {
  if (!$client.Process.WaitForExit($seconds*1000)) { $client.Process.Kill(); throw "$what did not finish in $seconds s" }
  $client.Process.WaitForExit()
  if ($client.Process.ExitCode -ne 0) { throw "$what failed: $($client.Errors.Result)" }
}
function Get-IspCount($isp, [string]$target) {
  $stats=Invoke-RestMethod -Uri "$($isp.control)/stats" -Headers $ispHeaders -TimeoutSec 5
  $record=$stats.destinations.PSObject.Properties[$target]
  if ($null -eq $record) { return [long]0 }; return [long]$record.Value
}
function Set-IspMode($isp, [string]$mode) {
  Invoke-RestMethod -Method POST -Uri "$($isp.control)/mode" -Headers $ispHeaders -ContentType 'application/json' -Body (@{mode=$mode}|ConvertTo-Json -Compress) -TimeoutSec 5 | Out-Null
}

# Responders: the m6 one (data path), a second m6 one only for probes so their
# TIME_WAIT rows never delay the data path's settle, and the game/bulk one.
function Start-Responder([string]$script, [string]$file) {
  $p=Start-Process -FilePath $m6Node -ArgumentList @('--max-old-space-size=2048',"`"$script`"",'serve',$uplink.address,"`"$file`"") -PassThru -WindowStyle Hidden
  $text=Wait-Until "responder $file" 20 {
    if ($p.HasExited) { throw "responder $script exited during setup" }
    if (Test-Path -LiteralPath $file) { $t=Get-Content -Raw -LiteralPath $file; if ($t) { return $t } }
    return $null
  }
  return [pscustomobject]@{Process=$p;Text=$text}
}
$m6Responder=Start-Responder $m6Driver (Join-Path $tempRoot 'm6-port')
$probeResponder=Start-Responder $m6Driver (Join-Path $tempRoot 'probe-port')
$gameResponder=Start-Responder $sbDriver (Join-Path $tempRoot 'game-ports')
$m6Port=[int]$m6Responder.Text
$probePort=[int]$probeResponder.Text
$gamePorts=$gameResponder.Text | ConvertFrom-Json
$m6Target="198.19.128.2:$m6Port"
$probeTarget="198.19.128.2:$probePort"
$targetPorts=@{ports=@($echoPort,$m6Port,$probePort,[int]$gamePorts.udp,[int]$gamePorts.tcp)}|ConvertTo-Json -Compress
foreach ($isp in @($primaryIsp,$secondaryIsp)) {
  Invoke-RestMethod -Method POST -Uri "$($isp.control)/targets" -Headers $ispHeaders -ContentType 'application/json' -Body $targetPorts -TimeoutSec 5 | Out-Null
}
. (Join-Path $m6Root 'measure.ps1')

# A copy of node.exe under its own name, pinned to the second line, carries the
# download in "game while a download runs on the other line".
$bulkDir=Join-Path $tempRoot 'bulkapp'
$null=New-Item -ItemType Directory -Force -Path $bulkDir
$bulkExe=Join-Path $bulkDir 'node-bulk.exe'
Copy-Item -LiteralPath $m6Node -Destination $bulkExe

# Builds. The first product gets 0.99.50/51, the second 0.99.60/61, so every
# install is an upgrade; x.51 and x.61 measure each product updating itself.
$order=if ($env:SCOREBOARD_ORDER -eq 'candidate-first') { @('candidate','base') } else { @('base','candidate') }
$trees=@{base=$baseDir;candidate=$repoRoot}
$builds=@{}
$versionBase=@{0=50;1=60}
for ($i=0; $i -lt 2; $i++) {
  $name=$order[$i]
  foreach ($step in 0,1) {
    $version="0.99.$($versionBase[$i]+$step)"
    $setup=Join-Path $trees[$name] "dist/NetSwitch-Setup-$version-$Arch.exe"
    # test-windows-installer.ps1 already built this checkout's first installer.
    if (!(Test-Path -LiteralPath $setup)) {
      & (Join-Path $trees[$name] 'scripts/build-windows-installer.ps1') -Arch $Arch -Version $version
    }
    if (!(Test-Path -LiteralPath $setup)) { throw "Building $name $version failed" }
    $builds["$name-$step"]=[pscustomobject]@{Name=$name;Version=$version;Setup=$setup}
  }
}
# A warm-up install takes the 0.3.2 migration. In both A/A jobs of run
# 48548695032 the product installed straight after the migration measured
# 8-25% slower downloads than the second, with the same CPU per GB.
$warmVersion='0.99.40'
$warmSetup=Join-Path $baseDir "dist/NetSwitch-Setup-$warmVersion-$Arch.exe"
& (Join-Path $baseDir 'scripts/build-windows-installer.ps1') -Arch $Arch -Version $warmVersion
if (!(Test-Path -LiteralPath $warmSetup)) { throw "Building the warm-up $warmVersion failed" }
$identity=@{order=$env:SCOREBOARD_ORDER;runner=$env:COMPUTERNAME;arch=$Arch;candidateCommit=$env:GITHUB_SHA;baseCommit=(& git -C $baseDir rev-parse HEAD);cores=[Environment]::ProcessorCount}
Write-Sb 'identity.json' $identity

# CPU accounting needs the exited-child calibration first (tests/m6/installed.ps1).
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

function Measure-Game([string]$label, [string]$bind='', [string]$bulkBind='') {
  $result=@{}
  $idle=Join-Path $sbOut "$label-game-idle.json"
  # Node's timers tick at about 64 per second on Windows, a common game tick.
  Wait-SbNode (Start-SbNode @($sbDriver,'game','198.19.128.2',"$($gamePorts.udp)",'40',$idle,$bind)) 80 'idle game'
  $result.idle=Get-Content -Raw $idle | ConvertFrom-Json
  # 200 Mbit/s on four streams on the other line, starting before the game.
  $bulkFile=Join-Path $sbOut "$label-bulk.json"
  $bulk=Start-SbNode @($sbDriver,'bulk','198.19.128.2',"$($gamePorts.tcp)",'4','25000000','46',$bulkFile,$bulkBind) $bulkExe
  Start-Sleep -Seconds 3
  $loaded=Join-Path $sbOut "$label-game-loaded.json"
  Wait-SbNode (Start-SbNode @($sbDriver,'game','198.19.128.2',"$($gamePorts.udp)",'40',$loaded,$bind)) 80 'loaded game'
  Wait-SbNode $bulk 80 'paced download'
  $result.loaded=Get-Content -Raw $loaded | ConvertFrom-Json
  $result.download=Get-Content -Raw $bulkFile | ConvertFrom-Json
  return $result
}

function Measure-Upload([string]$label) {
  $file=Join-Path $sbOut "$label-upload.json"
  Wait-SbNode (Start-SbNode @($sbDriver,'upload','198.19.128.2',"$($gamePorts.tcp)",$file)) 300 'upload'
  return @(Get-Content -Raw $file | ConvertFrom-Json)
}

# Net Switch's own CPU over a quiet minute, and the firewall service's (BFE),
# which does the work when Net Switch reads Windows' firewall filters.
function Measure-Idle {
  $bfe=[int](Get-CimInstance Win32_Service -Filter "Name='BFE'").ProcessId
  $members=@(Get-M6ProductProcesses)
  $sample={
    $each=@{}
    foreach ($m in $members) { try { $each[[int]$m.ProcessId]=(Get-Process -Id ([int]$m.ProcessId) -ErrorAction Stop).TotalProcessorTime.TotalSeconds } catch {} }
    [pscustomobject]@{each=$each;bfe=(Get-Process -Id $bfe).TotalProcessorTime.TotalSeconds}
  }
  $before=& $sample
  Start-Sleep -Seconds 60
  $after=& $sample
  $byProcess=@{}
  $product=0.0
  $lines=@{}
  foreach ($p in @(Get-CimInstance Win32_Process -Property ProcessId,CommandLine)) { $lines[[int]$p.ProcessId]=[string]$p.CommandLine }
  foreach ($m in $members) {
    $id=[int]$m.ProcessId
    if (!$before.each.ContainsKey($id) -or !$after.each.ContainsKey($id)) { continue }
    $used=$after.each[$id]-$before.each[$id]
    $product+=$used
    # Name each by its program and first argument: the engine host and its
    # forwarding child are both netswitch-engine.exe.
    $role=if ($lines.ContainsKey($id) -and $lines[$id] -match '\.exe"?\s+(\S+)') { $Matches[1] } else { '' }
    $key="$($m.Name) $role".Trim()
    $byProcess[$key]=[double]$(if ($byProcess.ContainsKey($key)) { $byProcess[$key] } else { 0 }) + $used
  }
  return @{productCpuSecondsPerMinute=$product;bfeCpuSecondsPerMinute=$after.bfe-$before.bfe;processes=$members.Count;byProcess=$byProcess}
}

function Start-Prober([string]$name) {
  $stop=Join-Path $tempRoot "$name.stop"
  $out=Join-Path $sbOut "$name-probe.json"
  Remove-Item -LiteralPath $stop -ErrorAction SilentlyContinue
  $client=Start-SbNode @($sbDriver,'probe','198.19.128.2',"$probePort",$stop,$out)
  return [pscustomobject]@{Client=$client;Stop=$stop;Out=$out}
}
function Stop-Prober($prober) {
  Set-Content -LiteralPath $prober.Stop -Value 'stop'
  Wait-SbNode $prober.Client 30 'prober'
  $r=Get-Content -Raw -LiteralPath $prober.Out | ConvertFrom-Json
  return @($r.attempts | ForEach-Object { [pscustomobject]@{start=$r.origin+$_.start;end=$r.origin+$_.end;ok=[bool]$_.ok} })
}
# Longest stretch without a completed connection, between $from and $to.
function Get-LongestGap($attempts, [double]$from, [double]$to) {
  $ends=@($attempts | Where-Object { $_.ok -and $_.end -ge $from -and $_.end -le $to } | ForEach-Object { $_.end } | Sort-Object)
  $points=@($from) + $ends + @($to)
  $gap=0
  for ($i=1; $i -lt $points.Count; $i++) { $gap=[Math]::Max($gap,$points[$i]-$points[$i-1]) }
  return $gap
}

function Get-Ctl([string]$version) { Join-Path $appDir "app-$version/netswitchctl.exe" }
function Wait-Routing([string]$version, [int]$seconds=60) {
  $ctl=Get-Ctl $version
  Wait-Until "routing on with $version" $seconds {
    $text=& $ctl status
    if ($LASTEXITCODE -ne 0) { return $false }
    $s=$text | ConvertFrom-Json
    return ($s.routing -eq 'on' -and $s.engineInstanceId)
  } | Out-Null
}
function Restart-Desktop([string]$version) {
  Get-Process -Name 'netswitch-desktop' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Process (Join-Path $appDir 'netswitch-desktop.exe') -ArgumentList @('--resume','--background') -WindowStyle Hidden
  $ctl=Get-Ctl $version
  Wait-Until "desktop connected with $version" 45 {
    $text=& $ctl status
    if ($LASTEXITCODE -ne 0) { return $false }
    $s=$text | ConvertFrom-Json
    return ($s.routing -eq 'on' -and $s.desktopPID -gt 0)
  } | Out-Null
}

function Measure-UpdateGap($build) {
  $prober=Start-Prober "$($build.Name)-update"
  Start-Sleep -Seconds 3
  $t0=Now-Ms
  Invoke-SilentInstaller -ExePath $build.Setup -LogName "scoreboard-$($build.Name)-$($build.Version).log" | Out-Null
  Wait-Routing $build.Version
  Start-Sleep -Seconds 4
  $t1=Now-Ms
  $attempts=Stop-Prober $prober
  return @{gapMs=(Get-LongestGap $attempts $t0 $t1);installMs=$t1-$t0;failed=@($attempts | Where-Object { !$_.ok -and $_.start -ge $t0 }).Count}
}

# A line whose internet stops (TestISP drops every packet) until new
# connections run on the other line, then until the line is used again after
# it returns. Three rounds; the probe schedule makes each round differ.
function Measure-Failover([string]$label) {
  $rounds=@()
  for ($round=0; $round -lt 3; $round++) {
    $prober=Start-Prober "$label-failover$round"
    Start-Sleep -Seconds 3
    $before=Get-IspCount $secondaryIsp $probeTarget
    $t0=Now-Ms
    Set-IspMode $primaryIsp 'drop'
    $moved=$null
    while ((Now-Ms) - $t0 -lt 90000) {
      if ((Get-IspCount $secondaryIsp $probeTarget) -gt $before) { $moved=Now-Ms; break }
      Start-Sleep -Milliseconds 100
    }
    Start-Sleep -Seconds 2
    $primaryBefore=Get-IspCount $primaryIsp $probeTarget
    $t1=Now-Ms
    Set-IspMode $primaryIsp 'running'
    $back=$null
    while ((Now-Ms) - $t1 -lt 90000) {
      if ((Get-IspCount $primaryIsp $probeTarget) -gt $primaryBefore) { $back=Now-Ms; break }
      Start-Sleep -Milliseconds 100
    }
    Start-Sleep -Seconds 2
    $attempts=Stop-Prober $prober
    $first=@($attempts | Where-Object { $_.ok -and $_.start -ge $t0 } | Select-Object -First 1)
    $rounds+=@{toOtherLineMs=if ($first.Count) { $first[0].end-$t0 } else { $null };secondarySeenMs=if ($moved) { $moved-$t0 } else { $null };lineBackMs=if ($back) { $back-$t1 } else { $null }}
    if (!$moved -or !$back) { break }
    Start-Sleep -Seconds 5
  }
  return $rounds
}

function Start-Hold([string]$name, [int]$count, [int]$burst) {
  $stop=Join-Path $tempRoot "$name-hold.stop"
  $out=Join-Path $sbOut "$name-hold.json"
  Remove-Item -LiteralPath $stop -ErrorAction SilentlyContinue
  $client=Start-SbNode @($sbDriver,'hold','198.19.128.2',"$($gamePorts.tcp)","$count","$burst",$stop,$out)
  return [pscustomobject]@{Client=$client;Stop=$stop;Out=$out}
}
function Stop-Hold($hold) {
  Set-Content -LiteralPath $hold.Stop -Value 'stop'
  Wait-SbNode $hold.Client 30 'held connections'
  return @(Get-Content -Raw -LiteralPath $hold.Out | ConvertFrom-Json)
}

# A line that is silent for 14.3 seconds and works again, while eight quiet
# connections are open and apps keep opening new ones: how many of the eight
# were closed. The checks that judge the line run out of time just after it
# works again. Then an outage while apps keep handing over uploads: how long
# until new connections run on the other line.
function Measure-Outage([string]$label) {
  $closed=@()
  for ($round=0; $round -lt 4; $round++) {
    $hold=Start-Hold "$label-stall$round" 8 0
    $prober=Start-Prober "$label-stall$round"
    Start-Sleep -Seconds 5
    $t0=Now-Ms
    Set-IspMode $primaryIsp 'drop'
    Start-Sleep -Milliseconds 14300
    Set-IspMode $primaryIsp 'running'
    Start-Sleep -Seconds 25
    Stop-Prober $prober | Out-Null
    $closed+=@(Stop-Hold $hold | Where-Object { $_ -ge $t0 }).Count
    Start-Sleep -Seconds 5
  }
  $moved=@()
  for ($round=0; $round -lt 2; $round++) {
    $hold=Start-Hold "$label-uploading$round" 40 131072
    $prober=Start-Prober "$label-uploading$round"
    Start-Sleep -Seconds 5
    $before=Get-IspCount $secondaryIsp $probeTarget
    $t0=Now-Ms
    Set-IspMode $primaryIsp 'drop'
    $at=$null
    while ((Now-Ms) - $t0 -lt 90000) {
      if ((Get-IspCount $secondaryIsp $probeTarget) -gt $before) { $at=(Now-Ms)-$t0; break }
      Start-Sleep -Milliseconds 100
    }
    $moved+=if ($at) { $at } else { 90000 }
    Set-IspMode $primaryIsp 'running'
    Start-Sleep -Seconds 30
    Stop-Prober $prober | Out-Null
    Stop-Hold $hold | Out-Null
    Start-Sleep -Seconds 5
  }
  return @{closedAfterSilence=$closed;uploadingMs=$moved}
}

# Sleep and wake as the processes see it: both lines lose their addresses,
# every Net Switch process is frozen for 15 seconds, the processes thaw, and
# the network returns two seconds later. Measured until a new connection runs
# on the main line again, from the thaw and from the network's return.
function Set-IspAddress($isp, [string]$address, [bool]$present) {
  if (!$present) {
    Remove-NetIPAddress -InterfaceIndex $isp.index -IPAddress $address -Confirm:$false | Out-Null
    return
  }
  New-NetIPAddress -InterfaceIndex $isp.index -IPAddress $address -PrefixLength 30 -AddressFamily IPv4 | Out-Null
  Wait-Until "address $address preferred" 20 { (Get-NetIPAddress -InterfaceIndex $isp.index -IPAddress $address -AddressFamily IPv4).AddressState -eq 'Preferred' } | Out-Null
  if (!(Get-NetRoute -InterfaceIndex $isp.index -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {
    New-NetRoute -InterfaceIndex $isp.index -DestinationPrefix '0.0.0.0/0' -NextHop '0.0.0.0' -RouteMetric 5500 -PolicyStore ActiveStore | Out-Null
  }
}
function Measure-Wake([string]$label) {
  $prober=Start-Prober "$label-wake"
  Start-Sleep -Seconds 3
  Set-IspAddress $primaryIsp $primaryIsp.address $false
  Set-IspAddress $secondaryIsp $secondaryIsp.address $false
  Start-Sleep -Seconds 4
  [Diagnostics.Process]::EnterDebugMode()
  $frozen=@(Get-M6ProductProcesses | ForEach-Object { try { [Diagnostics.Process]::GetProcessById([int]$_.ProcessId) } catch { $null } } | Where-Object { $_ })
  $frozenAt=Now-Ms
  foreach ($p in $frozen) { [void][SbNative]::NtSuspendProcess($p.Handle) }
  # The network is back before the processes thaw, so what follows is Net
  # Switch's own recovery, not Windows reconnecting (which takes about 7 s
  # here: the addresses wait out duplicate-address detection).
  Set-IspAddress $primaryIsp $primaryIsp.address $true
  Set-IspAddress $secondaryIsp $secondaryIsp.address $true
  Start-Sleep -Milliseconds ([Math]::Max(0, 15000 - ((Now-Ms) - $frozenAt)))
  $before=Get-IspCount $primaryIsp $probeTarget
  foreach ($p in $frozen) { [void][SbNative]::NtResumeProcess($p.Handle) }
  $wake=Now-Ms
  $back=$null
  while ((Now-Ms) - $wake -lt 120000) {
    if ((Get-IspCount $primaryIsp $probeTarget) -gt $before) { $back=Now-Ms; break }
    Start-Sleep -Milliseconds 100
  }
  Start-Sleep -Seconds 2
  $attempts=Stop-Prober $prober
  $first=@($attempts | Where-Object { $_.ok -and $_.start -ge $wake } | Select-Object -First 1)
  return @{frozenProcesses=$frozen.Count;frozenMs=$wake-$frozenAt;wakeToMainLineMs=if ($back) { $back-$wake } else { $null };wakeToAnyLineMs=if ($first.Count) { $first[0].end-$wake } else { $null }}
}

# A tray click as the app receives it (the select notification Explorer posts),
# until the panel is visible; twenty clicks idle and twenty with every core busy.
function Measure-Tray([string]$label) {
  $tray=[SbNative]::Find('NetSwitchTrayWindow')
  if ($tray -eq [IntPtr]::Zero) { return @{error='no tray window'} }
  $result=@{}
  foreach ($load in @('idle','busy')) {
    $burners=@()
    if ($load -eq 'busy') {
      for ($i=0; $i -lt 2*[Environment]::ProcessorCount; $i++) {
        $burners+=Start-Process -FilePath $m6Node -ArgumentList @('-e','for(;;){}') -PassThru -WindowStyle Hidden
      }
      Start-Sleep -Seconds 2
    }
    try {
      $times=@()
      for ($i=0; $i -lt 20; $i++) {
        $shown=[SbNative]::Toggle($tray,$true,3000)
        $times+=$shown
        Start-Sleep -Milliseconds 300
        if ($shown -ge 0) { [void][SbNative]::Toggle($tray,$false,3000) }
        Start-Sleep -Milliseconds 800
      }
    } finally { foreach ($b in $burners) { Stop-Process -Id $b.Id -Force -ErrorAction SilentlyContinue } }
    $result[$load]=$times
  }
  return $result
}

# Something else deletes one of Net Switch's capture routes; the engine must
# put it back. Three rounds, each until the route is back (or 10 s).
function Measure-RouteRestore {
  $times=@()
  for ($round=0; $round -lt 3; $round++) {
    $route=@(Get-NetRoute -InterfaceAlias 'NetSwitch' -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { "$($_.Protocol)" -eq 'NetMgmt' -and $_.DestinationPrefix -notlike '*/32' } | Select-Object -Skip $round -First 1)
    if (!$route.Count) { $times+=-1; continue }
    $prefix=$route[0].DestinationPrefix
    Remove-NetRoute -InterfaceAlias 'NetSwitch' -DestinationPrefix $prefix -PolicyStore ActiveStore -Confirm:$false
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $back=$false
    while ($watch.ElapsedMilliseconds -lt 10000) {
      if (Get-NetRoute -InterfaceAlias 'NetSwitch' -DestinationPrefix $prefix -PolicyStore ActiveStore -ErrorAction SilentlyContinue) { $back=$true; break }
      Start-Sleep -Milliseconds 50
    }
    $times+=$(if ($back) { $watch.Elapsed.TotalMilliseconds } else { -1 })
    Start-Sleep -Seconds 2
  }
  return $times
}

function Measure-Installed($build) {
  $result=@{name=$build.Name;version=$build.Version}
  # A quiet minute before any load, then (idle) a minute right after the
  # 2,400-connection test, while those connections' TIME_WAITs run out.
  if ('idle' -in $sbParts) { $result.idleQuiet=Measure-Idle }
  if ('data' -in $sbParts) {
    Measure-M6Product $build.Name $build.Version $build.Setup | Out-Host
    $result.dataReport="m6-$($build.Name)/report.json"
    # The engine's own counters (lookup times, drops, queue peaks) after the load.
    & (Get-Ctl $build.Version) diagnostics -out (Join-Path $sbOut "$($build.Name)-diagnostics.json") | Out-Host
  }
  if ('idle' -in $sbParts) { $result.idle=Measure-Idle }
  if ('upload' -in $sbParts) { $result.upload=Measure-Upload $build.Name }
  if ('game' -in $sbParts) { $result.game=Measure-Game $build.Name }
  if ('tray' -in $sbParts) { $result.tray=Measure-Tray $build.Name }
  if ('restore' -in $sbParts) { $result.restore=Measure-RouteRestore }
  if ('failover' -in $sbParts) { $result.failover=Measure-Failover $build.Name }
  if ('outage' -in $sbParts) {
    $result.outage=Measure-Outage $build.Name
    & (Get-Ctl $build.Version) diagnostics -out (Join-Path $sbOut "$($build.Name)-outage-diagnostics.txt") | Out-Host
  }
  if ('wake' -in $sbParts) {
    $result.wake=Measure-Wake $build.Name
    Wait-Routing $build.Version 120
  }
  return $result
}

try {
  # Floor: no Net Switch. A host route sends the benchmark address over the
  # main TestISP, as Net Switch's main line would; the download binds the
  # second TestISP's address.
  Reset-CleanSlate
  $floor=@{}
  New-NetRoute -InterfaceIndex $primaryIsp.index -DestinationPrefix '198.19.128.2/32' -NextHop '0.0.0.0' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
  try {
    if ('data' -in $sbParts) {
      $floorTraffic=Join-Path $sbOut 'floor-traffic.json'
      Wait-SbNode (Start-SbNode @($m6Driver,'measure','198.19.128.2',"$m6Port",$floorTraffic)) 600 'floor data path'
      $floor.dataTraffic='scoreboard/floor-traffic.json'
    }
    if ('upload' -in $sbParts) { $floor.upload=Measure-Upload 'floor' }
    if ('game' -in $sbParts) { $floor.game=Measure-Game 'floor' '' $secondaryIsp.address }
  } finally {
    Remove-NetRoute -InterfaceIndex $primaryIsp.index -DestinationPrefix '198.19.128.2/32' -Confirm:$false
  }
  Write-Sb 'floor.json' $floor

  # Same start as the m6 comparison: 0.3.2 with both lines, then a real
  # migration to the first product. The download app is pinned to line two.
  Invoke-SilentInstaller -ExePath $setup032 -LogName 'scoreboard-0.3.2.log' | Out-Null
  $null=New-Item -Force -ItemType Directory -Path $userData
  $settings=@{lines=@(@{id='aa01';alias=$primaryIsp.alias;guid=$primaryIsp.guid;label='Main';kind='wired';metered=$false;weight=1},@{id='bb02';alias=$secondaryIsp.alias;guid=$secondaryIsp.guid;label='Second';kind='wired';metered=$false;weight=1});appLines=@{$bulkExe='bb02'};combine=$false;checkForUpdates=$false}
  [IO.File]::WriteAllText((Join-Path $userData 'settings.json'),($settings|ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
  $oldSession=Start-LegacyInstalledServer
  Invoke-LegacyApi -Port $oldSession.port -Token $oldSession.token -Method POST -Path '/api/routing' -Body @{on=$true} | Out-Null
  Wait-Until 'released product routing' 40 { (Invoke-LegacyApi -Port $oldSession.port -Token $oldSession.token -Method GET -Path '/api/state').routing.status -eq 'on' } | Out-Null
  Invoke-SilentInstaller -ExePath $warmSetup -LogName "scoreboard-warm-$warmVersion.log" | Out-Null
  Wait-Routing $warmVersion
  Restart-Desktop $warmVersion
  Assert-RoutedEcho 'scoreboard warm-up'

  $products=@{}
  for ($i=0; $i -lt 2; $i++) {
    $name=$order[$i]
    $first=$builds["$name-0"]; $second=$builds["$name-1"]
    Invoke-SilentInstaller -ExePath $first.Setup -LogName "scoreboard-$name-$($first.Version).log" | Out-Null
    Wait-Routing $first.Version
    Restart-Desktop $first.Version
    $gap=if ('gap' -in $sbParts) { Measure-UpdateGap $second } else { $null }
    if (!$gap) { Invoke-SilentInstaller -ExePath $second.Setup -LogName "scoreboard-$name-$($second.Version).log" | Out-Null; Wait-Routing $second.Version }
    Restart-Desktop $second.Version
    Assert-RoutedEcho "scoreboard $name"
    # A function returns everything its commands print; the result is last.
    $measured=@(Measure-Installed $second)[-1]
    $measured.update=$gap
    $products[$name]=$measured
    Write-Sb "$name.json" $measured
  }
  & $m6Node --max-old-space-size=2048 (Join-Path $repoRoot 'tests/scoreboard/scoreboard.mjs') report $diagDir
  if ($LASTEXITCODE -ne 0) { throw 'Scoreboard report failed' }
} finally {
  foreach ($r in @($m6Responder,$probeResponder,$gameResponder)) { if ($r -and !$r.Process.HasExited) { $r.Process.Kill(); $r.Process.WaitForExit() } }
}
