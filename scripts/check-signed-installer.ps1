# Checks a SignPath-signed Net Switch installer the way people meet it: the
# installer is our build plus a signature, it installs, every Net Switch
# program it puts on disk and its uninstaller carry the same signature, and
# the uninstaller removes it again. Destructive, so GitHub-hosted runners only
# (.github/workflows/windows-signed-build.yml).
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Installer,
  [Parameter(Mandatory)] [string] $Unsigned,
  [switch] $TestCertificate
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
  throw 'This check installs and removes Net Switch, so it runs only on disposable GitHub-hosted Windows runners.'
}
. (Join-Path $PSScriptRoot 'build-common.ps1')

$Installer = [IO.Path]::GetFullPath($Installer)
$Unsigned = [IO.Path]::GetFullPath($Unsigned)
foreach ($file in @($Installer, $Unsigned)) { Assert-NoLink $file }

Assert-SignedCopy $Installer $Unsigned
$signer = Get-AcceptedSigner $Installer -TestCertificate:$TestCertificate

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$logs = Join-Path $repoRoot 'dist/signed-installer-logs'
New-Item -ItemType Directory -Force -Path $logs | Out-Null
$appDir = Join-Path $env:ProgramFiles 'Net Switch'
if (Test-Path -LiteralPath $appDir) { throw "Net Switch is already installed at $appDir." }

function Invoke-Quietly([string] $Program, [string] $Log) {
  $logPath = Join-Path $logs $Log
  $run = Start-Process -FilePath $Program -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "`"/LOG=$logPath`"") -Wait -PassThru
  if ($run.ExitCode -ne 0) {
    $tail = if (Test-Path -LiteralPath $logPath) { (Get-Content -LiteralPath $logPath -Tail 40) -join "`n" } else { '<no log>' }
    throw "$([IO.Path]::GetFileName($Program)) exited $($run.ExitCode). Log tail:`n$tail"
  }
}

Invoke-Quietly $Installer 'install.log'
Write-Host "Installed under ${appDir}: $(@(Get-ChildItem -LiteralPath $appDir -Force | ForEach-Object Name) -join ', ')"

# Ours: the five programs and the uninstaller. Wintun and WebView2Loader.dll
# keep their makers' signatures and are not checked here.
$ours = @('netswitch.exe', 'netswitch-engine.exe', 'netswitch-worker.exe', 'netswitchctl.exe', 'netswitch-desktop.exe')
$installed = @(Get-SafeFiles $appDir | Where-Object { $_.Name -in $ours })
$missing = @($ours | Where-Object { $_ -notin @($installed | ForEach-Object Name) })
if ($missing.Count) { throw "The install has no $($missing -join ', ') under $appDir." }
$uninstaller = Join-Path $appDir 'unins000.exe'
if (-not (Test-Path -LiteralPath $uninstaller -PathType Leaf)) { throw "The install has no uninstaller at $uninstaller." }
foreach ($file in @($installed | ForEach-Object FullName) + $uninstaller) {
  $fileSigner = Get-AcceptedSigner $file -TestCertificate:$TestCertificate
  if ($fileSigner.Thumbprint -ne $signer.Thumbprint) { throw "$file is signed by $($fileSigner.Subject), not the installer's signer." }
}

Invoke-Quietly $uninstaller 'uninstall.log'
$deadline = [DateTime]::UtcNow.AddSeconds(60)
while (Test-Path -LiteralPath $appDir) {
  if ([DateTime]::UtcNow -gt $deadline) {
    $left = @(Get-ChildItem -LiteralPath $appDir -Recurse -Force | ForEach-Object { '{0} ({1})' -f $_.FullName.Substring($appDir.Length), $(if ($_.PSIsContainer) { 'folder' } else { "$($_.Length) bytes" }) })
    throw "The uninstaller left $appDir behind, holding: $(if ($left.Count) { $left -join '; ' } else { 'nothing' })"
  }
  Start-Sleep -Seconds 1
}
Write-Host "Installed, checked $($installed.Count + 1) signed files, and uninstalled: $([IO.Path]::GetFileName($Installer))"
