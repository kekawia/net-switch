# Builds the allowlisted Net Switch 1.0 Windows staging directory and compiles
# dist\NetSwitch-Setup-<version>-<arch>.exe with the pinned Go toolchain,
# pinned Wintun DLL, and pinned Inno Setup 7 compiler.
#
# Signed releases (.github/workflows/windows-signed-build.yml) run it twice:
# -ForSigning <dir> puts the files SignPath signs into <dir> (the five
# programs and Inno's uninstaller, which a first compile writes out) and
# stops; -SignedFrom <dir> takes them back signed, checks each is exactly
# this build plus a signature, and compiles the installer around them.
[CmdletBinding()]
param(
  [ValidateSet('x64', 'arm64')] [string] $Arch = 'x64',
  [string] $Version = '',
  [switch] $SkipInstaller,
  [switch] $AllowLocalCompilerInstall,
  [switch] $UpdateTestFixture,
  [string] $ForSigning = '',
  [string] $SignedFrom = '',
  [switch] $TestCertificate
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest
if ($UpdateTestFixture -and ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REF -like 'refs/tags/*')) {
  throw 'Update fault installers are only for disposable hosted CI and can never be tag artifacts.'
}
if (($ForSigning -or $SignedFrom) -and ($SkipInstaller -or $UpdateTestFixture -or ($ForSigning -and $SignedFrom))) {
  throw '-ForSigning and -SignedFrom are the two halves of a signed release build: one at a time, without -SkipInstaller or -UpdateTestFixture.'
}
if ($TestCertificate -and -not $SignedFrom) { throw '-TestCertificate only applies to -SignedFrom.' }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem
. (Join-Path $PSScriptRoot 'build-common.ps1')

$hostArch = Get-NativeArchitecture
$goArch = if ($Arch -eq 'arm64') { 'arm64' } else { 'amd64' }

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$dist = Join-Path $repoRoot 'dist'
$cache = Get-BuildCache $dist
$pins = Get-Content -LiteralPath (Join-Path $repoRoot 'packaging/versions.json') -Raw | ConvertFrom-Json

if (-not $Version) {
  $pkg = Get-Content -LiteralPath (Join-Path $repoRoot 'package.json') -Raw | ConvertFrom-Json
  if (-not $pkg.PSObject.Properties['version']) {
    throw 'package.json has no version property and -Version was not supplied.'
  }
  $Version = [string]$pkg.version
}
# Match updates.CanonicalVersion: netswitchctl install and signed updates take
# only three plain numbers, so an installer built with a suffix like 1.0.0-dev
# would build fine and then refuse to install.
if ($Version -notmatch '^(0|[1-9]\d{0,9})\.(0|[1-9]\d{0,9})\.(0|[1-9]\d{0,9})$') {
  throw "Invalid release version '$Version' (expected three plain numbers, e.g. 1.0.0; the installer accepts nothing else)."
}

$stage = Join-Path $dist "stage-$Version-$Arch"
if ([IO.Path]::GetFullPath($stage) -ne [IO.Path]::Combine($repoRoot, 'dist', "stage-$Version-$Arch")) {
  throw "Unsafe staging directory: $stage"
}

foreach ($requiredPath in @(
  (Join-Path $repoRoot 'LICENSE'),
  (Join-Path $repoRoot 'THIRD_PARTY_NOTICES.md'),
  (Join-Path $repoRoot 'assets/net-switch.ico'),
  (Join-Path $repoRoot 'docs/user-guide.md'),
  (Join-Path $repoRoot 'licenses/lucide-ISC.txt'),
  (Join-Path $repoRoot 'packaging/NetSwitch.iss'),
  (Join-Path $repoRoot 'third_party/gvisor/LICENSE'),
  (Join-Path $repoRoot 'third_party/gvisor/AUTHORS'),
  (Join-Path $repoRoot 'vendor/github.com/google/btree/LICENSE')
)) {
  if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
    throw "Missing required packaging input: $requiredPath"
  }
  Assert-NoLink $requiredPath
}

$docsDir = Join-Path $repoRoot 'docs'
$docFiles = @(Get-SafeFiles $docsDir)
if (-not $docFiles.Count) {
  throw 'Required docs/ packaging directory is empty.'
}

foreach ($directory in @($repoRoot, $dist, $cache)) {
  if (Test-Path -LiteralPath $directory) { Assert-NoLink $directory }
  else { New-Item -ItemType Directory -Path $directory | Out-Null }
}

$goPin = $pins.go
if ($goPin.version -notmatch '^\d+\.\d+\.\d+$') { throw "Invalid Go version pin: $($goPin.version)" }
if ($goPin.archiveRoot -ne [IO.Path]::GetFileName($goPin.archiveRoot)) { throw "Invalid Go archive root: $($goPin.archiveRoot)" }

$goZip = Get-Artifact $goPin $cache
$wintunPin = $pins.nativeSources.wintun
$wintunZip = Get-Artifact $wintunPin $cache
$wv2Pin = $pins.nativeSources.webview2
$wv2Nupkg = Get-Artifact $wv2Pin $cache

$toolchain = Join-Path $cache "go-$($goPin.version)"
if (-not (Test-Path -LiteralPath $toolchain)) {
  $partial = "$toolchain.partial"
  if (Test-Path -LiteralPath $partial) {
    $null = @(Get-SafeFiles $partial)
    Remove-Item -LiteralPath $partial -Recurse -Force
  }
  Write-Host "Unpacking Go $($goPin.version)"
  [IO.Compression.ZipFile]::ExtractToDirectory($goZip, $partial)
  Rename-Item -LiteralPath $partial -NewName ([IO.Path]::GetFileName($toolchain))
}
Assert-NoLink $toolchain
$goRoot = Join-Path $toolchain $goPin.archiveRoot
$go = Join-Path $goRoot 'bin\go.exe'
if (-not (Test-Path -LiteralPath $go -PathType Leaf)) {
  throw "The unpacked Go toolchain has no $go. Delete $toolchain and retry."
}

if (Test-Path -LiteralPath $stage) {
  $null = @(Get-SafeFiles $stage)
  Remove-Item -LiteralPath $stage -Recurse -Force
}
New-Item -ItemType Directory -Path $stage | Out-Null

$goHome = Join-Path $cache 'go-home'
$goEnv = [ordered]@{
  GOROOT = $goRoot
  GOTOOLCHAIN = 'local'
  GOWORK = 'off'
  CGO_ENABLED = '0'
  GOOS = 'windows'
  GOARCH = $goArch
  GOAMD64 = 'v1'
  GOEXPERIMENT = $null
  GOFLAGS = '-mod=vendor -p=2'
  GOMAXPROCS = '2'
  GOENV = 'off'
  GOPATH = Join-Path $goHome 'gopath'
  GOMODCACHE = Join-Path $goHome 'modcache'
  GOCACHE = Join-Path $goHome 'buildcache'
  GOTMPDIR = Join-Path $goHome 'tmp'
  APPDATA = Join-Path $goHome 'appdata'
}
foreach ($directory in @($goHome, $goEnv.GOPATH, $goEnv.GOTMPDIR, $goEnv.APPDATA)) {
  if (Test-Path -LiteralPath $directory) { Assert-NoLink $directory }
  else { New-Item -ItemType Directory -Path $directory | Out-Null }
}

$programs = @('netswitch.exe', 'netswitch-engine.exe', 'netswitch-worker.exe', 'netswitchctl.exe', 'netswitch-desktop.exe')

# Deletes versionstamp's objects, from this build or an interrupted earlier one.
function Remove-VersionStamps([string] $Root) {
  foreach ($program in @(Get-ChildItem -LiteralPath (Join-Path $Root 'cmd') -Directory)) {
    foreach ($stamp in @(Get-ChildItem -LiteralPath $program.FullName -Filter 'zz_version_windows_*.syso' -File -Force)) {
      Assert-NoLink $stamp.FullName
      Remove-Item -LiteralPath $stamp.FullName -Force
    }
  }
}

$savedEnv = @{}
foreach ($name in $goEnv.Keys) {
  $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
  [Environment]::SetEnvironmentVariable($name, $goEnv[$name], 'Process')
}
try {
  $reported = & $go version
  if ($LASTEXITCODE -ne 0 -or $reported -ne "go version go$($goPin.version) windows/amd64") {
    throw "Expected Go $($goPin.version), got '$reported'."
  }
  Write-Host $reported

  # Each program's name and version, for Explorer, Task Manager and code
  # signing. The stamp tool runs on this PC, so it's built for the pinned
  # toolchain's own amd64 (ARM64 Windows runs it emulated, like go.exe).
  Remove-VersionStamps $repoRoot
  $stampTool = Join-Path $goHome 'versionstamp.exe'
  [Environment]::SetEnvironmentVariable('GOARCH', 'amd64', 'Process')
  & $go build -C $repoRoot -trimpath -buildvcs=false -o $stampTool ./internal/winres/cmd/versionstamp
  $stampBuild = $LASTEXITCODE
  [Environment]::SetEnvironmentVariable('GOARCH', $goArch, 'Process')
  if ($stampBuild -ne 0) { throw "Building the version stamp tool failed (exit $stampBuild)." }
  $stamps = @(& $stampTool -root $repoRoot -arch $goArch -version $Version)
  if ($LASTEXITCODE -ne 0) { throw "Writing the programs' version stamps failed (exit $LASTEXITCODE)." }
  Write-Host "Version stamps for Net Switch $Version written to $($stamps.Count) program folders"

  $baseLdflags = "-s -w -buildid= -X github.com/kekawia/net-switch/internal/buildinfo.Version=v$Version"
  $guiLdflags = "-s -w -buildid= -H=windowsgui -X github.com/kekawia/net-switch/internal/buildinfo.Version=v$Version"
  $buildTags = @()
  if ($UpdateTestFixture) { $buildTags = @('-tags=lifecycle_test') }

  & $go build -C $repoRoot @buildTags -trimpath -buildvcs=false -ldflags $baseLdflags -o (Join-Path $stage 'netswitch.exe') ./cmd/netswitch
  if ($LASTEXITCODE -ne 0) { throw "Building netswitch.exe failed (exit $LASTEXITCODE)." }

  & $go build -C $repoRoot @buildTags -trimpath -buildvcs=false -ldflags $baseLdflags -o (Join-Path $stage 'netswitch-engine.exe') ./cmd/netswitch-engine
  if ($LASTEXITCODE -ne 0) { throw "Building netswitch-engine.exe failed (exit $LASTEXITCODE)." }

  & $go build -C $repoRoot @buildTags -trimpath -buildvcs=false -ldflags $baseLdflags -o (Join-Path $stage 'netswitch-worker.exe') ./cmd/netswitch-worker
  if ($LASTEXITCODE -ne 0) { throw "Building netswitch-worker.exe failed (exit $LASTEXITCODE)." }

  & $go build -C $repoRoot @buildTags -trimpath -buildvcs=false -ldflags $baseLdflags -o (Join-Path $stage 'netswitchctl.exe') ./cmd/netswitchctl
  if ($LASTEXITCODE -ne 0) { throw "Building netswitchctl.exe failed (exit $LASTEXITCODE)." }

  & $go build -C $repoRoot @buildTags -trimpath -buildvcs=false -ldflags $guiLdflags -o (Join-Path $stage 'netswitch-desktop.exe') ./cmd/netswitch-desktop
  if ($LASTEXITCODE -ne 0) { throw "Building netswitch-desktop.exe failed (exit $LASTEXITCODE)." }
  foreach ($file in $programs) {
    $metadata = & $go version -m (Join-Path $stage $file)
    if ($LASTEXITCODE -ne 0) { throw "Cannot inspect $file build metadata." }
    $hasFaults = ($metadata -join "`n") -match 'lifecycle_test'
    if ($hasFaults -ne [bool]$UpdateTestFixture) { throw "Unexpected update fault instrumentation in $file." }
  }
} finally {
  Remove-VersionStamps $repoRoot
  foreach ($name in $savedEnv.Keys) {
    [Environment]::SetEnvironmentVariable($name, $savedEnv[$name], 'Process')
  }
}

$expectedWintunSha = if ($Arch -eq 'arm64') { $wintunPin.embeddedArm64Sha256 } else { $wintunPin.embeddedAmd64Sha256 }
Copy-ArchiveFile $wintunZip "wintun/bin/$goArch/wintun.dll" (Join-Path $stage 'wintun.dll')
Assert-Hash (Join-Path $stage 'wintun.dll') $expectedWintunSha
$wv2FilePin = $wv2Pin.files.$Arch
Copy-ArchiveFile $wv2Nupkg $wv2FilePin.entry (Join-Path $stage 'WebView2Loader.dll')
Assert-Hash (Join-Path $stage 'WebView2Loader.dll') $wv2FilePin.sha256

New-Item -ItemType Directory -Path (Join-Path $stage 'assets') -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $stage 'licenses') -Force | Out-Null

Copy-Item -LiteralPath (Join-Path $repoRoot 'LICENSE') -Destination (Join-Path $stage 'LICENSE')
Copy-Item -LiteralPath (Join-Path $repoRoot 'THIRD_PARTY_NOTICES.md') -Destination (Join-Path $stage 'THIRD_PARTY_NOTICES.md')
Copy-Item -LiteralPath (Join-Path $repoRoot 'assets/net-switch.ico') -Destination (Join-Path $stage 'assets/net-switch.ico')
Copy-Item -LiteralPath (Join-Path $repoRoot 'licenses/lucide-ISC.txt') -Destination (Join-Path $stage 'licenses/lucide-ISC.txt')
Copy-Item -LiteralPath (Join-Path $repoRoot 'third_party/gvisor/LICENSE') -Destination (Join-Path $stage 'licenses/gvisor-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $repoRoot 'third_party/gvisor/AUTHORS') -Destination (Join-Path $stage 'licenses/gvisor-AUTHORS.txt')
Copy-Item -LiteralPath (Join-Path $repoRoot 'vendor/github.com/google/btree/LICENSE') -Destination (Join-Path $stage 'licenses/btree-LICENSE.txt')

foreach ($docFile in $docFiles) {
  $relDoc = $docFile.FullName.Substring($docsDir.Length + 1)
  $dstDoc = Join-Path (Join-Path $stage 'docs') $relDoc
  New-Item -ItemType Directory -Path (Split-Path $dstDoc -Parent) -Force | Out-Null
  Copy-Item -LiteralPath $docFile.FullName -Destination $dstDoc
}

Copy-ArchiveFile $wintunZip $pins.licenses.wintun.archiveEntry (Join-Path $stage 'licenses/wintun-LICENSE.txt')
Assert-Hash (Join-Path $stage 'licenses/wintun-LICENSE.txt') $pins.licenses.wintun.sha256
Copy-ArchiveFile $wv2Nupkg $pins.licenses.webview2.archiveEntry (Join-Path $stage 'licenses/webview2-LICENSE.txt')
Assert-Hash (Join-Path $stage 'licenses/webview2-LICENSE.txt') $pins.licenses.webview2.sha256

Copy-ArchiveFile $goZip $pins.licenses.go.archiveEntry (Join-Path $stage 'licenses/go-LICENSE.txt')
Assert-Hash (Join-Path $stage 'licenses/go-LICENSE.txt') $pins.licenses.go.sha256

foreach ($binary in @(Get-SafeFiles $stage | Where-Object { $_.Extension -in @('.exe', '.dll') })) {
  Assert-PeArchitecture $binary.FullName $Arch
}
Assert-PeWindowless (Join-Path $stage 'netswitch-desktop.exe')

# Windows reads these the way Explorer and Task Manager do, for either
# architecture. SignPath refuses to sign a program without them.
foreach ($file in $programs) {
  $info = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $stage $file))
  $numbers = '{0}.{1}.{2}.{3}' -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart
  if ($info.ProductName -ne 'Net Switch' -or $info.ProductVersion -ne $Version -or $info.FileVersion -ne $Version -or
      $numbers -ne "$Version.0" -or $info.OriginalFilename -ne $file -or -not $info.FileDescription) {
    throw "$file lacks its version stamp: product '$($info.ProductName)', version '$($info.ProductVersion)', file version '$($info.FileVersion)' ($numbers), file '$($info.OriginalFilename)', description '$($info.FileDescription)'."
  }
  Write-Host "Verified version stamp: $file is '$($info.FileDescription)' $($info.ProductVersion)"
}

# Swap in SignPath's signed programs once each proves to be the program just
# built from this source plus a signature, all from one signer. The stage
# hashes below are then taken over the signed files the installer ships.
$signer = $null
if ($SignedFrom) {
  $SignedFrom = [IO.Path]::GetFullPath($SignedFrom)
  Assert-NoLink $SignedFrom
  foreach ($file in $programs) {
    $signedFile = Join-Path $SignedFrom $file
    if (-not (Test-Path -LiteralPath $signedFile -PathType Leaf)) { throw "SignPath returned no $file in $SignedFrom" }
    Assert-NoLink $signedFile
    Assert-SignedCopy $signedFile (Join-Path $stage $file)
    $fileSigner = Get-AcceptedSigner $signedFile -TestCertificate:$TestCertificate
    if ($signer -and $fileSigner.Thumbprint -ne $signer.Thumbprint) { throw "$file has a different signer than the other programs." }
    $signer = $fileSigner
    Copy-Item -LiteralPath $signedFile -Destination (Join-Path $stage $file) -Force
  }
}

if ($Arch -eq $hostArch) {
  $ctlVer = (& (Join-Path $stage 'netswitchctl.exe') version).Trim()
  if ($LASTEXITCODE -ne 0 -or $ctlVer -ne "netswitchctl v$Version") {
    throw "Expected 'netswitchctl v$Version', got '$ctlVer'."
  }
  Write-Host "Verified binary version: $ctlVer"
}

$stageSums = @(Get-SafeFiles $stage | Sort-Object FullName | ForEach-Object {
  $relative = $_.FullName.Substring($stage.Length + 1).Replace('\', '/')
  '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $relative
})
$utf8NoBom = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllLines((Join-Path $stage 'STAGE-SHA256SUMS.txt'), $stageSums, $utf8NoBom)
[IO.File]::WriteAllLines((Join-Path $dist "STAGE-SHA256SUMS-$Version-$Arch.txt"), $stageSums, $utf8NoBom)
[IO.File]::WriteAllLines((Join-Path $dist "STAGE-SHA256SUMS-$Arch.txt"), $stageSums, $utf8NoBom)
Write-Host "Staged Net Switch $Version ($($stageSums.Count) hashed files) at $stage"

if ($SkipInstaller) {
  return
}
if ($env:GITHUB_ACTIONS -ne 'true' -and -not $AllowLocalCompilerInstall) {
  throw 'Compiling the Inno Setup .exe runs the Inno Setup compiler unpacker; pass -SkipInstaller locally or -AllowLocalCompilerInstall if intended.'
}

$innoInstaller = Get-Artifact $pins.innoSetup $cache
$compilerDir = Join-Path $cache "inno-$($pins.innoSetup.version)"
if (Test-Path -LiteralPath $compilerDir) { $null = @(Get-SafeFiles $compilerDir) }
$installArgs = '/CURRENTUSER /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /NOICONS /TASKS="" /DIR="{0}"' -f $compilerDir
$innoProc = Start-Process -FilePath $innoInstaller -ArgumentList $installArgs -WindowStyle Hidden -Wait -PassThru
if ($innoProc.ExitCode -ne 0) {
  throw "Pinned Inno Setup installation failed (exit $($innoProc.ExitCode))."
}
$iscc = Join-Path $compilerDir 'ISCC.exe'
if (-not (Test-Path -LiteralPath $iscc -PathType Leaf)) {
  throw "Inno Setup did not install ISCC.exe at $iscc"
}
$compilerVersion = (& $iscc --version).Trim()
if ($LASTEXITCODE -ne 0 -or $compilerVersion -ne $pins.innoSetup.version) {
  throw "Expected Inno Setup $($pins.innoSetup.version), got '$compilerVersion'."
}

$installer = Join-Path $dist "NetSwitch-Setup-$Version-$Arch.exe"
if (Test-Path -LiteralPath $installer) {
  Assert-NoLink $installer
  Remove-Item -LiteralPath $installer -Force
}
$innoArgs = @('--no-ide-signtools', "/DAppVersion=$Version", "/DAppArch=$Arch", "/DStageDir=$stage", "/DOutputDir=$dist")
if ($UpdateTestFixture) { $innoArgs += '/DUpdateTestFixture=1' }
$innoScript = Join-Path $repoRoot 'packaging/NetSwitch.iss'

# Inno's uninstaller is also Setup's temporary copy of itself. Given a folder
# for it (SignedUninstallerDir in NetSwitch.iss), the compiler writes it there
# as uninst-<Inno version>-<hash>.e32 or .e64 and stops until that file is
# signed, then copies the file's signature into every installer it builds.
$uninstallerDir = Join-Path $dist "uninstaller-$Version-$Arch"
if ($ForSigning -or $SignedFrom) {
  if (Test-Path -LiteralPath $uninstallerDir) {
    $null = @(Get-SafeFiles $uninstallerDir)
    Remove-Item -LiteralPath $uninstallerDir -Recurse -Force
  }
  New-Item -ItemType Directory -Path $uninstallerDir | Out-Null
  $innoArgs += "/DSignedUninstallerDir=$uninstallerDir"
}
# SignPath takes the uninstaller under an .exe name, since it knows PE files
# by extension; the compiler wants its own name back.
$uninstallerPattern = '^uninst-[\w.]+-[0-9a-fA-F]{10}\.e(32|64)$'
$signedUninstallerPattern = '^uninst-[\w.]+-[0-9a-fA-F]{10}\.e(32|64)\.exe$'

if ($ForSigning) {
  Write-Host 'This compile writes the uninstaller for signing and is meant to stop with "signature needed".'
  & $iscc @innoArgs $innoScript
  $compiled = $LASTEXITCODE
  # The stop is expected; don't let its exit code become this script's.
  $global:LASTEXITCODE = 0
  $written = @(Get-SafeFiles $uninstallerDir)
  if ($compiled -eq 0 -or (Test-Path -LiteralPath $installer) -or $written.Count -ne 1 -or $written[0].Name -notmatch $uninstallerPattern) {
    throw "Expected ISCC to stop for the uninstaller's signature after writing one uninst-*.e32/.e64; it exited $compiled and wrote: $(@($written | ForEach-Object Name) -join ', ')"
  }
  # SignPath checks only the uninstaller's product name, so the version is
  # checked here. Show-PeVersionStrings logs exactly what SignPath reads.
  Show-PeVersionStrings $written[0].FullName
  $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($written[0].FullName)
  if ($info.ProductName.TrimEnd() -ne 'Net Switch' -or $info.ProductVersion.TrimEnd() -ne $Version) {
    throw "The uninstaller's version info is '$($info.ProductName.TrimEnd())' $($info.ProductVersion.TrimEnd()); expected Net Switch $Version."
  }
  $ForSigning = [IO.Path]::GetFullPath($ForSigning)
  if (Test-Path -LiteralPath $ForSigning) { throw "-ForSigning must name a new folder: $ForSigning" }
  New-Item -ItemType Directory -Path $ForSigning | Out-Null
  foreach ($file in $programs) { Copy-Item -LiteralPath (Join-Path $stage $file) -Destination (Join-Path $ForSigning $file) }
  Copy-Item -LiteralPath $written[0].FullName -Destination (Join-Path $ForSigning "$($written[0].Name).exe")
  Write-Host "Files for SignPath in ${ForSigning}: $(@(Get-SafeFiles $ForSigning | ForEach-Object Name) -join ', ')"
  return
}

if ($SignedFrom) {
  $signedUninstaller = @(Get-SafeFiles $SignedFrom | Where-Object { $_.Name -match '^uninst-' })
  if ($signedUninstaller.Count -ne 1 -or $signedUninstaller[0].Name -notmatch $signedUninstallerPattern) {
    throw "Expected one signed uninst-*.e32.exe or .e64.exe in $SignedFrom, found: $(@($signedUninstaller | ForEach-Object Name) -join ', ')"
  }
  $uninstallerSigner = Get-AcceptedSigner $signedUninstaller[0].FullName -TestCertificate:$TestCertificate
  if ($uninstallerSigner.Thumbprint -ne $signer.Thumbprint) { throw 'The uninstaller has a different signer than the programs.' }
  # The compiler checks this file is its own uninstaller plus a signature, and
  # stops if it isn't.
  Copy-Item -LiteralPath $signedUninstaller[0].FullName -Destination (Join-Path $uninstallerDir ($signedUninstaller[0].Name -replace '\.exe$', ''))
}

& $iscc @innoArgs $innoScript
if ($LASTEXITCODE -ne 0) {
  throw "ISCC failed (exit $LASTEXITCODE)."
}
if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
  throw "ISCC did not produce $installer"
}
$installerHash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "Built $installer (SHA-256 $installerHash)"
# SignPath checks only the installer's product name (.signpath/installers.xml),
# so the version is checked here. Inno pads both with spaces.
$info = [Diagnostics.FileVersionInfo]::GetVersionInfo($installer)
if ($info.ProductName.TrimEnd() -ne 'Net Switch' -or $info.ProductVersion.TrimEnd() -ne $Version -or $info.FileVersion.TrimEnd() -ne $Version) {
  throw "The installer's version info is product '$($info.ProductName.TrimEnd())' $($info.ProductVersion.TrimEnd()), file version $($info.FileVersion.TrimEnd()); expected Net Switch $Version."
}
if ($SignedFrom) { Show-PeVersionStrings $installer }
