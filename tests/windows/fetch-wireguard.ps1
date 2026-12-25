# CI only: puts the pinned installer of WireGuard for Windows into a folder and
# returns its path.
param([Parameter(Mandatory=$true)] [string] $Directory)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
  throw 'WireGuard download is restricted to disposable GitHub-hosted runners.'
}
. "$PSScriptRoot/../../scripts/build-common.ps1"
$directoryPath = [IO.Path]::GetFullPath($Directory)
[IO.Directory]::CreateDirectory($directoryPath) | Out-Null
$pin = if ((Get-NativeArchitecture) -eq 'x64') {
  [pscustomobject]@{
    url = 'https://download.wireguard.com/windows-client/wireguard-amd64-1.1.1.msi'
    sha256 = '7bfed60ad61b785c914b38b61555a975488e1d3ec472dbfb2fcdf498fca75242'
  }
} else {
  [pscustomobject]@{
    url = 'https://download.wireguard.com/windows-client/wireguard-arm64-1.1.1.msi'
    sha256 = '8336335c738d4aff040fa9d11b752da65a80b6f41d3262d6ba5e82f97ebd1bd4'
  }
}
Get-Artifact $pin $directoryPath
