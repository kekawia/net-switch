# Dot-sourced by test-windows-installer.ps1 as its case 6: which folders and
# drives Net Switch installs in, what it says about the others, and that it can
# always be removed. Windows Server gives a new drive tighter rights than
# Windows 10 and 11 do, so the case sets those rights itself.

Add-Type -Namespace NetSwitchSuite -Name Rights -MemberDefinition @'
[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl, int revision, out IntPtr descriptor, IntPtr size);
[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
static extern bool SetFileSecurity(string path, int what, IntPtr descriptor);
// One folder's own rights, leaving what is in it alone: icacls and Set-Acl
// would go through every file on C:\.
public static void Set(string path, string dacl) {
  IntPtr descriptor;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptor(dacl, 1, out descriptor, IntPtr.Zero) || !SetFileSecurity(path, 4, descriptor))
    throw new System.ComponentModel.Win32Exception();
}
'@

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

$disk = Join-Path $tempRoot 'second-drive.vhdx'
$steps = Join-Path $tempRoot 'second-drive.txt'
[IO.File]::WriteAllLines($steps, @("create vdisk file=`"$disk`" maximum=700 type=expandable", "select vdisk file=`"$disk`"",
  'attach vdisk', 'create partition primary', 'format fs=ntfs quick', 'assign letter=V'))
& diskpart.exe /s $steps | Out-Host
if ($LASTEXITCODE -ne 0) { throw "Case 6: diskpart could not make a second drive (exit $LASTEXITCODE)" }
try {
  [NetSwitchSuite.Rights]::Set('V:\', 'D:(A;OICI;0x1301bf;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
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
  [IO.File]::WriteAllLines($steps, @("select vdisk file=`"$disk`"", 'detach vdisk'))
  & diskpart.exe /s $steps | Out-Null
}

# A tool or a guide opens up the whole C: drive while Net Switch is installed.
# Its services won't run from there any more, and it still has to go.
Invoke-SilentInstaller -ExePath $setup100 -LogName 'case6-before-c-opens.log' | Out-Null
Assert-Installed 'before C: opens'
$drive = $env:SystemDrive + '\'
$asWindowsMadeIt = 'D:' + ((Get-Acl -LiteralPath $drive).Sddl -replace '^.*?D:' -replace 'S:.*$')
[NetSwitchSuite.Rights]::Set($drive, $asWindowsMadeIt + '(A;OICI;FA;;;BU)')
try {
  Assert-Refused $setup101 'case6-c-open.log' @() "Any program on this PC can change the $env:SystemDrive drive itself, so a harmful one could replace Net Switch's files. Windows doesn't come that way, so a tool or a guide probably changed it. How to fix it: https://"
  Invoke-SilentUninstaller -LogName 'case6-c-open-uninstall.log' | Out-Null
  Assert-Gone 'with C: open'
} finally {
  [NetSwitchSuite.Rights]::Set($drive, $asWindowsMadeIt)
}
