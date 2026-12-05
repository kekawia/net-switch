# Windows PowerShell 5.1. Shared by build-helper.ps1 and test scripts, which
# dot-source it, so they download, cache and check pinned files the same way.
# Downloads are cached, but their hashes are always checked.

function Get-BuildCache([string] $Dist) {
  if ($env:NETSWITCH_CACHE) { return [IO.Path]::GetFullPath($env:NETSWITCH_CACHE) }
  return Join-Path $Dist 'cache'
}

function Get-NativeArchitecture {
  # This system key is shared with emulated processes. Keep the native
  # downloader in agreement with lib/architecture.mjs, even in an x64 shell.
  $native = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE
  switch ($native) {
    'AMD64' { return 'x64' }
    'ARM64' { return 'arm64' }
    default { throw "Unsupported Windows architecture: $native" }
  }
}

function Get-ArchitecturePins($Pins, [string] $Arch) {
  switch ($Arch) {
    'x64' { return $Pins }
    'arm64' {
      if ($Pins.arm64.node.version -ne $Pins.node.version) {
        throw 'ARM64 and x64 runtime versions disagree; review the shared licenses and source pins.'
      }
      return $Pins.arm64
    }
    default { throw "Unsupported build architecture: $Arch" }
  }
}

function Get-HelperBinaryPath([string] $RepoRoot, [string] $Arch) {
  # A cross-build must not replace the helper used to run this checkout.
  if ($Arch -eq (Get-NativeArchitecture)) { return Join-Path $RepoRoot 'helper/bin/netswitch-helper.exe' }
  return Join-Path $RepoRoot "helper/bin/$Arch/netswitch-helper.exe"
}

function Assert-PeArchitecture([string] $Path, [string] $Arch) {
  $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
  try {
    if ($reader.ReadUInt16() -ne 0x5a4d) { throw "Not a PE file: $Path" }
    $reader.BaseStream.Position = 0x3c
    $offset = $reader.ReadUInt32()
    $reader.BaseStream.Position = $offset
    if ($reader.ReadUInt32() -ne 0x4550) { throw "Invalid PE signature: $Path" }
    $machine = $reader.ReadUInt16()
    if ($Arch -eq 'AnyCPU') {
      # Read the CLR header directly: loading two copies of the tray assembly
      # into PowerShell's AppDomain fails even in reflection-only mode.
      $sections = $reader.ReadUInt16()
      $reader.BaseStream.Position = $offset + 20
      $optionalSize = $reader.ReadUInt16()
      $reader.BaseStream.Position = $offset + 24
      if ($reader.ReadUInt16() -ne 0x10b) { throw "AnyCPU tray must use a PE32 header: $Path" }
      $reader.BaseStream.Position = $offset + 24 + 96 + 14 * 8
      $clrRva = $reader.ReadUInt32()
      $flags = $null
      for ($i = 0; $i -lt $sections; $i++) {
        $reader.BaseStream.Position = $offset + 24 + $optionalSize + $i * 40 + 12
        $virtualAddress = $reader.ReadUInt32()
        $rawSize = $reader.ReadUInt32()
        $rawOffset = $reader.ReadUInt32()
        if ($clrRva -ge $virtualAddress -and $clrRva + 20 -le $virtualAddress + $rawSize) {
          $reader.BaseStream.Position = $rawOffset + ($clrRva - $virtualAddress) + 16
          $flags = $reader.ReadUInt32()
          break
        }
      }
      # ILONLY=1, with neither 32BITREQUIRED=2 nor 32BITPREFERRED=0x20000.
      if ($null -eq $flags -or $flags -ne 1) { throw "Tray must be IL-only AnyCPU without Prefer32Bit: $Path (CLR flags $flags)" }
    }
  } finally { $reader.Dispose() }
  $expected = if ($Arch -eq 'arm64') { 0xaa64 } elseif ($Arch -eq 'x64') { 0x8664 } else { 0x14c }
  if ($machine -ne $expected) { throw ('Wrong architecture for {0}: PE 0x{1:x4}, expected {2}' -f $Path, $machine, $Arch) }
  Write-Host ('PE 0x{0:x4} ({1}): {2}' -f $machine, $Arch, $Path)
}

# Whether Windows gives the program a console window: subsystem 2 is a
# windowless (GUI) program, 3 a console program. The startup task runs the
# helper directly, so it must be windowless.
function Assert-PeWindowless([string] $Path) {
  $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
  try {
    if ($reader.ReadUInt16() -ne 0x5a4d) { throw "Not a PE file: $Path" }
    $reader.BaseStream.Position = 0x3c
    $offset = $reader.ReadUInt32()
    $reader.BaseStream.Position = $offset
    if ($reader.ReadUInt32() -ne 0x4550) { throw "Invalid PE signature: $Path" }
    # The subsystem sits at the same place in 32- and 64-bit optional headers.
    $reader.BaseStream.Position = $offset + 24 + 68
    $subsystem = $reader.ReadUInt16()
  } finally { $reader.Dispose() }
  if ($subsystem -ne 2) { throw "Expected a windowless program (subsystem 2), got subsystem ${subsystem}: $Path" }
  Write-Host "Windowless program: $Path"
}

# Where an Authenticode signature lives in a PE file: the optional header's
# CheckSum and the certificate table entry (data directory 4), which signing
# changes, and the table it appends at the end of the file.
function Get-PeSignatureLayout([byte[]] $Bytes, [string] $Path) {
  if ($Bytes.Length -lt 0x40 -or [BitConverter]::ToUInt16($Bytes, 0) -ne 0x5a4d) { throw "Not a PE file: $Path" }
  $pe = [BitConverter]::ToInt32($Bytes, 0x3c)
  if ($pe -lt 0 -or $pe + 24 + 160 -gt $Bytes.Length -or [BitConverter]::ToUInt32($Bytes, $pe) -ne 0x4550) { throw "Invalid PE signature: $Path" }
  $optional = $pe + 24
  $magic = [BitConverter]::ToUInt16($Bytes, $optional)
  if ($magic -eq 0x20b) { $directories = $optional + 112 }
  elseif ($magic -eq 0x10b) { $directories = $optional + 96 }
  else { throw ('Unknown optional header 0x{0:x} in {1}' -f $magic, $Path) }
  $table = $directories + 4 * 8
  return [pscustomobject]@{
    CheckSum = $optional + 64
    Table = $table
    Offset = [long][BitConverter]::ToUInt32($Bytes, $table)
    Size = [long][BitConverter]::ToUInt32($Bytes, $table + 4)
  }
}

# The raw text of a PE file's version strings (ProductName and the like),
# exactly as stored: Inno Setup writes its values over fixed placeholders,
# and SignPath compares them exactly, so trailing characters matter.
function Show-PeVersionStrings([string] $Path) {
  $bytes = [IO.File]::ReadAllBytes($Path)
  # Version resources are 4-byte aligned, so reading the file as UTF-16 from
  # byte 0 lines every key up with a character.
  $text = [Text.Encoding]::Unicode.GetString($bytes)
  foreach ($key in @('ProductName', 'ProductVersion', 'FileVersion', 'CompanyName', 'OriginalFilename', 'OriginalFileName')) {
    $at = $text.IndexOf("$key`0", [StringComparison]::Ordinal)
    if ($at -lt 0) { continue }
    $index = $at * 2
    $count = [BitConverter]::ToUInt16($bytes, $index - 4)
    $value = $index + ($key.Length + 1) * 2
    if ($value % 4) { $value += 4 - $value % 4 }
    $chars = [Text.Encoding]::Unicode.GetString($bytes, $value, [Math]::Min($count * 2, $bytes.Length - $value))
    $shown = ($chars.ToCharArray() | ForEach-Object { if ($_ -eq ' ') { '.' } elseif ([int]$_ -lt 32) { '\x{0:x2}' -f [int]$_ } else { $_ } }) -join ''
    Write-Host "$([IO.Path]::GetFileName($Path)) $key ($count chars): [$shown]"
  }
}

# Proves a signed file is the file we built plus a signature and nothing
# else: the bytes up to the original length match once the two header fields
# signing changes are blanked, and after them come only alignment zeros and
# the certificate table.
function Assert-SignedCopy([string] $Signed, [string] $Unsigned) {
  $signedBytes = [IO.File]::ReadAllBytes($Signed)
  $unsignedBytes = [IO.File]::ReadAllBytes($Unsigned)
  $signedLayout = Get-PeSignatureLayout $signedBytes $Signed
  $unsignedLayout = Get-PeSignatureLayout $unsignedBytes $Unsigned
  if ($unsignedLayout.Size -ne 0) { throw "Expected an unsigned build to compare against: $Unsigned" }
  if ($signedLayout.Size -eq 0) { throw "No signature in $Signed" }
  $length = $unsignedBytes.Length
  if ($signedLayout.Offset -lt $length -or $signedLayout.Offset - $length -ge 8 -or
      $signedLayout.Offset + $signedLayout.Size -ne $signedBytes.Length) {
    throw "$Signed is not $Unsigned with a signature appended (table at $($signedLayout.Offset), $($signedLayout.Size) bytes; build is $length bytes)."
  }
  for ($i = $length; $i -lt $signedLayout.Offset; $i++) {
    if ($signedBytes[$i] -ne 0) { throw "Unexpected bytes before the signature in $Signed" }
  }
  $prefix = [byte[]]::new($length)
  [Array]::Copy($signedBytes, $prefix, $length)
  foreach ($bytes in @($prefix, $unsignedBytes)) {
    [Array]::Clear($bytes, $unsignedLayout.CheckSum, 4)
    [Array]::Clear($bytes, $unsignedLayout.Table, 8)
  }
  $sha = [Security.Cryptography.SHA256]::Create()
  try {
    $same = [BitConverter]::ToString($sha.ComputeHash($prefix)) -eq [BitConverter]::ToString($sha.ComputeHash($unsignedBytes))
  } finally { $sha.Dispose() }
  if (-not $same) { throw "$Signed differs from our build $Unsigned beyond its signature." }
  Write-Host "Signed copy matches our build: $([IO.Path]::GetFileName($Signed))"
}

# The signing certificate of a file SignPath signed, or an error. Windows
# must call the signature Valid and timestamped. SignPath's test certificate
# is self-signed, so with -TestCertificate the one accepted fault is its
# untrusted root; a changed file (HashMismatch) is never accepted.
function Get-AcceptedSigner([string] $Path, [switch] $TestCertificate) {
  $signature = Get-AuthenticodeSignature -LiteralPath $Path
  $signer = $signature.SignerCertificate
  if (-not $signer) { throw "No signature on $Path ($($signature.Status))." }
  if (-not $signature.TimeStamperCertificate) { throw "The signature on $Path has no timestamp." }
  if ($signature.Status -ne 'Valid') {
    if (-not $TestCertificate -or "$($signature.Status)" -ne 'UnknownError') {
      throw "Windows rejects the signature on ${Path}: $($signature.Status), $($signature.StatusMessage)"
    }
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
      $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
      $null = $chain.Build($signer)
      $faults = @($chain.ChainStatus | ForEach-Object { "$($_.Status)" } | Where-Object { $_ -ne 'UntrustedRoot' })
    } finally { $chain.Dispose() }
    if ($faults.Count) { throw "The test signature on $Path has more than an untrusted root: $($faults -join ', ')" }
  } elseif ($TestCertificate) {
    throw "Expected SignPath's test certificate on $Path, but Windows trusts its signer $($signer.Subject)."
  }
  Write-Host "Signed by $($signer.Subject) [$($signer.Thumbprint)]: $([IO.Path]::GetFileName($Path))"
  return $signer
}

function Assert-NoLink([string] $Path) {
  if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw "Refusing a symlink or junction in packaging input/output: $Path"
  }
}

function Get-SafeFiles([string] $Directory) {
  Assert-NoLink $Directory
  foreach ($entry in Get-ChildItem -LiteralPath $Directory -Force) {
    Assert-NoLink $entry.FullName
    if ($entry.PSIsContainer) { Get-SafeFiles $entry.FullName } else { $entry }
  }
}

function Assert-Hash([string] $Path, [string] $Expected) {
  if ($Expected -notmatch '^[0-9a-fA-F]{64}$') { throw "Invalid SHA-256 pin for $Path" }
  $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $Expected) {
    throw "SHA-256 mismatch for $Path`nExpected: $Expected`nActual:   $actual`nThe file was NOT used. Do not update pins to silence this error."
  }
  Write-Host "Verified SHA-256: $([IO.Path]::GetFileName($Path))"
}

# Downloads a pinned file into $Cache once, and checks its hash every time.
function Get-Artifact($Pin, [string] $Cache) {
  $uri = [Uri]$Pin.url
  if ($uri.Scheme -ne 'https') { throw "Artifact URL must use HTTPS: $uri" }
  if ($Pin.sha256 -notmatch '^[0-9a-fA-F]{64}$') { throw "Invalid SHA-256 pin for $uri" }
  $cacheName = [IO.Path]::GetFileName($uri.AbsolutePath)
  if ($Pin.PSObject.Properties['cacheName']) { $cacheName = $Pin.cacheName }
  if (-not $cacheName -or $cacheName -ne [IO.Path]::GetFileName($cacheName)) { throw 'Invalid artifact cache filename.' }
  $target = Join-Path $Cache $cacheName
  if (Test-Path -LiteralPath $target) {
    Assert-NoLink $target
    try {
      Assert-Hash $target $Pin.sha256
      return $target
    } catch {
      Write-Warning "Discarding unusable cached artifact: $($_.Exception.Message)"
      Remove-Item -LiteralPath $target -Force
    }
  }
  $partial = "$target.partial"
  $waits = @(5, 15, 30)
  for ($attempt = 0; ; $attempt++) {
    $failure = $null
    # Neither interrupted transfers nor mismatches may seed the next attempt.
    if (Test-Path -LiteralPath $partial) {
      Assert-NoLink $partial
      Remove-Item -LiteralPath $partial -Force
    }
    Write-Host "Downloading $uri (attempt $($attempt + 1)/$($waits.Count + 1))"
    try {
      Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $partial -TimeoutSec 300 -ErrorAction Stop
      Assert-Hash $partial $Pin.sha256
    } catch {
      $failure = $_.Exception.Message
      if ($attempt -ge $waits.Count) {
        throw "Download failed after $($attempt + 1) attempts: $uri`n$failure"
      }
      Write-Warning "Download rejected ($failure); retrying in $($waits[$attempt]) s"
      Start-Sleep -Seconds $waits[$attempt]
      continue
    } finally {
      # A verified file is promoted below. On failure, remove even the last
      # partial so neither a later run nor actions/cache can reuse it.
      if ($failure -and (Test-Path -LiteralPath $partial)) {
        Assert-NoLink $partial
        Remove-Item -LiteralPath $partial -Force
      }
    }
    Move-Item -LiteralPath $partial -Destination $target
    return $target
  }
}

function Copy-ArchiveFile([string] $Archive, [string] $Entry, [string] $Destination) {
  $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
  try {
    $matches = @($zip.Entries | Where-Object { $_.FullName -ceq $Entry })
    if ($matches.Count -ne 1) { throw "Expected exactly one '$Entry' in $Archive; found $($matches.Count)." }
    New-Item -ItemType Directory -Path (Split-Path $Destination -Parent) -Force | Out-Null
    [IO.Compression.ZipFileExtensions]::ExtractToFile($matches[0], $Destination, $false)
  } finally { $zip.Dispose() }
}
