# CyberMonitor one-click script for Windows (server + agent). Run as Administrator.
#
#   .\one-click.ps1                                     interactive menu
#   .\one-click.ps1 install-server   [-Listen :25012] [-DataDir DIR] [-Version V] [-Mirror auto|cnb|github]
#   .\one-click.ps1 install-agent    -ServerUrl URL -AgentToken TOKEN [-NodeId ID] [-NetIface IFACE] [-DisableUpdate] [-Version V] [-Mirror auto|cnb|github]
#   .\one-click.ps1 reconnect-agent  -NodeId ID -AgentToken TOKEN [-ServerUrl URL] [-NetIface IFACE] [-DisableUpdate] [-Version V] [-Mirror auto|cnb|github]
#   .\one-click.ps1 upgrade-server   [-Version V] [-Mirror auto|cnb|github]
#   .\one-click.ps1 upgrade-agent    [-Version V] [-Mirror auto|cnb|github]
#   .\one-click.ps1 uninstall-server [-KeepData]
#   .\one-click.ps1 uninstall-agent
#
# Keep this file ASCII-only so Windows PowerShell 5.1 parses the raw download correctly.
param(
  [string]$Command = "",
  [string]$ServerUrl = "",
  [string]$AgentToken = "",
  [string]$NodeId = "",
  [string]$NetIface = "",
  [switch]$DisableUpdate,
  [string]$Listen = "",
  [string]$DataDir = "",
  [switch]$KeepData,
  [string]$Version = "",
  [string]$Mirror = ""
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = "crazy0x70/CyberMonitor"
$rawMirror = if (-not [string]::IsNullOrWhiteSpace($Mirror)) { $Mirror } elseif (-not [string]::IsNullOrWhiteSpace($env:CM_MIRROR)) { $env:CM_MIRROR } else { "auto" }
$EffectiveMirror = $rawMirror.Trim().ToLowerInvariant()
if ($EffectiveMirror -notin @("auto", "cnb", "github")) {
  throw "Invalid -Mirror '$rawMirror': supported values are auto, cnb, github."
}
$ServerInstallDir = Join-Path $env:ProgramData "CyberMonitor"
$AgentInstallDir = Join-Path $env:ProgramData "CyberMonitorAgent"
$LegacyAgentDir = $ServerInstallDir
$ServerService = "CyberMonitorServer"
$AgentService = "CyberMonitorAgent"
$NodeIdFile = Join-Path $AgentInstallDir "node-id"
$TokenFile = Join-Path $AgentInstallDir "agent-token"
$LegacyAgentBin = Join-Path $LegacyAgentDir "cyber-monitor-agent.exe"
$LegacyNodeIdFile = Join-Path $LegacyAgentDir ".cybermonitor-node-id"
$LegacyTokenFile = Join-Path $LegacyAgentDir ".cybermonitor-agent-token"

function Get-InstallDir([string]$Type) {
  if ($Type -eq "agent") { return $AgentInstallDir }
  return $ServerInstallDir
}

function Get-BinaryPath([string]$Type) {
  return Join-Path (Get-InstallDir $Type) ("cyber-monitor-{0}.exe" -f $Type)
}

function Normalize-WinPath([string]$Path) {
  if ([string]::IsNullOrWhiteSpace($Path)) { return "" }
  $trimmed = $Path.Trim()
  # Treat bare drive specifiers like "C:" as drive roots so GetFullPath never resolves them to CWD.
  if ($trimmed -match '^[A-Za-z]:$') { $trimmed = $trimmed + '\' }
  try {
    $full = [IO.Path]::GetFullPath($trimmed)
  } catch {
    return ""
  }
  if ($full -match '^[A-Za-z]:\\$') { return $full }
  return $full.TrimEnd('\', '/')
}

function Test-SameWinPath([string]$A, [string]$B) {
  $na = Normalize-WinPath $A
  $nb = Normalize-WinPath $B
  if (-not $na -or -not $nb) { return $false }
  return [string]::Equals($na, $nb, [StringComparison]::OrdinalIgnoreCase)
}

function Test-WinPathSameOrDescendant([string]$Path, [string]$Base) {
  $np = Normalize-WinPath $Path
  $nb = Normalize-WinPath $Base
  if (-not $np -or -not $nb) { return $false }
  if ([string]::Equals($np, $nb, [StringComparison]::OrdinalIgnoreCase)) { return $true }
  $prefix = $nb.TrimEnd('\') + "\"
  return $np.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

function Test-ProtectedSystemDir([string]$Path) {
  $np = Normalize-WinPath $Path
  if (-not $np) { return $true }
  if ($np -match '^[A-Za-z]:\\?$') { return $true }
  if ($np -match '^\\\\[^\\]+\\[^\\]+\\?$') { return $true }
  $systemDriveRoot = ""
  if (-not [string]::IsNullOrWhiteSpace($env:SystemDrive)) {
    $systemDriveRoot = $env:SystemDrive.TrimEnd('\', '/') + "\"
  }
  $protected = @(
    "C:\",
    "C:\ProgramData",
    "C:\Program Files",
    "C:\Program Files (x86)",
    "C:\Windows",
    "C:\Users",
    $systemDriveRoot,
    $env:SystemRoot,
    $env:ProgramData,
    $env:ProgramFiles,
    ${env:ProgramFiles(x86)},
    $env:USERPROFILE,
    $env:LOCALAPPDATA,
    $env:APPDATA,
    $env:TEMP,
    $env:TMP
  )
  foreach ($entry in $protected) {
    if (-not [string]::IsNullOrWhiteSpace($entry)) {
      if (Test-SameWinPath $np $entry) { return $true }
    }
  }
  return $false
}

function Test-DirHasServerIndicators([string]$Dir) {
  if ([string]::IsNullOrWhiteSpace($Dir) -or -not (Test-Path -LiteralPath $Dir)) { return $false }
  $serverBins = Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "cyber-monitor-server*" }
  if ($serverBins) { return $true }
  foreach ($indicator in @("state.json", "server.conf", "data")) {
    if (Test-Path -LiteralPath (Join-Path $Dir $indicator)) { return $true }
  }
  return $false
}

function Test-SafeAgentDirToRemove([string]$Path) {
  if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
  if ($Path -match '(?:^|[\\/])\.\.(?:$|[\\/])') { return $false }
  if (-not [IO.Path]::IsPathRooted($Path.Trim())) { return $false }
  $full = Normalize-WinPath $Path
  if (-not $full) { return $false }
  if (Test-Path -LiteralPath $full) {
    $item = Get-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
    if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      return $false
    }
  }
  if (Test-ProtectedSystemDir $full) { return $false }
  foreach ($shared in @("C:\ProgramData\CyberMonitor", $ServerInstallDir, $LegacyAgentDir)) {
    if (-not [string]::IsNullOrWhiteSpace($shared)) {
      if ((Test-WinPathSameOrDescendant $full $shared) -or (Test-WinPathSameOrDescendant $shared $full)) {
        return $false
      }
    }
  }
  if (Test-DirHasServerIndicators $full) { return $false }
  return $true
}

function Test-KnownAgentStateLeaf([string]$Path) {
  if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
  $leaf = Split-Path -Leaf $Path
  return ($leaf -in @("node-id", ".cybermonitor-node-id", "agent-token", ".cybermonitor-agent-token"))
}

function Remove-ExactAgentFilesInDir([string]$Dir) {
  if ([string]::IsNullOrWhiteSpace($Dir) -or -not (Test-Path -LiteralPath $Dir)) { return }
  if (Test-ProtectedSystemDir $Dir) { return }
  $item = Get-Item -LiteralPath $Dir -Force -ErrorAction SilentlyContinue
  if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
  foreach ($name in @("cyber-monitor-agent.exe", "cyber-monitor-agent.exe.backup", "node-id", "agent-token", ".cybermonitor-node-id", ".cybermonitor-agent-token")) {
    $target = Join-Path $Dir $name
    if (Test-Path -LiteralPath $target) {
      $fi = Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
      if ($fi -and -not $fi.PSIsContainer) {
        Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
      }
    }
  }
  Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue |
    Where-Object { -not $_.PSIsContainer -and $_.Name -like "cyber-monitor-agent.exe.old.*" } |
    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
}

function Remove-LegacyAgentFiles([string]$Mode, [string[]]$ExtraPaths = @()) {
  $curBin = Get-BinaryPath "agent"
  $removedAny = $false
  if (-not [string]::IsNullOrWhiteSpace($LegacyAgentDir) -and (Test-Path -LiteralPath $LegacyAgentDir)) {
    $legacyDirItem = Get-Item -LiteralPath $LegacyAgentDir -Force -ErrorAction SilentlyContinue
    if ($legacyDirItem -and $legacyDirItem.PSIsContainer -and -not ($legacyDirItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      $legacyFiles = @(
        $LegacyAgentBin,
        ($LegacyAgentBin + ".backup"),
        $LegacyNodeIdFile,
        $LegacyTokenFile
      )
      foreach ($f in $legacyFiles) {
        if ($Mode -eq "migrate" -and (Test-SameWinPath $f $curBin)) {
          continue
        }
        if (Test-Path -LiteralPath $f) {
          $fi = Get-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
          if ($fi -and -not $fi.PSIsContainer) {
            Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
            $removedAny = $true
          }
        }
      }
      if ($removedAny -and -not (Test-ProtectedSystemDir $LegacyAgentDir) -and -not (Test-DirHasServerIndicators $LegacyAgentDir)) {
        Remove-DirIfEmpty $LegacyAgentDir
      }
    }
  }
  foreach ($extra in (@($NodeIdFile, $TokenFile) + $ExtraPaths)) {
    if ([string]::IsNullOrWhiteSpace($extra)) { continue }
    if ((Test-KnownAgentStateLeaf $extra) -and (Test-Path -LiteralPath $extra)) {
      $fi = Get-Item -LiteralPath $extra -Force -ErrorAction SilentlyContinue
      if ($fi -and -not $fi.PSIsContainer -and -not ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $extra -Force -ErrorAction SilentlyContinue
      }
    }
  }
}

function Resolve-GitHubVersion([int]$TimeoutSec = 10) {
  $v = ""
  # Prefer the web redirect URL first to avoid unauthenticated GitHub API rate limits (60/hr).
  try {
    $req = [System.Net.HttpWebRequest]::Create("https://github.com/$Repo/releases/latest")
    $req.Method = "GET"
    $req.AllowAutoRedirect = $false
    $req.UserAgent = "CyberMonitor-Installer"
    $req.Timeout = $TimeoutSec * 1000
    $resp = $req.GetResponse()
    try {
      $loc = $resp.Headers["Location"]
      if ($loc) {
        $loc = $loc.Trim()
        if ($loc -match '/releases/tag/([^/?#\s]+)/?(?:[?#].*)?$') {
          $v = $Matches[1]
        }
      }
    } finally {
      $resp.Close()
    }
  } catch {}
  if (-not $v -or $v -eq "latest") {
    try {
      $headers = @{ "Accept" = "application/vnd.github+json" }
      $rel = Invoke-RestMethod -UseBasicParsing -TimeoutSec $TimeoutSec -UserAgent "CyberMonitor-Installer" -Headers $headers "https://api.github.com/repos/$Repo/releases/latest"
      if ($rel -and $rel.tag_name) {
        $tag = "$($rel.tag_name)".Trim()
        if ($tag -and $tag -ne "latest" -and -not $tag.Contains("/") -and $tag -notmatch '\s') {
          $v = $tag
        }
      }
    } catch {}
  }
  return $v
}

function Resolve-CnbVersion([int]$TimeoutSec = 12) {
  $v = ""
  try {
    $req = [System.Net.HttpWebRequest]::Create("https://cnb.cool/$Repo/-/releases/latest")
    $req.Method = "GET"
    $req.AllowAutoRedirect = $false
    $req.UserAgent = "CyberMonitor-Installer"
    $req.Timeout = $TimeoutSec * 1000
    $resp = $req.GetResponse()
    try {
      $loc = $resp.Headers["Location"]
      if ($loc) {
        $loc = $loc.Trim()
        if ($loc -match '/releases/tag/([^/?#\s]+)/?(?:[?#].*)?$') {
          $v = $Matches[1]
        }
      }
    } finally {
      $resp.Close()
    }
  } catch {}
  if (-not $v -or $v -eq "latest") {
    try {
      $headers = @{ "Accept" = "application/vnd.cnb.web+json" }
      $rel = Invoke-RestMethod -UseBasicParsing -TimeoutSec $TimeoutSec -UserAgent "CyberMonitor-Installer" -Headers $headers "https://cnb.cool/$Repo/-/releases/latest"
      if ($rel -and $rel.tag_ref) {
        $tag = ("$($rel.tag_ref)".Trim() -replace '^refs/tags/', '')
        if ($tag -and $tag -ne "latest" -and -not $tag.Contains("/") -and $tag -notmatch '\s') {
          $v = $tag
        }
      }
    } catch {}
  }
  return $v
}

function Resolve-Version([string]$Value) {
  $v = "$Value".Trim()
  if (-not $v -or $v -eq "latest") {
    $v = ""
    switch ($EffectiveMirror) {
      "cnb" {
        $v = Resolve-CnbVersion 12
        if (-not $v -or $v -eq "latest") { $v = Resolve-GitHubVersion 10 }
      }
      "github" {
        $v = Resolve-GitHubVersion 15
      }
      default {
        $v = Resolve-GitHubVersion 8
        if (-not $v -or $v -eq "latest") { $v = Resolve-CnbVersion 12 }
      }
    }
    if (-not $v -or $v -eq "latest") { throw "Unable to resolve the latest release from GitHub or CNB; pass -Version." }
  }
  if (-not $v.StartsWith("v")) { $v = "v" + $v }
  return $v
}

function Protect-Dir([string]$Dir) {
  if (-not [string]::IsNullOrWhiteSpace($Dir) -and (Test-Path -LiteralPath $Dir) -and -not (Test-ProtectedSystemDir $Dir)) {
    & icacls $Dir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
  }
}

# Download, verify and place the binary. The service must already be stopped.
function Install-Binary([string]$Type, [string]$Ver) {
  $arch = "amd64"
  $cpu = $env:PROCESSOR_ARCHITEW6432
  if (-not $cpu) { $cpu = $env:PROCESSOR_ARCHITECTURE }
  # Releases ship an arm64 build for the agent only; the server runs under x64 emulation.
  if ($cpu -eq "ARM64" -and $Type -eq "agent") { $arch = "arm64" }
  $asset = "cyber-monitor-$Type-windows-$arch.exe"
  $ghBase = "https://github.com/$Repo/releases/download/$Ver"
  $cnbBase = "https://cnb.cool/$Repo/-/releases/download/$Ver"
  $bases = switch ($EffectiveMirror) {
    "cnb" { @($cnbBase, $ghBase) }
    "github" { @($ghBase) }
    default { @($ghBase, $cnbBase) }
  }
  $installDir = Get-InstallDir $Type
  New-Item -ItemType Directory -Path $installDir -Force | Out-Null
  Protect-Dir $installDir
  $tmp = Join-Path $installDir (".download-" + [guid]::NewGuid().ToString("N"))
  try {
    $lastErr = $null
    $downloaded = $false
    for ($idx = 0; $idx -lt $bases.Count; $idx++) {
      $base = $bases[$idx]
      Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
      Write-Host "Downloading $asset $Ver ($base) ..."
      try {
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 120 "$base/$asset" -OutFile $tmp
        $sums = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 20 "$base/SHA256SUMS").Content
        if ($sums -is [byte[]]) { $sums = [Text.Encoding]::ASCII.GetString($sums) }
        $expected = ""
        foreach ($line in ($sums -split "`n")) {
          $trimmedLine = $line.Trim()
          if ($trimmedLine -match '^([A-Fa-f0-9]{64})\s+\*?(?:\./)?(\S+)$') {
            if ($Matches[2] -eq $asset) {
              $expected = $Matches[1].ToLowerInvariant()
              break
            }
          }
        }
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $tmp).Hash.ToLowerInvariant()
        if (-not $expected -or $actual -ne $expected) { throw "Checksum mismatch: $asset" }
        $downloaded = $true
        break
      } catch {
        $lastErr = $_
        if ($idx + 1 -lt $bases.Count) {
          Write-Host "Download or verification failed from $base; trying fallback mirror ..."
        }
      }
    }
    if (-not $downloaded) {
      if ($lastErr) { throw $lastErr }
      throw "Failed to download $asset"
    }
    $destBin = Get-BinaryPath $Type
    $moved = $false
    for ($attempt = 0; $attempt -lt 5; $attempt++) {
      try {
        Move-Item -LiteralPath $tmp -Destination $destBin -Force
        $moved = $true
        break
      } catch {
        if ($attempt -eq 4) { throw }
        Start-Sleep -Milliseconds 500
      }
    }
    if (-not $moved) { throw "Failed to install binary to $destBin" }
  } finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
  }
}

function Quote([string]$Value) {
  $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
  $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
  return '"' + $escaped + '"'
}

function Get-ServiceArgValue([string]$CommandLine, [string]$Flag) {
  if ([string]::IsNullOrWhiteSpace($CommandLine)) { return "" }
  $bare = $Flag.TrimStart('-')
  $escaped = [regex]::Escape($bare)
  if ($CommandLine -match "(?:^|\s)--?$escaped\s+`"((?:[^`"\\]|\\.)*)`"") {
    $val = [regex]::Replace($Matches[1], '(\\*)(?:\\")', { param($m) ("\" * [int][Math]::Floor($m.Groups[1].Value.Length / 2)) + '"' })
    $val = [regex]::Replace($val, '(\\+)$', { param($m) "\" * [int][Math]::Floor($m.Groups[1].Value.Length / 2) })
    return $val.Trim()
  }
  if ($CommandLine -match "(?:^|\s)--?$escaped\s+([^\s`"]+)") {
    return $Matches[1].Trim()
  }
  return ""
}

function Stop-IfRunning([string]$Name) {
  if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {
    $cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    $svcPid = if ($cim -and $cim.ProcessId) { [int]$cim.ProcessId } else { 0 }
    Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
    (Get-Service -Name $Name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    if ($svcPid -gt 0) {
      for ($i = 0; $i -lt 20; $i++) {
        if (-not (Get-Process -Id $svcPid -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 500
      }
    }
  }
}

function Get-ServiceEnvValue([string]$Name, [string]$Key) {
  $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
  $props = Get-ItemProperty -LiteralPath $regPath -Name "Environment" -ErrorAction SilentlyContinue
  if (-not $props -or -not $props.Environment) { return "" }
  $prefix = $Key + "="
  foreach ($entry in @($props.Environment)) {
    if ($entry -is [string] -and $entry.StartsWith($prefix, [StringComparison]::Ordinal)) {
      return $entry.Substring($prefix.Length).Trim()
    }
  }
  return ""
}

function Set-ServiceEnvironment([string]$Name, [string[]]$Entries = @(), [string[]]$RemoveKeys = @()) {
  $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
  if ((-not $Entries -or $Entries.Count -eq 0) -and (-not $RemoveKeys -or $RemoveKeys.Count -eq 0)) { return }
  $managedKeys = @{}
  foreach ($entry in @($Entries)) {
    if ($entry -is [string] -and $entry.Contains("=")) {
      $key = $entry.Substring(0, $entry.IndexOf("="))
      if ($key) { $managedKeys[$key] = $true }
    }
  }
  foreach ($rmKey in @($RemoveKeys)) {
    if (-not [string]::IsNullOrWhiteSpace($rmKey)) { $managedKeys[$rmKey] = $true }
  }
  $merged = @($Entries)
  $props = Get-ItemProperty -LiteralPath $regPath -Name "Environment" -ErrorAction SilentlyContinue
  if ($props -and $props.Environment) {
    foreach ($existingEntry in @($props.Environment)) {
      if ($existingEntry -is [string] -and $existingEntry.Contains("=")) {
        $existingKey = $existingEntry.Substring(0, $existingEntry.IndexOf("="))
        if ($existingKey -and -not $managedKeys.ContainsKey($existingKey)) {
          $merged += $existingEntry
        }
      }
    }
  }
  if ($merged.Count -gt 0) {
    Set-ItemProperty -LiteralPath $regPath -Name "Environment" -Type MultiString -Value $merged
  } elseif ($props -and $null -ne $props.Environment) {
    Remove-ItemProperty -LiteralPath $regPath -Name "Environment" -ErrorAction SilentlyContinue
  }
}

# Create the service, or update its command line and optional environment, then start it.
function Set-ServiceCommand([string]$Name, [string]$Display, [string]$CommandLine, [string[]]$EnvEntries = @(), [string[]]$RemoveEnvKeys = @()) {
  if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {
    Stop-IfRunning $Name
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
    $result = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $CommandLine }
    if ($result.ReturnValue -ne 0) { throw "Failed to update service $Name (code $($result.ReturnValue))" }
  } else {
    New-Service -Name $Name -DisplayName $Display -BinaryPathName $CommandLine -StartupType Automatic | Out-Null
  }
  if (($EnvEntries -and $EnvEntries.Count -gt 0) -or ($RemoveEnvKeys -and $RemoveEnvKeys.Count -gt 0)) {
    Set-ServiceEnvironment $Name $EnvEntries $RemoveEnvKeys
  }
  & sc.exe failure $Name reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
  & sc.exe failureflag $Name 1 | Out-Null
  Start-Service -Name $Name
}

function Get-ServiceCommand([string]$Name) {
  $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
  if ($svc) { return [string]$svc.PathName }
  return ""
}

function Remove-ServiceIfExists([string]$Name) {
  if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {
    Stop-IfRunning $Name
    & sc.exe delete $Name | Out-Null
    for ($i = 0; $i -lt 20; $i++) {
      if (-not (Get-Service -Name $Name -ErrorAction SilentlyContinue)) { break }
      Start-Sleep -Milliseconds 500
    }
  }
}

function Read-SecretFile([string]$Path) {
  if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) { return "" }
  $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue
  if ($null -eq $raw) { return "" }
  return $raw.TrimStart([char]0xFEFF).Trim()
}

function Read-FirstExistingSecret([string[]]$Candidates) {
  foreach ($candidate in $Candidates) {
    $val = Read-SecretFile $candidate
    if ($val) { return $val }
  }
  return ""
}

function Write-SecretFile([string]$Path, [string]$Value) {
  $dir = Split-Path -Parent $Path
  if ($dir) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Protect-Dir $dir
  }
  $tmp = Join-Path $dir (".tmp-" + [guid]::NewGuid().ToString("N"))
  try {
    [IO.File]::WriteAllText($tmp, $Value)
    Move-Item -LiteralPath $tmp -Destination $Path -Force
  } finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
  }
}

function Cleanup-TempArtifactsInDir([string]$Dir) {
  if (-not [string]::IsNullOrWhiteSpace($Dir) -and (Test-Path -LiteralPath $Dir)) {
    Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -like ".download-*" -or $_.Name -like ".cm-update-*" -or $_.Name -like ".tmp-*" -or $_.Name -like "*.exe.old.*" } |
      ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

function Remove-DirIfEmpty([string]$Dir) {
  if (-not [string]::IsNullOrWhiteSpace($Dir) -and (Test-Path -LiteralPath $Dir)) {
    if (-not (Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue)) {
      Remove-Item -LiteralPath $Dir -Force -ErrorAction SilentlyContinue
    }
  }
}

# ---------- Server ----------

function Install-Server([string]$ListenAddr, [string]$Dir, [string]$Ver) {
  # Reinstall keeps the existing listen address and data directory.
  $existing = Get-ServiceCommand $ServerService
  if (-not $ListenAddr) { $ListenAddr = Get-ServiceArgValue $existing "-listen" }
  if (-not $Dir) { $Dir = Get-ServiceArgValue $existing "-data-dir" }
  if (-not $ListenAddr) { $ListenAddr = ":25012" }
  if (-not $Dir) { $Dir = Join-Path $ServerInstallDir "data" }
  $Ver = Resolve-Version $Ver
  $stateFile = Join-Path $Dir "state.json"
  $password = ""
  if (-not (Test-Path -LiteralPath $stateFile)) {
    $password = [guid]::NewGuid().ToString("N").Substring(0, 24)
  }
  New-Item -ItemType Directory -Path $Dir -Force | Out-Null
  Stop-IfRunning $ServerService
  Install-Binary "server" $Ver

  $cmd = "{0} -listen {1} -data-dir {2}" -f (Quote (Get-BinaryPath "server")), (Quote $ListenAddr), (Quote $Dir)
  $serverEnv = @()
  $curServerMirror = Get-ServiceEnvValue $ServerService "CM_MIRROR"
  $persistedServerMirror = if ($EffectiveMirror -in @("cnb", "github")) { $EffectiveMirror } elseif ($curServerMirror) { $curServerMirror } else { "" }
  if ($persistedServerMirror) { $serverEnv += "CM_MIRROR=$persistedServerMirror" }
  if ($password) {
    $bootstrapEnv = @($serverEnv) + @("CM_ADMIN_PASS=$password")
    Set-ServiceCommand $ServerService "CyberMonitor Server" $cmd $bootstrapEnv
    # After the first start writes state.json, drop the plain-text password from the service environment.
    for ($i = 0; $i -lt 30 -and -not (Test-Path -LiteralPath $stateFile); $i++) { Start-Sleep -Seconds 1 }
    Set-ServiceCommand $ServerService "CyberMonitor Server" $cmd $serverEnv @("CM_ADMIN_PASS")
  } else {
    Set-ServiceCommand $ServerService "CyberMonitor Server" $cmd $serverEnv @("CM_ADMIN_PASS")
  }

  $port = $ListenAddr.Split(":")[-1]
  $raw = ""
  if (Test-Path -LiteralPath $stateFile) { $raw = Get-Content -LiteralPath $stateFile -Raw }
  Write-Host ""
  Write-Host "CyberMonitor Server $Ver installed and started"
  Write-Host "  Status page: http://<server-ip>:$port/"
  if ($raw -match '"admin_path"\s*:\s*"([^"]+)"') { Write-Host ("  Admin:       http://<server-ip>:{0}/{1}" -f $port, $Matches[1].TrimStart("/")) }
  if ($raw -match '"admin_user"\s*:\s*"([^"]+)"') { Write-Host ("  Username:    {0}" -f $Matches[1]) }
  if ($password) { Write-Host "  Password:    $password (shown once; change it after signing in)" }
  Write-Host "  Data dir:    $Dir"
}

function Uninstall-Server([bool]$Keep) {
  $defaultDataDir = Join-Path $ServerInstallDir "data"
  $dataDir = $defaultDataDir
  $existing = Get-ServiceCommand $ServerService
  $configuredDataDir = Get-ServiceArgValue $existing "-data-dir"
  if ($configuredDataDir) { $dataDir = $configuredDataDir }
  Remove-ServiceIfExists $ServerService
  # Only clean shared temp artifacts in ServerInstallDir when no legacy co-located agent binary exists there.
  if (-not (Test-Path -LiteralPath $LegacyAgentBin)) {
    Cleanup-TempArtifactsInDir $ServerInstallDir
  }
  Remove-Item -LiteralPath (Get-BinaryPath "server") -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath ((Get-BinaryPath "server") + ".backup") -Force -ErrorAction SilentlyContinue
  Get-ChildItem -LiteralPath $ServerInstallDir -Force -ErrorAction SilentlyContinue |
    Where-Object { -not $_.PSIsContainer -and $_.Name -like "cyber-monitor-server.exe.old.*" } |
    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
  if ($Keep) {
    Write-Host "Data directory kept: $dataDir"
  } elseif (Test-SameWinPath $dataDir $defaultDataDir) {
    $normDataDir = Normalize-WinPath $dataDir
    $isReparse = $false
    if ($normDataDir -and (Test-Path -LiteralPath $normDataDir)) {
      $dataItem = Get-Item -LiteralPath $normDataDir -Force -ErrorAction SilentlyContinue
      if ($dataItem -and ($dataItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        $isReparse = $true
      }
    }
    if (-not $normDataDir -or $isReparse -or (Test-ProtectedSystemDir $normDataDir)) {
      Write-Warning "Refusing recursive removal of protected or symlinked data directory: $dataDir"
    } else {
      Remove-Item -LiteralPath $normDataDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  } else {
    Write-Host "Custom data directory not removed: $dataDir"
  }
  Remove-DirIfEmpty $ServerInstallDir
  Write-Host "CyberMonitor Server uninstalled"
}

# ---------- Agent ----------

function Test-SmartctlInstalled {
  return [bool]((Get-Command smartctl -ErrorAction SilentlyContinue) -or
      (Test-Path "C:\Program Files\smartmontools\bin\smartctl.exe") -or
      (Test-Path "C:\Program Files (x86)\smartmontools\bin\smartctl.exe"))
}

# Best-effort smartmontools installation for SMART disk metrics; never aborts install/upgrade.
function Ensure-Smartmontools {
  if (Test-SmartctlInstalled) {
    return
  }
  Write-Host "Checking optional smartmontools for SMART disk telemetry ..."
  try {
    if (Get-Command winget -ErrorAction SilentlyContinue) {
      $prevEAP = $ErrorActionPreference
      try {
        $ErrorActionPreference = "Continue"
        & winget install --id smartmontools.smartmontools --silent --accept-package-agreements --accept-source-agreements 2>&1 | Out-Null
      } catch {} finally {
        $ErrorActionPreference = $prevEAP
      }
      if (Test-SmartctlInstalled) {
        Write-Host "  smartmontools installed via winget."
        return
      }
    }
    if (Get-Command choco -ErrorAction SilentlyContinue) {
      $prevEAP = $ErrorActionPreference
      try {
        $ErrorActionPreference = "Continue"
        & choco install smartmontools -y --no-progress 2>&1 | Out-Null
      } catch {} finally {
        $ErrorActionPreference = $prevEAP
      }
      if (Test-SmartctlInstalled) {
        Write-Host "  smartmontools installed via Chocolatey."
        return
      }
    }
    # Fallback: download official Windows silent NSIS installer directly from GitHub Releases.
    $rel = Invoke-RestMethod -UseBasicParsing -TimeoutSec 15 "https://api.github.com/repos/smartmontools/smartmontools/releases/latest"
    $asset = @($rel.assets) | Where-Object { $_.name -like "*.win32-setup.exe" } | Select-Object -First 1
    if ($asset -and $asset.browser_download_url) {
      New-Item -ItemType Directory -Path $AgentInstallDir -Force | Out-Null
      Protect-Dir $AgentInstallDir
      $tmpExe = Join-Path $AgentInstallDir (".smartmontools-setup-" + [guid]::NewGuid().ToString("N") + ".exe")
      try {
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 60 -Uri $asset.browser_download_url -OutFile $tmpExe
        $verified = $false
        $sig = Get-AuthenticodeSignature -LiteralPath $tmpExe -ErrorAction SilentlyContinue
        if ($sig -and $sig.Status -eq "Valid") {
          $verified = $true
        } else {
          $shaAsset = @($rel.assets) | Where-Object {
            $_.name -eq ($asset.name + ".sha256") -or $_.name -eq ($asset.name + ".sha256sum") -or $_.name -eq "SHA256SUMS"
          } | Select-Object -First 1
          if ($shaAsset -and $shaAsset.browser_download_url) {
            $shaRaw = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 -Uri $shaAsset.browser_download_url).Content
            if ($shaRaw -is [byte[]]) { $shaRaw = [Text.Encoding]::ASCII.GetString($shaRaw) }
            $expectedSha = ""
            foreach ($line in ($shaRaw -split "`n")) {
              if ($line -match '^([A-Fa-f0-9]{64})(?:\s+\*?(\S+))?') {
                if (-not $Matches[2] -or $Matches[2] -eq $asset.name) {
                  $expectedSha = $Matches[1].ToLowerInvariant()
                  break
                }
              }
            }
            $actualSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $tmpExe).Hash.ToLowerInvariant()
            if ($expectedSha -and $actualSha -eq $expectedSha) {
              $verified = $true
            }
          }
        }
        if ($verified) {
          Start-Process -FilePath $tmpExe -ArgumentList "/S" -Wait -WindowStyle Hidden
        } else {
          Write-Host "  Note: smartmontools installer verification failed; skipping."
        }
      } finally {
        Remove-Item -LiteralPath $tmpExe -Force -ErrorAction SilentlyContinue
      }
      if (Test-SmartctlInstalled) {
        Write-Host "  smartmontools installed from official release."
        return
      }
    }
    Write-Host "  Note: smartmontools was skipped (optional); basic disk metrics remain enabled."
  } catch {
    Write-Host "  Note: smartmontools was skipped (optional); basic disk metrics remain enabled."
  }
}

function Normalize-NodeId([string]$Raw) {
  $id = "$Raw".Trim()
  if (-not $id) { throw "Invalid -NodeId: must not be empty." }
  if ($id -eq "." -or $id -eq "..") { throw "Invalid -NodeId: must not be '.' or '..'." }
  if ($id.Contains("/") -or $id.Contains("\")) { throw "Invalid -NodeId: must not contain '/' or '\'." }
  if ($id -match '[\x00-\x1F\x7F]') { throw "Invalid -NodeId: must not contain control characters." }
  if ([Text.Encoding]::UTF8.GetByteCount($id) -gt 128) { throw "Invalid -NodeId: must not exceed 128 UTF-8 bytes." }
  return $id
}

function Register-AgentNode([string]$Url, [string]$Token, [string]$Id) {
  # Exchange the shared agent token for a token dedicated to this node.
  $resp = Invoke-RestMethod -UseBasicParsing -Method Post -TimeoutSec 15 -Body "" `
    -Headers @{ "X-AGENT-TOKEN" = $Token } `
    ("{0}/api/v1/agent/register?node_id={1}" -f $Url, [Uri]::EscapeDataString($Id))
  if (-not $resp.agent_token) { throw "Registration failed: the server returned no node token." }
  return [string]$resp.agent_token
}

function Build-AgentServiceCommand {
  return (Quote (Get-BinaryPath "agent"))
}

function Build-AgentServiceEnv([string]$Url, [string]$Id, [string]$NodeToken, [string]$Iface, [bool]$NoUpdate, [string]$MirrorSetting = "") {
  $envList = @(
    "CM_SERVER_URL=$Url",
    "CM_AGENT_TOKEN=$NodeToken"
  )
  if ($Id) { $envList += "CM_NODE_ID=$Id" }
  if ($Iface) { $envList += "CM_NET_IFACE=$Iface" }
  if ($NoUpdate) { $envList += "CM_DISABLE_UPDATE=1" }
  if (-not $MirrorSetting) { $MirrorSetting = Get-ServiceEnvValue $AgentService "CM_MIRROR" }
  if ($EffectiveMirror -in @("cnb", "github")) { $MirrorSetting = $EffectiveMirror }
  if ($MirrorSetting) { $envList += "CM_MIRROR=$MirrorSetting" }
  return $envList
}

function Install-Agent([string]$Url, [string]$Token, [string]$Id, [string]$Iface, [bool]$NoUpdate, [string]$Ver) {
  $existing = Get-ServiceCommand $AgentService
  $curNodeIdFile = Get-ServiceArgValue $existing "--node-id-file"
  $curTokenFile = Get-ServiceArgValue $existing "--agent-token-file"
  $curNodeIdEnvFile = Get-ServiceEnvValue $AgentService "CM_NODE_ID_FILE"
  $curTokenEnvFile = Get-ServiceEnvValue $AgentService "CM_AGENT_TOKEN_FILE"
  $curNodeId = Get-ServiceEnvValue $AgentService "CM_NODE_ID"
  if (-not $curNodeId) { $curNodeId = Get-ServiceArgValue $existing "--node-id" }
  $curIface = Get-ServiceEnvValue $AgentService "CM_NET_IFACE"
  if (-not $curIface) { $curIface = Get-ServiceArgValue $existing "--net-iface" }
  $curNoUpdate = ((Get-ServiceEnvValue $AgentService "CM_DISABLE_UPDATE") -in @("1", "true", "TRUE")) -or ($existing -match '(?:^|\s)--?disable-update(?:\s|$)')

  $Url = "$Url".Trim()
  if (-not $Url) { $Url = Get-ServiceEnvValue $AgentService "CM_SERVER_URL" }
  if (-not $Url) { $Url = Get-ServiceArgValue $existing "--server-url" }
  $Url = $Url.TrimEnd("/")
  if (-not $Url) { throw "-ServerUrl is required." }
  if (-not $Token) { throw "-AgentToken is required." }

  if ($Id) {
    $Id = Normalize-NodeId $Id
  } elseif ($curNodeId) {
    $Id = Normalize-NodeId $curNodeId
  } else {
    $foundId = Read-FirstExistingSecret @($NodeIdFile, $curNodeIdFile, $curNodeIdEnvFile, $LegacyNodeIdFile)
    if ($foundId) { $Id = Normalize-NodeId $foundId }
  }
  if (-not $Id) { $Id = "node-" + [guid]::NewGuid().ToString("N").Substring(0, 16) }
  $Ver = Resolve-Version $Ver

  $nodeToken = Register-AgentNode $Url $Token $Id

  Stop-IfRunning $AgentService
  Install-Binary "agent" $Ver
  Ensure-Smartmontools
  Protect-Dir $AgentInstallDir

  $Iface = "$Iface".Trim()
  $effectiveIface = if ($Iface) { $Iface } else { $curIface }
  $effectiveNoUpdate = ($NoUpdate -or $curNoUpdate)
  $cmd = Build-AgentServiceCommand
  $envEntries = Build-AgentServiceEnv $Url $Id $nodeToken $effectiveIface $effectiveNoUpdate
  Set-ServiceCommand $AgentService "CyberMonitor Agent" $cmd $envEntries @("CM_NODE_ID_FILE", "CM_AGENT_TOKEN_FILE")
  Remove-LegacyAgentFiles "migrate" @($curNodeIdFile, $curTokenFile, $curNodeIdEnvFile, $curTokenEnvFile)
  Write-Host ""
  Write-Host "CyberMonitor Agent $Ver installed and started"
  Write-Host "  Node ID: $Id"
}

function Reconnect-Agent([string]$Url, [string]$Token, [string]$Id, [string]$Iface, [bool]$NoUpdate, [string]$Ver) {
  if (-not $Id) { throw "-NodeId is required." }
  $Id = Normalize-NodeId $Id
  if (-not $Token) { throw "-AgentToken is required." }
  $existing = Get-ServiceCommand $AgentService
  $Url = "$Url".Trim()
  if (-not $Url) { $Url = Get-ServiceEnvValue $AgentService "CM_SERVER_URL" }
  if (-not $Url) { $Url = Get-ServiceArgValue $existing "--server-url" }
  $Url = $Url.TrimEnd("/")
  if (-not $Url) { throw "-ServerUrl is required (no installed Agent configuration found)." }

  $newBin = Get-BinaryPath "agent"
  $hasNewBin = Test-Path -LiteralPath $newBin
  $hasLegacyBin = Test-Path -LiteralPath $LegacyAgentBin
  $hasSvc = [bool](Get-Service -Name $AgentService -ErrorAction SilentlyContinue)
  if (-not (($hasNewBin -or $hasLegacyBin) -and $hasSvc)) {
    Install-Agent $Url $Token $Id $Iface $NoUpdate $Ver
    return
  }

  $nodeToken = Register-AgentNode $Url $Token $Id

  Stop-IfRunning $AgentService
  New-Item -ItemType Directory -Path $AgentInstallDir -Force | Out-Null
  Protect-Dir $AgentInstallDir
  if (-not $hasNewBin -and $hasLegacyBin) {
    $tmpBin = Join-Path $AgentInstallDir (".migrate-" + [guid]::NewGuid().ToString("N") + ".exe")
    try {
      Copy-Item -LiteralPath $LegacyAgentBin -Destination $tmpBin -Force
      Move-Item -LiteralPath $tmpBin -Destination $newBin -Force
    } finally {
      Remove-Item -LiteralPath $tmpBin -Force -ErrorAction SilentlyContinue
    }
  }

  $curIface = Get-ServiceEnvValue $AgentService "CM_NET_IFACE"
  if (-not $curIface) { $curIface = Get-ServiceArgValue $existing "--net-iface" }
  $curNoUpdate = ((Get-ServiceEnvValue $AgentService "CM_DISABLE_UPDATE") -in @("1", "true", "TRUE")) -or ($existing -match '(?:^|\s)--?disable-update(?:\s|$)')
  $curNodeIdFile = Get-ServiceArgValue $existing "--node-id-file"
  $curTokenFile = Get-ServiceArgValue $existing "--agent-token-file"
  $curNodeIdEnvFile = Get-ServiceEnvValue $AgentService "CM_NODE_ID_FILE"
  $curTokenEnvFile = Get-ServiceEnvValue $AgentService "CM_AGENT_TOKEN_FILE"

  $Iface = "$Iface".Trim()
  $effectiveIface = if ($Iface) { $Iface } else { $curIface }
  $effectiveNoUpdate = ($NoUpdate -or $curNoUpdate)
  $cmd = Build-AgentServiceCommand
  $envEntries = Build-AgentServiceEnv $Url $Id $nodeToken $effectiveIface $effectiveNoUpdate
  Set-ServiceCommand $AgentService "CyberMonitor Agent" $cmd $envEntries @("CM_NODE_ID_FILE", "CM_AGENT_TOKEN_FILE")
  Remove-LegacyAgentFiles "migrate" @($curNodeIdFile, $curTokenFile, $curNodeIdEnvFile, $curTokenEnvFile)
  Write-Host ""
  Write-Host "CyberMonitor Agent reconnected and restarted"
  Write-Host "  Node ID: $Id"
}

function Uninstall-Agent {
  $existing = Get-ServiceCommand $AgentService
  $recNodeIdFile = Get-ServiceArgValue $existing "--node-id-file"
  $recTokenFile = Get-ServiceArgValue $existing "--agent-token-file"
  $recNodeIdEnvFile = Get-ServiceEnvValue $AgentService "CM_NODE_ID_FILE"
  $recTokenEnvFile = Get-ServiceEnvValue $AgentService "CM_AGENT_TOKEN_FILE"

  Remove-ServiceIfExists $AgentService
  if (Test-Path -LiteralPath $AgentInstallDir) {
    if (Test-SafeAgentDirToRemove $AgentInstallDir) {
      Remove-Item -LiteralPath $AgentInstallDir -Recurse -Force -ErrorAction SilentlyContinue
    } else {
      Write-Warning "Refusing recursive removal of protected or server-shared directory: $AgentInstallDir"
      Remove-ExactAgentFilesInDir $AgentInstallDir
    }
  }
  Remove-LegacyAgentFiles "uninstall" @($recNodeIdFile, $recTokenFile, $recNodeIdEnvFile, $recTokenEnvFile)
  Write-Host "CyberMonitor Agent uninstalled"
}

# ---------- Upgrade ----------

function Upgrade-Component([string]$Type, [string]$Name, [string]$Ver) {
  if ($Type -eq "server") {
    if (-not (Test-Path -LiteralPath (Get-BinaryPath "server"))) { throw "CyberMonitor server is not installed." }
    if (-not (Get-Service -Name $Name -ErrorAction SilentlyContinue)) { throw "Windows service $Name is not registered; run install-server instead." }
    $Ver = Resolve-Version $Ver
    Stop-IfRunning $Name
    Install-Binary "server" $Ver
    if ($EffectiveMirror -in @("cnb", "github") -and (Get-ServiceEnvValue $Name "CM_MIRROR") -ne $EffectiveMirror) {
      Set-ServiceEnvironment $Name @("CM_MIRROR=$EffectiveMirror")
    }
    Start-Service -Name $Name
    Write-Host "CyberMonitor server upgraded to $Ver"
    return
  }

  $newBin = Get-BinaryPath "agent"
  $hasNewBin = Test-Path -LiteralPath $newBin
  $hasLegacyBin = Test-Path -LiteralPath $LegacyAgentBin
  if (-not ($hasNewBin -or $hasLegacyBin)) { throw "CyberMonitor agent is not installed." }
  if (-not (Get-Service -Name $Name -ErrorAction SilentlyContinue)) { throw "Windows service $Name is not registered; run install-agent instead." }

  $existing = Get-ServiceCommand $Name
  $curUrl = Get-ServiceEnvValue $Name "CM_SERVER_URL"
  if (-not $curUrl) { $curUrl = Get-ServiceArgValue $existing "--server-url" }
  $curIface = Get-ServiceEnvValue $Name "CM_NET_IFACE"
  if (-not $curIface) { $curIface = Get-ServiceArgValue $existing "--net-iface" }
  $curNoUpdate = ((Get-ServiceEnvValue $Name "CM_DISABLE_UPDATE") -in @("1", "true", "TRUE")) -or ($existing -match '(?:^|\s)--?disable-update(?:\s|$)')
  $curNodeIdFile = Get-ServiceArgValue $existing "--node-id-file"
  $curTokenFile = Get-ServiceArgValue $existing "--agent-token-file"
  $curNodeIdEnvFile = Get-ServiceEnvValue $Name "CM_NODE_ID_FILE"
  $curTokenEnvFile = Get-ServiceEnvValue $Name "CM_AGENT_TOKEN_FILE"
  $curNodeId = Get-ServiceEnvValue $Name "CM_NODE_ID"
  if (-not $curNodeId) { $curNodeId = Get-ServiceArgValue $existing "--node-id" }
  $curToken = Get-ServiceEnvValue $Name "CM_AGENT_TOKEN"
  if (-not $curToken) { $curToken = Get-ServiceArgValue $existing "--agent-token" }

  $Ver = Resolve-Version $Ver
  Stop-IfRunning $Name
  Install-Binary "agent" $Ver
  Ensure-Smartmontools
  Protect-Dir $AgentInstallDir

  if (-not $curNodeId) {
    $migratedId = Read-FirstExistingSecret @($NodeIdFile, $curNodeIdFile, $curNodeIdEnvFile, $LegacyNodeIdFile)
    if ($migratedId) { $curNodeId = Normalize-NodeId $migratedId }
  }
  if (-not $curToken) {
    $curToken = Read-FirstExistingSecret @($TokenFile, $curTokenFile, $curTokenEnvFile, $LegacyTokenFile)
  }

  $pointsToNewBin = ($existing -eq (Quote $newBin))
  $mirrorChanged = ($EffectiveMirror -in @("cnb", "github")) -and ((Get-ServiceEnvValue $Name "CM_MIRROR") -ne $EffectiveMirror)
  $needRewrite = $hasLegacyBin -or (-not $pointsToNewBin) -or (-not [string]::IsNullOrWhiteSpace($curNodeIdFile)) -or (-not [string]::IsNullOrWhiteSpace($curTokenFile)) -or (-not [string]::IsNullOrWhiteSpace($curNodeIdEnvFile)) -or (-not [string]::IsNullOrWhiteSpace($curTokenEnvFile)) -or (-not (Get-ServiceEnvValue $Name "CM_AGENT_TOKEN")) -or $mirrorChanged

  $skipLegacyCleanup = $false
  if ($needRewrite) {
    if ($curUrl -and $curToken) {
      $cmd = Build-AgentServiceCommand
      $envEntries = Build-AgentServiceEnv $curUrl $curNodeId $curToken $curIface $curNoUpdate
      Set-ServiceCommand $Name "CyberMonitor Agent" $cmd $envEntries @("CM_NODE_ID_FILE", "CM_AGENT_TOKEN_FILE")
    } else {
      $skipLegacyCleanup = $true
      Write-Warning "Skipping service migration and legacy Agent file cleanup because existing service credentials were incomplete; restarting existing service."
      Start-Service -Name $Name
    }
  } else {
    Start-Service -Name $Name
  }
  if (-not $skipLegacyCleanup) {
    Remove-LegacyAgentFiles "migrate" @($curNodeIdFile, $curTokenFile, $curNodeIdEnvFile, $curTokenEnvFile)
  }
  Write-Host "CyberMonitor agent upgraded to $Ver"
}

# ---------- Entry ----------

function Show-Menu {
  Write-Host "CyberMonitor one-click script"
  Write-Host "  1) Install server     2) Install agent"
  Write-Host "  3) Upgrade server     4) Upgrade agent"
  Write-Host "  5) Uninstall server   6) Uninstall agent"
  Write-Host "  7) Reconnect agent"
  Write-Host "  0) Exit"
  switch (Read-Host "Select") {
    "1" { Install-Server (Read-Host "Listen address [:25012]") (Read-Host "Data directory [$ServerInstallDir\data]") "" }
    "2" {
      Install-Agent (Read-Host "Server URL (e.g. http://1.2.3.4:25012)") (Read-Host "Agent token") (Read-Host "Node ID (optional, enter existing ID to reconnect)") "" $false ""
    }
    "3" { Upgrade-Component "server" $ServerService "" }
    "4" { Upgrade-Component "agent" $AgentService "" }
    "5" { Uninstall-Server ((Read-Host "Keep data directory? [y/N]") -match '^[Yy]') }
    "6" { Uninstall-Agent }
    "7" {
      $existing = Get-ServiceCommand $AgentService
      $defaultUrl = Get-ServiceEnvValue $AgentService "CM_SERVER_URL"
      if (-not $defaultUrl) { $defaultUrl = Get-ServiceArgValue $existing "--server-url" }
      $urlPrompt = if ($defaultUrl) { "Server URL [$defaultUrl]" } else { "Server URL (e.g. http://1.2.3.4:25012)" }
      $inputUrl = Read-Host $urlPrompt
      if (-not $inputUrl) { $inputUrl = $defaultUrl }
      Reconnect-Agent $inputUrl (Read-Host "Agent token") (Read-Host "Existing Node ID") "" $false ""
    }
    default { }
  }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this script as Administrator."
}

switch ($Command) {
  "" { Show-Menu }
  "install-server" { Install-Server $Listen $DataDir $Version }
  "install-agent" { Install-Agent $ServerUrl $AgentToken $NodeId $NetIface $DisableUpdate.IsPresent $Version }
  "reconnect-agent" { Reconnect-Agent $ServerUrl $AgentToken $NodeId $NetIface $DisableUpdate.IsPresent $Version }
  "upgrade-server" { Upgrade-Component "server" $ServerService $Version }
  "upgrade-agent" { Upgrade-Component "agent" $AgentService $Version }
  "uninstall-server" { Uninstall-Server $KeepData.IsPresent }
  "uninstall-agent" { Uninstall-Agent }
  default {
    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
      Get-Content -LiteralPath $PSCommandPath -TotalCount 10 | Select-Object -Skip 2 | ForEach-Object { $_ -replace '^# ?', '' }
    } else {
      @(
        "  one-click.ps1                                     interactive menu"
        "  one-click.ps1 install-server   [-Listen :25012] [-DataDir DIR] [-Version V] [-Mirror auto|cnb|github]"
        "  one-click.ps1 install-agent    -ServerUrl URL -AgentToken TOKEN [-NodeId ID] [-NetIface IFACE] [-DisableUpdate] [-Version V] [-Mirror auto|cnb|github]"
        "  one-click.ps1 reconnect-agent  -NodeId ID -AgentToken TOKEN [-ServerUrl URL] [-NetIface IFACE] [-DisableUpdate] [-Version V] [-Mirror auto|cnb|github]"
        "  one-click.ps1 upgrade-server   [-Version V] [-Mirror auto|cnb|github]"
        "  one-click.ps1 upgrade-agent    [-Version V] [-Mirror auto|cnb|github]"
        "  one-click.ps1 uninstall-server [-KeepData]"
        "  one-click.ps1 uninstall-agent"
      ) | ForEach-Object { Write-Host $_ }
    }
  }
}
