# CyberMonitor one-click script for Windows (server + agent). Run as Administrator.
#
#   .\one-click.ps1                                     interactive menu
#   .\one-click.ps1 install-server   [-Listen :25012] [-DataDir DIR] [-Version V]
#   .\one-click.ps1 install-agent    -ServerUrl URL -AgentToken TOKEN [-NodeId ID] [-NetIface IFACE] [-DisableUpdate] [-Version V]
#   .\one-click.ps1 reconnect-agent  -NodeId ID -AgentToken TOKEN [-ServerUrl URL] [-NetIface IFACE] [-DisableUpdate] [-Version V]
#   .\one-click.ps1 upgrade-server   [-Version V]
#   .\one-click.ps1 upgrade-agent    [-Version V]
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
  [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = "crazy0x70/CyberMonitor"
$InstallDir = Join-Path $env:ProgramData "CyberMonitor"
$ServerService = "CyberMonitorServer"
$AgentService = "CyberMonitorAgent"
$NodeIdFile = Join-Path $InstallDir ".cybermonitor-node-id"
$TokenFile = Join-Path $InstallDir ".cybermonitor-agent-token"

function Get-BinaryPath([string]$Type) {
  return Join-Path $InstallDir ("cyber-monitor-{0}.exe" -f $Type)
}

function Resolve-Version([string]$Value) {
  $v = "$Value".Trim()
  if (-not $v -or $v -eq "latest") {
    $v = ""
    # Prefer the web redirect URL first to avoid unauthenticated GitHub API rate limits (60/hr).
    try {
      $req = [System.Net.HttpWebRequest]::Create("https://github.com/$Repo/releases/latest")
      $req.Method = "GET"
      $req.AllowAutoRedirect = $false
      $req.UserAgent = "CyberMonitor-Installer"
      $req.Timeout = 15000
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
        $rel = Invoke-RestMethod -UseBasicParsing -TimeoutSec 15 -UserAgent "CyberMonitor-Installer" -Headers $headers "https://api.github.com/repos/$Repo/releases/latest"
        if ($rel -and $rel.tag_name) {
          $tag = "$($rel.tag_name)".Trim()
          if ($tag -and $tag -ne "latest" -and -not $tag.Contains("/") -and $tag -notmatch '\s') {
            $v = $tag
          }
        }
      } catch {}
    }
    if (-not $v -or $v -eq "latest") { throw "Unable to resolve the latest release; pass -Version." }
  }
  if (-not $v.StartsWith("v")) { $v = "v" + $v }
  return $v
}

# Download, verify and place the binary. The service must already be stopped.
function Install-Binary([string]$Type, [string]$Ver) {
  $arch = "amd64"
  $cpu = $env:PROCESSOR_ARCHITEW6432
  if (-not $cpu) { $cpu = $env:PROCESSOR_ARCHITECTURE }
  # Releases ship an arm64 build for the agent only; the server runs under x64 emulation.
  if ($cpu -eq "ARM64" -and $Type -eq "agent") { $arch = "arm64" }
  $asset = "cyber-monitor-$Type-windows-$arch.exe"
  $base = "https://github.com/$Repo/releases/download/$Ver"
  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  Protect-InstallDir
  $tmp = Join-Path $InstallDir (".download-" + [guid]::NewGuid().ToString("N"))
  try {
    Write-Host "Downloading $asset $Ver ..."
    Invoke-WebRequest -UseBasicParsing "$base/$asset" -OutFile $tmp
    $sums = (Invoke-WebRequest -UseBasicParsing "$base/SHA256SUMS").Content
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
    Move-Item -LiteralPath $tmp -Destination (Get-BinaryPath $Type) -Force
  } finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
  }
}

function Protect-InstallDir {
  if (Test-Path $InstallDir) {
    & icacls $InstallDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
  }
}

function Quote([string]$Value) {
  $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
  $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
  return '"' + $escaped + '"'
}

function Stop-IfRunning([string]$Name) {
  if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {
    Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
    (Get-Service -Name $Name).WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
  }
}

# Create the service, or update its command line, then start it.
function Set-ServiceCommand([string]$Name, [string]$Display, [string]$CommandLine) {
  if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {
    Stop-IfRunning $Name
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
    $result = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $CommandLine }
    if ($result.ReturnValue -ne 0) { throw "Failed to update service $Name (code $($result.ReturnValue))" }
  } else {
    New-Service -Name $Name -DisplayName $Display -BinaryPathName $CommandLine -StartupType Automatic | Out-Null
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

function Write-SecretFile([string]$Path, [string]$Value) {
  $dir = Split-Path -Parent $Path
  if ($dir) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
  $tmp = Join-Path $dir (".tmp-" + [guid]::NewGuid().ToString("N"))
  try {
    [IO.File]::WriteAllText($tmp, $Value)
    Move-Item -LiteralPath $tmp -Destination $Path -Force
  } finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
  }
}

function Cleanup-TempArtifacts {
  if (Test-Path $InstallDir) {
    Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -like ".download-*" -or $_.Name -like ".cm-update-*" -or $_.Name -like ".tmp-*" } |
      ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

function Remove-InstallDirIfEmpty {
  if ((Test-Path $InstallDir) -and -not (Get-ChildItem -LiteralPath $InstallDir -Force)) {
    Remove-Item -LiteralPath $InstallDir -Force
  }
}

# ---------- Server ----------

function Install-Server([string]$ListenAddr, [string]$Dir, [string]$Ver) {
  # Reinstall keeps the existing listen address and data directory.
  $existing = Get-ServiceCommand $ServerService
  if (-not $ListenAddr -and $existing -match '-listen "([^"]*)"') { $ListenAddr = $Matches[1] }
  if (-not $Dir -and $existing -match '-data-dir "([^"]*)"') { $Dir = $Matches[1] }
  if (-not $ListenAddr) { $ListenAddr = ":25012" }
  if (-not $Dir) { $Dir = Join-Path $InstallDir "data" }
  $Ver = Resolve-Version $Ver
  $stateFile = Join-Path $Dir "state.json"
  $password = ""
  if (-not (Test-Path $stateFile)) {
    $password = [guid]::NewGuid().ToString("N").Substring(0, 24)
  }
  New-Item -ItemType Directory -Path $Dir -Force | Out-Null
  Stop-IfRunning $ServerService
  Install-Binary "server" $Ver

  $cmd = "{0} -listen {1} -data-dir {2}" -f (Quote (Get-BinaryPath "server")), (Quote $ListenAddr), (Quote $Dir)
  if ($password) {
    Set-ServiceCommand $ServerService "CyberMonitor Server" ("{0} -admin-pass {1}" -f $cmd, (Quote $password))
    # After the first start writes state.json, drop the plain-text password from the service.
    for ($i = 0; $i -lt 30 -and -not (Test-Path $stateFile); $i++) { Start-Sleep -Seconds 1 }
  }
  Set-ServiceCommand $ServerService "CyberMonitor Server" $cmd

  $port = $ListenAddr.Split(":")[-1]
  $raw = ""
  if (Test-Path $stateFile) { $raw = Get-Content -LiteralPath $stateFile -Raw }
  Write-Host ""
  Write-Host "CyberMonitor Server $Ver installed and started"
  Write-Host "  Status page: http://<server-ip>:$port/"
  if ($raw -match '"admin_path"\s*:\s*"([^"]+)"') { Write-Host ("  Admin:       http://<server-ip>:{0}/{1}" -f $port, $Matches[1].TrimStart("/")) }
  if ($raw -match '"admin_user"\s*:\s*"([^"]+)"') { Write-Host ("  Username:    {0}" -f $Matches[1]) }
  if ($password) { Write-Host "  Password:    $password (shown once; change it after signing in)" }
  Write-Host "  Data dir:    $Dir"
}

function Uninstall-Server([bool]$Keep) {
  $dataDir = Join-Path $InstallDir "data"
  $existing = Get-ServiceCommand $ServerService
  if ($existing -match '-data-dir "([^"]*)"') { $dataDir = $Matches[1] }
  Remove-ServiceIfExists $ServerService
  Cleanup-TempArtifacts
  Remove-Item -LiteralPath (Get-BinaryPath "server") -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath ((Get-BinaryPath "server") + ".backup") -Force -ErrorAction SilentlyContinue
  if ($Keep) {
    Write-Host "Data directory kept: $dataDir"
  } elseif ($dataDir -eq (Join-Path $InstallDir "data")) {
    Remove-Item -LiteralPath $dataDir -Recurse -Force -ErrorAction SilentlyContinue
  } else {
    Write-Host "Custom data directory not removed: $dataDir"
  }
  Remove-InstallDirIfEmpty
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
      New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
      Protect-InstallDir
      $tmpExe = Join-Path $InstallDir (".smartmontools-setup-" + [guid]::NewGuid().ToString("N") + ".exe")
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

function Install-Agent([string]$Url, [string]$Token, [string]$Id, [string]$Iface, [bool]$NoUpdate, [string]$Ver) {
  $Url = "$Url".Trim()
  if (-not $Url) {
    $existing = Get-ServiceCommand $AgentService
    if ($existing -match '--server-url "([^"]*)"') { $Url = $Matches[1].Trim() }
  }
  $Url = $Url.TrimEnd("/")
  if (-not $Url) { throw "-ServerUrl is required." }
  if (-not $Token) { throw "-AgentToken is required." }
  if ($Id) {
    $Id = Normalize-NodeId $Id
  } elseif (Test-Path $NodeIdFile) {
    $rawId = Get-Content -LiteralPath $NodeIdFile -Raw
    if ($null -ne $rawId) {
      $fileId = $rawId.TrimStart([char]0xFEFF).Trim()
      if ($fileId) { $Id = Normalize-NodeId $fileId }
    }
  }
  if (-not $Id) { $Id = "node-" + [guid]::NewGuid().ToString("N").Substring(0, 16) }
  $Ver = Resolve-Version $Ver

  $nodeToken = Register-AgentNode $Url $Token $Id

  Stop-IfRunning $AgentService
  Install-Binary "agent" $Ver
  Ensure-Smartmontools
  Protect-InstallDir
  Write-SecretFile $NodeIdFile $Id
  Write-SecretFile $TokenFile $nodeToken

  $cmd = "{0} --server-url {1} --node-id-file {2} --agent-token-file {3}" -f `
    (Quote (Get-BinaryPath "agent")), (Quote $Url), (Quote $NodeIdFile), (Quote $TokenFile)
  if ($Iface) { $cmd += " --net-iface " + (Quote $Iface) }
  if ($NoUpdate) { $cmd += " --disable-update" }
  Set-ServiceCommand $AgentService "CyberMonitor Agent" $cmd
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
  if (-not $Url -and $existing -match '--server-url "([^"]*)"') {
    $Url = $Matches[1].Trim()
  }
  $Url = $Url.TrimEnd("/")
  if (-not $Url) { throw "-ServerUrl is required (no installed Agent configuration found)." }

  if (-not ((Test-Path (Get-BinaryPath "agent")) -and (Get-Service -Name $AgentService -ErrorAction SilentlyContinue))) {
    Install-Agent $Url $Token $Id $Iface $NoUpdate $Ver
    return
  }

  $nodeToken = Register-AgentNode $Url $Token $Id

  Stop-IfRunning $AgentService
  Protect-InstallDir
  Write-SecretFile $NodeIdFile $Id
  Write-SecretFile $TokenFile $nodeToken

  $curUrl = ""
  if ($existing -match '--server-url "([^"]*)"') { $curUrl = $Matches[1].Trim() }
  $curIface = ""
  if ($existing -match '--net-iface "([^"]*)"') { $curIface = $Matches[1] }
  $curNoUpdate = ($existing -match '(?:^|\s)--disable-update(?:\s|$)')
  $curNodeIdFile = ""
  if ($existing -match '--node-id-file "([^"]*)"') { $curNodeIdFile = $Matches[1] }
  $curTokenFile = ""
  if ($existing -match '--agent-token-file "([^"]*)"') { $curTokenFile = $Matches[1] }
  $hasExplicitNodeId = ($existing -match '(?:^|\s)--?node-id(?:\s|=)')

  $Iface = "$Iface".Trim()
  $effectiveIface = if ($Iface) { $Iface } else { $curIface }
  $effectiveNoUpdate = ($NoUpdate -or $curNoUpdate)
  $needUpdate = ($Url -ne $curUrl) -or
    ($Iface -and $Iface -ne $curIface) -or
    ($NoUpdate -and -not $curNoUpdate) -or
    ($curNodeIdFile -ne $NodeIdFile) -or
    ($curTokenFile -ne $TokenFile) -or
    $hasExplicitNodeId

  if ($needUpdate) {
    $cmd = "{0} --server-url {1} --node-id-file {2} --agent-token-file {3}" -f `
      (Quote (Get-BinaryPath "agent")), (Quote $Url), (Quote $NodeIdFile), (Quote $TokenFile)
    if ($effectiveIface) { $cmd += " --net-iface " + (Quote $effectiveIface) }
    if ($effectiveNoUpdate) { $cmd += " --disable-update" }
    Set-ServiceCommand $AgentService "CyberMonitor Agent" $cmd
  } else {
    Start-Service -Name $AgentService
  }
  Write-Host ""
  Write-Host "CyberMonitor Agent reconnected and restarted"
  Write-Host "  Node ID: $Id"
}

function Uninstall-Agent {
  Remove-ServiceIfExists $AgentService
  Cleanup-TempArtifacts
  foreach ($f in @((Get-BinaryPath "agent"), ((Get-BinaryPath "agent") + ".backup"), $NodeIdFile, $TokenFile)) {
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
  }
  Remove-InstallDirIfEmpty
  Write-Host "CyberMonitor Agent uninstalled"
}

# ---------- Upgrade ----------

function Upgrade-Component([string]$Type, [string]$Name, [string]$Ver) {
  if (-not (Test-Path (Get-BinaryPath $Type))) { throw "CyberMonitor $Type is not installed." }
  if (-not (Get-Service -Name $Name -ErrorAction SilentlyContinue)) { throw "Windows service $Name is not registered; run install-$Type instead." }
  $Ver = Resolve-Version $Ver
  Stop-IfRunning $Name
  Install-Binary $Type $Ver
  if ($Type -eq "agent") { Ensure-Smartmontools }
  Start-Service -Name $Name
  Write-Host "CyberMonitor $Type upgraded to $Ver"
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
    "1" { Install-Server (Read-Host "Listen address [:25012]") (Read-Host "Data directory [$InstallDir\data]") "" }
    "2" {
      Install-Agent (Read-Host "Server URL (e.g. http://1.2.3.4:25012)") (Read-Host "Agent token") (Read-Host "Node ID (optional, enter existing ID to reconnect)") "" $false ""
    }
    "3" { Upgrade-Component "server" $ServerService "" }
    "4" { Upgrade-Component "agent" $AgentService "" }
    "5" { Uninstall-Server ((Read-Host "Keep data directory? [y/N]") -match '^[Yy]') }
    "6" { Uninstall-Agent }
    "7" {
      $existing = Get-ServiceCommand $AgentService
      $defaultUrl = ""
      if ($existing -match '--server-url "([^"]*)"') { $defaultUrl = $Matches[1].Trim() }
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
        "  one-click.ps1 install-server   [-Listen :25012] [-DataDir DIR] [-Version V]"
        "  one-click.ps1 install-agent    -ServerUrl URL -AgentToken TOKEN [-NodeId ID] [-NetIface IFACE] [-DisableUpdate] [-Version V]"
        "  one-click.ps1 reconnect-agent  -NodeId ID -AgentToken TOKEN [-ServerUrl URL] [-NetIface IFACE] [-DisableUpdate] [-Version V]"
        "  one-click.ps1 upgrade-server   [-Version V]"
        "  one-click.ps1 upgrade-agent    [-Version V]"
        "  one-click.ps1 uninstall-server [-KeepData]"
        "  one-click.ps1 uninstall-agent"
      ) | ForEach-Object { Write-Host $_ }
    }
  }
}
