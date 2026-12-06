<#
  Lynx-Edge installer for Windows (G8YTZ)

  Installs or updates Lynx-Edge as a Windows service that starts at boot:
    - Python packages (FastAPI, uvicorn), installing Python 3.12 if none is found
    - ffmpeg with SRT and Quick Sync (gyan.dev full build) if a suitable one isn't found
    - TSDuck, for SRT copies exactly as transmitted (both programmes, EPG, NIT, time)
    - NSSM, to run Lynx-Edge as a service (LocalSystem, automatic start, restart on exit)
    - Windows Firewall rules for the web GUI and the SRT tap
  Safe to run again: it updates the program files and keeps your lynx_edge_config.json.

  Run from an elevated PowerShell in the unzipped folder:
      powershell -ExecutionPolicy Bypass -File .\install.ps1
  or straight from GitHub:
      irm https://raw.githubusercontent.com/G8YTZ/Lynx-Edge/main/install.ps1 | iex

  Options:
      -InstallDir C:\Lynx-Edge   where Lynx-Edge lives (default)
      -GuiPort 8081              web GUI port (default: keep the config's value)
      -SrtPort 9000              SRT tap port (default: keep the config's value)
      -Uninstall                 remove the service and firewall rules (files are kept)
#>
param(
    [string]$InstallDir = "C:\Lynx-Edge",
    [int]$GuiPort = 0,
    [int]$SrtPort = 0,
    [string]$ServiceName = "Lynx-Edge",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoZip = "https://github.com/G8YTZ/Lynx-Edge/archive/refs/heads/main.zip"
# gyan.dev now publishes its full build as .7z only, so: the full build as a
# .zip from Gyan's GitHub releases, else the essentials .zip (which has SRT too).
$FfmpegRelease = "https://api.github.com/repos/GyanD/codexffmpeg/releases/latest"
$FfmpegZipFallback = "https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip"
$NssmZip = "https://nssm.cc/release/nssm-2.24.zip"
$PythonExe = "https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe"
$AppFiles = @("lynx_edge.py", "index.html", "lynx_edge_config.example.json", "start_lynx_edge.bat", "README.md")

# Run a native program without PowerShell 5.1 treating its stderr as a fatal error
# (a plain $args function, so flags such as -e or -m pass straight through to the program)
function N {
    $exe = $args[0]
    $rest = @(); if ($args.Count -gt 1) { $rest = $args[1..($args.Count - 1)] }
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { $out = & $exe @rest 2>&1 | Out-String } finally { $ErrorActionPreference = $old }
    return $out
}

function Set-Prop($obj, $name, $value) {
    $obj | Add-Member -NotePropertyName $name -NotePropertyValue $value -Force
}

function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Red }
function Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "    $msg" -ForegroundColor Yellow }

# ------------------------------------------------------------------ admin
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
         ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    Write-Host "Please run this from PowerShell opened as Administrator (or over SSH as an admin user)." -ForegroundColor Yellow
    return
}

function Find-Nssm {
    $local = Join-Path $InstallDir "nssm.exe"
    if (Test-Path $local) { return $local }
    $cmd = Get-Command nssm.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

# ------------------------------------------------------------------ uninstall
if ($Uninstall) {
    Step "Removing the $ServiceName service and firewall rules"
    $nssm = Find-Nssm
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        if ($nssm) { N $nssm stop $ServiceName | Out-Null; N $nssm remove $ServiceName confirm | Out-Null }
        else { Stop-Service $ServiceName -Force; N sc.exe delete $ServiceName | Out-Null }
        Ok "Service removed"
    } else { Ok "No service to remove" }
    Get-NetFirewallRule -DisplayName "Lynx-Edge *" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Ok "Firewall rules removed. Files in $InstallDir are kept; delete the folder if you no longer want them."
    return
}

Write-Host "Lynx-Edge installer" -ForegroundColor Red

# ------------------------------------------------------------------ program files
Step "Program files"
$src = $PSScriptRoot
if (-not $src -or -not (Test-Path (Join-Path $src "lynx_edge.py"))) {
    # run via irm | iex: fetch the repository
    $tmp = Join-Path $env:TEMP "lynx-edge-src"
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    Invoke-WebRequest $RepoZip -OutFile "$tmp.zip"
    Expand-Archive "$tmp.zip" $tmp -Force
    $src = (Get-ChildItem $tmp -Directory | Select-Object -First 1).FullName
    Ok "Downloaded the latest Lynx-Edge from GitHub"
}
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$sameDir = (Resolve-Path $src).Path.TrimEnd('\') -ieq (Resolve-Path $InstallDir).Path.TrimEnd('\')
if (-not $sameDir) {
    foreach ($f in $AppFiles) {
        $p = Join-Path $src $f
        if (Test-Path $p) { Copy-Item $p $InstallDir -Force }
    }
}
Ok "Lynx-Edge files are in $InstallDir"

# ------------------------------------------------------------------ Python
function Find-Python {
    $cands = @()
    $py = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($py) {
        $cands += (N $py.Source -3 -c "import sys;print(sys.executable)").Trim()
    }
    Get-Command python.exe -All -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notmatch "WindowsApps" } | ForEach-Object { $cands += $_.Source }
    $cands += Get-ChildItem "C:\Program Files\Python3*\python.exe", "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" `
        -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | ForEach-Object FullName
    foreach ($c in $cands) {
        if ($c -and (Test-Path $c)) {
            $v = (N $c -c "import sys;print(sys.version_info[0]*100+sys.version_info[1])").Trim()
            $n = 0
            if ([int]::TryParse($v, [ref]$n) -and $n -ge 309) { return $c }
        }
    }
    return $null
}

Step "Python"
$python = Find-Python
if (-not $python) {
    Warn "No Python 3.9 or later found: installing Python 3.12 for all users"
    $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($winget) {
        N $winget.Source install --id Python.Python.3.12 -e --scope machine --silent `
            --accept-package-agreements --accept-source-agreements | Out-Null
    }
    $python = Find-Python
    if (-not $python) {
        $exe = Join-Path $env:TEMP "python-installer.exe"
        Invoke-WebRequest $PythonExe -OutFile $exe
        Start-Process $exe -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0" -Wait
        $python = Find-Python
    }
    if (-not $python) { throw "Python could not be installed. Install Python 3.12 from python.org, then run this again." }
}
Ok "Using $python"
if ($python -match "\\AppData\\") {
    Warn "That's a per-user Python install. It works under the LocalSystem service, but an all-users install is tidier."
}
$pipOut = N $python -m pip install --upgrade --quiet --disable-pip-version-check fastapi uvicorn
if ($LASTEXITCODE -ne 0) { Write-Host $pipOut; throw "pip could not install fastapi and uvicorn" }
Ok "FastAPI and uvicorn installed"

# ------------------------------------------------------------------ config
$cfgPath = Join-Path $InstallDir "lynx_edge_config.json"
if (-not (Test-Path $cfgPath)) {
    Copy-Item (Join-Path $InstallDir "lynx_edge_config.example.json") $cfgPath
    Ok "Created lynx_edge_config.json from the example"
}
$cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json

# ------------------------------------------------------------------ ffmpeg
function Test-Ffmpeg($path) {
    if (-not $path -or -not (Test-Path $path)) { return $false }
    $protocols = N $path -hide_banner -protocols
    return ($protocols -match "\bsrt\b")
}

Step "ffmpeg"
$ffmpeg = $null
$cands = @($cfg.ffmpeg, "C:\ffmpeg\bin\ffmpeg.exe")
$cmd = Get-Command ffmpeg.exe -ErrorAction SilentlyContinue
if ($cmd) { $cands += $cmd.Source }
foreach ($c in $cands) { if (Test-Ffmpeg $c) { $ffmpeg = $c; break } }
if (-not $ffmpeg) {
    if (Test-Path "C:\ffmpeg") {
        Warn "C:\ffmpeg exists but has no ffmpeg with SRT: installing to C:\ffmpeg-lynx instead"
        $ffDir = "C:\ffmpeg-lynx"
    } else { $ffDir = "C:\ffmpeg" }
    $zip = Join-Path $env:TEMP "ffmpeg.zip"; $tmp = Join-Path $env:TEMP "ffmpeg-tmp"
    $url = $null
    try {
        $rel = Invoke-RestMethod $FfmpegRelease -Headers @{ "User-Agent" = "Lynx-Edge-installer" }
        $asset = $rel.assets | Where-Object { $_.name -like "*full_build.zip" -and $_.name -notlike "*shared*" } | Select-Object -First 1
        if ($asset) { $url = $asset.browser_download_url }
    } catch { }
    if ($url) { Warn "Downloading the gyan.dev full build, $($rel.tag_name) (about 200 MB)..." }
    else { $url = $FfmpegZipFallback; Warn "Downloading the gyan.dev essentials build (about 110 MB)..." }
    Invoke-WebRequest $url -OutFile $zip
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    Expand-Archive $zip $tmp -Force
    Move-Item (Get-ChildItem $tmp -Directory | Select-Object -First 1).FullName $ffDir
    Remove-Item $zip, $tmp -Recurse -Force -ErrorAction SilentlyContinue
    $ffmpeg = Join-Path $ffDir "bin\ffmpeg.exe"
    if (-not (Test-Ffmpeg $ffmpeg)) { throw "Downloaded ffmpeg doesn't report SRT support" }
}
Ok "Using $ffmpeg"
$encoders = N $ffmpeg -hide_banner -encoders
if ($encoders -match "h264_qsv") { Ok "Quick Sync encoders available" }
else { Warn "No Quick Sync (h264_qsv) in this ffmpeg: choose 'H.264 software' for RTMP outputs" }

# ------------------------------------------------------------------ TSDuck
# The SRT copies go through TSDuck bit for bit (both programmes, the EPG, NIT
# and time). Without it Lynx-Edge still runs, but ffmpeg repackages the copies.
Step "TSDuck"
function Test-Tsp($p) {
    if (-not $p -or -not (Test-Path $p)) { return $false }
    return ((N $p --version) -match "TSDuck")
}
$tsp = $null
$tspCands = @($cfg.tsp, "C:\Program Files\TSDuck\bin\tsp.exe")
$cmd = Get-Command tsp.exe -ErrorAction SilentlyContinue
if ($cmd) { $tspCands += $cmd.Source }
foreach ($c in $tspCands) { if (Test-Tsp $c) { $tsp = $c; break } }
if (-not $tsp) {
    $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($winget) {
        N $winget.Source install --id TSDuck.TSDuck -e --silent --accept-package-agreements --accept-source-agreements | Out-Null
    }
    if (Test-Tsp "C:\Program Files\TSDuck\bin\tsp.exe") { $tsp = "C:\Program Files\TSDuck\bin\tsp.exe" }
}
if (-not $tsp) {
    try {
        $rel = Invoke-RestMethod "https://api.github.com/repos/tsduck/tsduck/releases/latest" -Headers @{ "User-Agent" = "Lynx-Edge" }
        $asset = $rel.assets | Where-Object { $_.name -match '^TSDuck-Win64-[\d.-]+\.exe$' } | Select-Object -First 1
        if ($asset) {
            $exe = Join-Path $env:TEMP $asset.name
            Invoke-WebRequest $asset.browser_download_url -OutFile $exe
            Start-Process $exe -ArgumentList "/S" -Wait
            if (Test-Tsp "C:\Program Files\TSDuck\bin\tsp.exe") { $tsp = "C:\Program Files\TSDuck\bin\tsp.exe" }
        }
    } catch { }
}
if ($tsp) {
    Ok "Using $tsp"
    Set-Prop $cfg "tsp" $tsp
} else {
    Warn "TSDuck could not be installed: SRT copies will be repackaged by ffmpeg (one programme, no EPG). Install it from https://tsduck.io and run this again."
}

# ------------------------------------------------------------------ write config
Set-Prop $cfg "ffmpeg" $ffmpeg
if ($GuiPort -gt 0) { Set-Prop $cfg "http_port" $GuiPort }
if ($SrtPort -gt 0) { Set-Prop $cfg.input "port" $SrtPort }
$GuiPort = [int]$cfg.http_port
$SrtPort = [int]$cfg.input.port
$json = $cfg | ConvertTo-Json -Depth 10
[IO.File]::WriteAllText($cfgPath, $json, (New-Object Text.UTF8Encoding $false))
Ok "Config: GUI port $GuiPort, SRT tap port $SrtPort"

# ------------------------------------------------------------------ NSSM
Step "Service manager (NSSM)"
$nssm = Find-Nssm
if (-not $nssm) {
    try {
        $zip = Join-Path $env:TEMP "nssm.zip"; $tmp = Join-Path $env:TEMP "nssm-tmp"
        Invoke-WebRequest $NssmZip -OutFile $zip
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
        Expand-Archive $zip $tmp -Force
        Copy-Item (Get-ChildItem $tmp -Recurse -Filter nssm.exe | Where-Object { $_.FullName -match "win64" } |
                   Select-Object -First 1).FullName (Join-Path $InstallDir "nssm.exe")
        Remove-Item $zip, $tmp -Recurse -Force -ErrorAction SilentlyContinue
    } catch {
        Warn "nssm.cc didn't answer: trying winget"
        $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
        if ($winget) { N $winget.Source install --id NSSM.NSSM -e --silent --accept-package-agreements --accept-source-agreements | Out-Null }
    }
    $nssm = Find-Nssm
    if (-not $nssm) {
        $found = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages", "C:\Program Files\WinGet\Packages" `
            -Recurse -Filter nssm.exe -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match "win64" } | Select-Object -First 1
        if ($found) { Copy-Item $found.FullName (Join-Path $InstallDir "nssm.exe"); $nssm = Find-Nssm }
    }
    if (-not $nssm) { throw "NSSM could not be downloaded. Put nssm.exe (64-bit) in $InstallDir and run this again." }
}
Ok "Using $nssm"

# ------------------------------------------------------------------ port check
function Get-PortOwner($proto, $port) {
    if ($proto -eq "TCP") { $c = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue }
    else { $c = Get-NetUDPEndpoint -LocalPort $port -ErrorAction SilentlyContinue }
    if (-not $c) { return $null }
    $proc = Get-Process -Id ($c | Select-Object -First 1).OwningProcess -ErrorAction SilentlyContinue
    return $proc
}

# ------------------------------------------------------------------ service
Step "Windows service"
if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
    N $nssm stop $ServiceName | Out-Null
    Start-Sleep 2
    N $nssm set $ServiceName Application $python | Out-Null
    N $nssm set $ServiceName AppParameters "$InstallDir\lynx_edge.py" | Out-Null
    Ok "Updating the existing $ServiceName service"
} else {
    N $nssm install $ServiceName $python "$InstallDir\lynx_edge.py" | Out-Null
    Ok "Created the $ServiceName service"
}
N $nssm set $ServiceName AppDirectory $InstallDir | Out-Null
N $nssm set $ServiceName DisplayName "Lynx-Edge (SRT fan-out)" | Out-Null
N $nssm set $ServiceName Description "Receives the Lynx-Tx SRT tap and forwards it to RTMP and SRT outputs. G8YTZ." | Out-Null
N $nssm set $ServiceName Start SERVICE_AUTO_START | Out-Null
N $nssm set $ServiceName ObjectName LocalSystem | Out-Null
N $nssm set $ServiceName AppStdout "$InstallDir\service.log" | Out-Null
N $nssm set $ServiceName AppStderr "$InstallDir\service.log" | Out-Null
N $nssm set $ServiceName AppRotateFiles 1 | Out-Null
N $nssm set $ServiceName AppRotateBytes 1048576 | Out-Null

foreach ($chk in @(@("TCP", $GuiPort, "web GUI"), @("UDP", $SrtPort, "SRT tap"), @("UDP", 161, "SNMP agent (if you switch it on)"))) {
    $owner = Get-PortOwner $chk[0] $chk[1]
    if ($owner) {
        Warn ("{0} port {1} is already used by {2} (PID {3}). Lynx-Edge's {4} won't work until that's moved or stopped." -f `
              $chk[0], $chk[1], $owner.ProcessName, $owner.Id, $chk[2])
    }
}

N $nssm start $ServiceName | Out-Null

# ------------------------------------------------------------------ firewall
Step "Windows Firewall"
Get-NetFirewallRule -DisplayName "Lynx-Edge GUI", "Lynx-Edge SRT tap", "Lynx-Edge SRT listeners", "Lynx-Edge SNMP" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName "Lynx-Edge GUI" -Direction Inbound -Protocol TCP -LocalPort $GuiPort `
    -Profile Private, Domain -Action Allow | Out-Null
New-NetFirewallRule -DisplayName "Lynx-Edge SRT tap" -Direction Inbound -Protocol UDP -LocalPort $SrtPort `
    -Profile Private, Domain -Action Allow | Out-Null
New-NetFirewallRule -DisplayName "Lynx-Edge SRT listeners" -Direction Inbound -Protocol UDP -LocalPort "9100-9199" `
    -Profile Private, Domain -Action Allow | Out-Null
New-NetFirewallRule -DisplayName "Lynx-Edge SNMP" -Direction Inbound -Protocol UDP -LocalPort 161 `
    -Profile Private, Domain -Action Allow | Out-Null
Ok "Allowed TCP $GuiPort, UDP $SrtPort, UDP 9100-9199 (SRT listener outputs) and UDP 161 (SNMP, when switched on in Config) on private and domain networks"
$public = Get-NetConnectionProfile | Where-Object NetworkCategory -eq "Public"
if ($public) {
    Warn ("Network '{0}' is classed as Public, where these rules don't apply. To change it:" -f $public[0].InterfaceAlias)
    Warn ("  Set-NetConnectionProfile -InterfaceAlias '{0}' -NetworkCategory Private" -f $public[0].InterfaceAlias)
}

# ------------------------------------------------------------------ check
Step "Checking"
$up = $false
for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep 1
    try {
        $st = Invoke-RestMethod "http://127.0.0.1:$GuiPort/api/status" -TimeoutSec 2
        $up = $true; break
    } catch {}
}
$ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
       Where-Object { $_.IPAddress -notmatch "^(127\.|169\.254\.)" } | Select-Object -First 1).IPAddress
if ($up) {
    Ok ("Lynx-Edge v{0} is running" -f $st.version)
    Write-Host "`nOpen http://${ip}:$GuiPort to configure it." -ForegroundColor Green
    Write-Host "Point the Lynx-Tx SRT tap at ${ip}:$SrtPort (caller)." -ForegroundColor Green
} else {
    Warn "The service didn't answer on port $GuiPort. Check $InstallDir\service.log"
}
