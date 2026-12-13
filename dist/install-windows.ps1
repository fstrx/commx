# Installs commx for the current user (no admin needed): copies the programs,
# starts commxd hidden at logon, adds commx to PATH and the Start menu, and
# optionally sets up Tor.
#
#   Double-click install.cmd, install-with-tor.cmd or uninstall.cmd, or:
#   powershell -ExecutionPolicy Bypass -File install-windows.ps1 [options]
#
#   -Tor          Download the Tor Expert Bundle from torproject.org, check it
#                 against the SHA-256 pinned below, and run commxd in Tor mode.
#   -NoTor        Switch back to direct mode (Tor stays on disk until -Uninstall).
#                 With neither, an upgrade keeps whatever mode was set before.
#   -TorBundle    Use a Tor Expert Bundle .tar.gz you already downloaded
#                 (it still has to match the pinned SHA-256).
#   -TorVersion / -TorSha256
#                 Use another Tor release: give both, with the SHA-256 from that
#                 release's sha256sums-signed-build.txt on dist.torproject.org.
#   -From         Folder holding commxd.exe and commx.exe (default: this folder).
#   -NoStart      Install, but don't start commxd now.
#   -Uninstall    Remove commx. Saved aliases are kept (see the message at the end).
param(
    [string]$From = $PSScriptRoot,
    [switch]$Tor,
    [switch]$NoTor,
    [string]$TorBundle,
    [string]$TorVersion,
    [string]$TorSha256,
    [switch]$NoStart,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue" # the progress bar makes downloads crawl in PowerShell 5

# Tor Expert Bundle, Windows x86_64. Hash from the Tor Project's
# sha256sums-signed-build.txt for this release. archive.torproject.org keeps
# every release, so this URL doesn't go away when a newer Tor comes out.
$PinnedTorVersion = "16.0.4"
$PinnedTorSha256 = "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9"

$root = Join-Path $env:LOCALAPPDATA "commx"
$bin = Join-Path $root "bin"
$torDir = Join-Path $root "tor"
$webDir = Join-Path $root "web"
$dataDir = Join-Path $env:APPDATA "commx"
$startupLnk = Join-Path ([Environment]::GetFolderPath("Startup")) "commxd.lnk"
$menuLnk = Join-Path ([Environment]::GetFolderPath("Programs")) "commx.lnk"

function Say([string]$text) { Write-Host "commx: $text" }

function Stop-Commxd {
    $session = (Get-Process -Id $PID).SessionId
    $running = Get-Process -Name commxd -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session }
    if ($running) {
        Say "stopping the running commxd (any live rooms end, as on any node drop)"
        $running | Stop-Process -Force
        $running | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
    }
}

function Remove-FromPath([string]$dir) {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($userPath) {
        $kept = ($userPath -split ";" | Where-Object { $_ -and $_ -ne $dir }) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $kept, "User")
    }
}

function Find-TorExe {
    if (-not (Test-Path $torDir)) { return $null }
    Get-ChildItem -Path $torDir -Filter tor.exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
}

if ($Uninstall) {
    Stop-Commxd
    foreach ($f in $startupLnk, $menuLnk) { if (Test-Path $f) { Remove-Item $f -Force } }
    foreach ($d in $bin, $torDir, $webDir) { if (Test-Path $d) { Remove-Item $d -Recurse -Force } }
    if ((Test-Path $root) -and -not (Get-ChildItem $root -Force)) { Remove-Item $root -Force }
    Remove-FromPath $bin
    Say "uninstalled."
    if (Test-Path $dataDir) {
        Say "your saved aliases are still in $dataDir (encrypted with your passphrase)."
        Say "to remove those too, delete that folder."
    }
    return
}

if ($Tor -and $NoTor) { throw "-Tor and -NoTor can't both be given" }
if ([bool]$TorVersion -ne [bool]$TorSha256) { throw "-TorVersion and -TorSha256 go together" }
foreach ($exe in "commxd.exe", "commx.exe") {
    if (-not (Test-Path (Join-Path $From $exe))) { throw "$exe not found in $From (use -From <folder>)" }
}

# Tor mode: asked for, or kept from the last install.
$useTor = $Tor
if (-not $Tor -and -not $NoTor -and (Test-Path $startupLnk)) {
    $old = (New-Object -ComObject WScript.Shell).CreateShortcut($startupLnk).Arguments
    $useTor = $old -match "(^|\s)--tor(\s|$)"
}

Stop-Commxd

# Programs, and the browser client if this package has it (for commxd --web).
New-Item -ItemType Directory -Force -Path $bin | Out-Null
foreach ($exe in "commxd.exe", "commx.exe") {
    $target = Join-Path $bin $exe
    Copy-Item (Join-Path $From $exe) $target -Force
    # Downloaded zips mark their files as "from the internet"; without this,
    # Windows stops commxd at every logon to ask whether to run it.
    Unblock-File $target
}
$webSrc = Join-Path $From "web"
if (Test-Path $webSrc) {
    if (Test-Path $webDir) { Remove-Item $webDir -Recurse -Force }
    Copy-Item $webSrc $webDir -Recurse
}

if ($useTor) {
    $version = if ($TorVersion) { $TorVersion } else { $PinnedTorVersion }
    $sha256 = if ($TorSha256) { $TorSha256.ToLower() } else { $PinnedTorSha256 }
    $marker = Join-Path $torDir "commx-tor-version.txt"
    $have = if (Test-Path $marker) { (Get-Content $marker -Raw).Trim() } else { "" }
    if ($have -ne $version -or -not (Find-TorExe)) {
        $tar = Join-Path $env:SystemRoot "System32\tar.exe"
        if (-not (Test-Path $tar)) { throw "tar.exe not found: Tor setup needs Windows 10 (1803) or later" }
        $name = "tor-expert-bundle-windows-x86_64-$version.tar.gz"
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ("commx-" + [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $tmp | Out-Null
        try {
            if ($TorBundle) {
                $archive = (Resolve-Path $TorBundle).Path
            } else {
                $archive = Join-Path $tmp $name
                $url = "https://archive.torproject.org/tor-package-archive/torbrowser/$version/$name"
                Say "downloading Tor $version from torproject.org (about 23 MB)"
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                Invoke-WebRequest -Uri $url -OutFile $archive -UseBasicParsing
            }
            $got = (Get-FileHash -Algorithm SHA256 $archive).Hash.ToLower()
            if ($got -ne $sha256) {
                throw "Tor bundle checksum mismatch: expected $sha256, got $got. Not installing it."
            }
            Say "Tor bundle checksum OK"
            if (Test-Path $torDir) { Remove-Item $torDir -Recurse -Force }
            New-Item -ItemType Directory -Path $torDir | Out-Null
            & $tar -xzf $archive -C $torDir
            if ($LASTEXITCODE -ne 0) { throw "couldn't unpack the Tor bundle" }
            Set-Content -Path $marker -Value $version
        } finally {
            Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    $torExe = Find-TorExe
    if (-not $torExe) { throw "tor.exe not found after unpacking the Tor bundle" }
    $daemonArgs = "--detach --tor --tor-bin `"$($torExe.FullName)`""
} else {
    $daemonArgs = "--detach"
}

$shell = New-Object -ComObject WScript.Shell

# Start the daemon at logon, hidden.
$lnk = $shell.CreateShortcut($startupLnk)
$lnk.TargetPath = Join-Path $bin "commxd.exe"
$lnk.Arguments = $daemonArgs
$lnk.WorkingDirectory = $bin
$lnk.WindowStyle = 7
$lnk.Save()

# Start menu entry for the client, in Windows Terminal when it's installed.
$client = Join-Path $bin "commx.exe"
$menu = $shell.CreateShortcut($menuLnk)
$wt = Get-Command wt.exe -ErrorAction SilentlyContinue
if ($wt) {
    $menu.TargetPath = $wt.Source
    $menu.Arguments = "`"$client`""
} else {
    $menu.TargetPath = $client
    $menu.Arguments = ""
}
$menu.WorkingDirectory = $bin
$menu.IconLocation = "$client,0"
$menu.Description = "commx: private, ephemeral chat"
$menu.Save()

# Put commx on the user's PATH, for new terminals and this one.
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not (($userPath -split ";") -contains $bin)) {
    $newPath = if ($userPath) { "$userPath;$bin" } else { $bin }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
}
if (-not (($env:Path -split ";") -contains $bin)) { $env:Path = "$env:Path;$bin" }

if (-not $NoStart) {
    Start-Process (Join-Path $bin "commxd.exe") -ArgumentList $daemonArgs -WindowStyle Hidden
}

Say "installed to $bin"
if ($useTor) {
    Say "Tor mode is on. The first start takes about 15-30 s to reach the Tor network,"
    Say "and a new room's onion address can take up to a minute before friends can join."
} else {
    Say "direct mode. Windows Firewall may ask once whether commxd can accept connections:"
    Say "allow it on private networks so friends can join your rooms."
}
Say "open commx from the Start menu, or run: commx"
