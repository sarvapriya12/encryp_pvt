# Installs Encrypp on Windows. In PowerShell or cmd:
#
#   curl.exe -fsSL https://oss.encrypp.com/install.ps1 | powershell -NoProfile -ExecutionPolicy Bypass -Command -
#
# It downloads the archive for this computer, checks its SHA-256 against the
# published list, installs `encrypp` (the app) and `encrypp-inv` (the scanner for
# scripts and CI) and adds the folder to your user PATH. Then `Encrypp` opens the app.
#
# Settings by environment variable: ENCRYP_BASE_URL (where the files are),
# ENCRYP_INSTALL_DIR (where to install), ENCRYP_NO_PATH=1 (leave PATH alone).
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

function Fail($msg) { [Console]::Error.WriteLine("Encrypp install failed: $msg"); exit 1 }

$base = $env:ENCRYP_BASE_URL; if (-not $base) { $base = '__BASE_URL__' }
$base = $base.TrimEnd('/')
if ($base -like '__*' -or $base -like '*.invalid*') { Fail 'no download host is set; set ENCRYP_BASE_URL=https://your-host' }
$dest = $env:ENCRYP_INSTALL_DIR; if (-not $dest) { $dest = Join-Path $env:LOCALAPPDATA 'Encrypp\bin' }

$cpu = $env:PROCESSOR_ARCHITEW6432; if (-not $cpu) { $cpu = $env:PROCESSOR_ARCHITECTURE }
switch ($cpu) {
    'AMD64' { $arch = 'amd64' }
    'ARM64' { $arch = 'arm64' }
    default { Fail "unsupported processor '$cpu'" }
}
$file = "encrypp_windows_$arch.zip"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('encrypp-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $tmp | Out-Null
try {
    Write-Host "Downloading Encrypp for windows/$arch ..."
    try {
        Invoke-WebRequest -UseBasicParsing "$base/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS')
        Invoke-WebRequest -UseBasicParsing "$base/$file" -OutFile (Join-Path $tmp $file)
    } catch { Fail "cannot download from $base ($($_.Exception.Message))" }

    $want = $null
    foreach ($line in Get-Content (Join-Path $tmp 'SHA256SUMS')) {
        $p = $line -split '\s+', 2
        if ($p.Count -eq 2 -and $p[1].Trim() -eq $file) { $want = $p[0].ToLower() }
    }
    if (-not $want) { Fail "$file is not in the published checksum list" }
    $got = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $file)).Hash.ToLower()
    if ($got -ne $want) { Fail 'the download does not match its checksum; nothing was installed' }

    Expand-Archive -Force (Join-Path $tmp $file) (Join-Path $tmp 'x')
    New-Item -ItemType Directory -Force $dest | Out-Null
    foreach ($c in 'encrypp.exe', 'encrypp-inv.exe') {
        $src = Join-Path $tmp "x\$c"
        if (-not (Test-Path $src)) { Fail "the archive has no $c" }
        try { Copy-Item -Force $src (Join-Path $dest $c) } catch { Fail "cannot write $dest\$c (is Encrypp open? close it and run this again)" }
    }
    # The short name: a copy of the app, so both commands always run the same version.
    try { Copy-Item -Force (Join-Path $tmp 'x\encrypp.exe') (Join-Path $dest 'encrp.exe') } catch { Fail "cannot write $dest\encrp.exe (is Encrypp open? close it and run this again)" }
} finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }

Write-Host "Installed to $dest"
if ($env:ENCRYP_NO_PATH -eq '1') { exit 0 }
$user = [Environment]::GetEnvironmentVariable('Path', 'User')
# One line per branch: PowerShell stops silently on a multi-line if/else read from a pipe.
$have = (($user -split ';') -contains $dest)
if (-not $have) { [Environment]::SetEnvironmentVariable('Path', (($user.TrimEnd(';') + ';' + $dest).TrimStart(';')), 'User') }
if ($have) { Write-Host 'Type: encrypp (or encrp)' }
if (-not $have) { Write-Host 'Added it to your PATH. Open a new terminal, then type: encrypp (or encrp)' }
