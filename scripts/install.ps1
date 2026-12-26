# Installs Encrypp on Windows. In PowerShell (the command is ready to use in the
# same window, no new terminal needed):
#
#   irm https://oss.encrypp.com/install.ps1 | iex
#
# In cmd, or from a script, use the form that starts its own PowerShell (then the
# PATH change is for terminals opened afterwards):
#
#   curl.exe -fsSL https://oss.encrypp.com/install.ps1 | powershell -NoProfile -ExecutionPolicy Bypass -Command -
#
# It downloads the archive for this computer, checks that the checksum list is
# signed by the release key (when ssh-keygen is available), checks the archive's
# SHA-256 against that list, installs `encrypp` (the app) and `encrypp-inv` (the
# scanner for scripts and CI) and adds the folder to your user PATH, and to the
# PATH of the PowerShell window it runs in. Then `Encrypp` opens the app.
#
# Settings by environment variable: ENCRYP_BASE_URL (where the files are),
# ENCRYP_INSTALL_DIR (where to install), ENCRYP_NO_PATH=1 (leave PATH alone),
# ENCRYP_REQUIRE_SIGNATURE=1 (refuse to install when the signature cannot be checked).
#
# Everything runs inside functions that are removed at the end, so running it
# with `iex` leaves no variables or functions in your session, and a failure
# prints a message instead of closing your window.

# True when this PowerShell was started to run a script or a piped command (so it
# ends when the install ends); false when the install runs inside a window the
# person already has open.
function Test-OwnProcess {
    $own = $false
    foreach ($a in [Environment]::GetCommandLineArgs()) { if ($a -match '^-(f|file|c|command|ec|encodedcommand)$') { $own = $true } }
    return $own
}

function Install-EncryppCore {
    $ErrorActionPreference = 'Stop'

    # ---- the only part that changes for another product ----------------------
    $Product = 'Encrypp'
    $ArchivePrefix = 'encrypp'          # archives are <prefix>_windows_<arch>.zip
    $Binaries = 'encrypp.exe', 'encrypp-inv.exe'   # installed from every archive
    $ShortName = 'encrp.exe'            # a copy of the first binary under a short name
    $SignNamespace = 'encrypp-release'  # what SHA256SUMS.sig was signed for
    $Signers = '__SIGNERS__'            # trusted signers, "|" between entries; filled in at release time
    $DefaultBase = '__BASE_URL__'       # filled in at release time
    # ---------------------------------------------------------------------------
    $ProgressPreference = 'SilentlyContinue'
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {}

    function Fail($msg) { throw $msg }

    # The hash and the unzip use .NET, not Get-FileHash and Expand-Archive: those two
    # come from modules that PowerShell loads by itself, and that fails when the
    # module search path was set by another PowerShell (for example a PowerShell 7
    # parent, as on CI machines). .NET is always there.
    function Get-Sha256($path) {
        $sha = [Security.Cryptography.SHA256]::Create()
        $in = [IO.File]::OpenRead($path)
        try { return (($sha.ComputeHash($in) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $in.Dispose(); $sha.Dispose() }
    }

    $base = $env:ENCRYP_BASE_URL; if (-not $base) { $base = $DefaultBase }
    $base = $base.TrimEnd('/')
    if ($base -like '__*' -or $base -like '*.invalid*') { Fail 'no download host is set; set ENCRYP_BASE_URL=https://your-host' }
    $dest = $env:ENCRYP_INSTALL_DIR; if (-not $dest) { $dest = Join-Path $env:LOCALAPPDATA 'Encrypp\bin' }

    $cpu = $env:PROCESSOR_ARCHITEW6432; if (-not $cpu) { $cpu = $env:PROCESSOR_ARCHITECTURE }
    switch ($cpu) {
        'AMD64' { $arch = 'amd64' }
        'ARM64' { $arch = 'arm64' }
        default { Fail "unsupported processor '$cpu'" }
    }
    $file = "${ArchivePrefix}_windows_$arch.zip"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('encrypp-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force $tmp | Out-Null
    try {
        Write-Host "Downloading $Product for windows/$arch ..."
        try {
            Invoke-WebRequest -UseBasicParsing "$base/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS')
        } catch { Fail "cannot download from $base ($($_.Exception.Message))" }

        # The checksum list must be signed by the release key. A signature that is
        # missing or wrong stops the install whenever ssh-keygen can check it; without
        # ssh-keygen the installer says so and carries on, unless the signature is required.
        # (One line per branch: PowerShell stops silently on a multi-line if/else read from a pipe.)
        $noList = ($Signers -like '__*')
        $require = ($env:ENCRYP_REQUIRE_SIGNATURE -eq '1')
        $ssh = Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue
        if ($noList -and $require) { Fail 'ENCRYP_REQUIRE_SIGNATURE=1, but this copy of the installer has no signer list' }
        if ($noList) { Write-Host 'note: this copy of the installer has no signer list; only the checksum is checked.' }
        if ((-not $noList) -and (-not $ssh) -and $require) { Fail 'ENCRYP_REQUIRE_SIGNATURE=1, but ssh-keygen is not installed' }
        if ((-not $noList) -and (-not $ssh)) { Write-Host 'note: ssh-keygen is not installed, so only the checksum is checked, not the signature.' }
        if ((-not $noList) -and $ssh) {
            $sigPath = Join-Path $tmp 'SHA256SUMS.sig'
            try { Invoke-WebRequest -UseBasicParsing "$base/SHA256SUMS.sig" -OutFile $sigPath } catch { Fail "cannot download $base/SHA256SUMS.sig (the checksum list is not signed); nothing was installed" }
            $signersPath = Join-Path $tmp 'allowed_signers'
            [IO.File]::WriteAllText($signersPath, ((($Signers -split '\|') -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
            # The paths are quoted because a temporary folder can have a space in its name.
            $sshArgs = @('-Y', 'verify', '-f', "`"$signersPath`"", '-I', $SignNamespace, '-n', $SignNamespace, '-s', "`"$sigPath`"")
            $p = Start-Process -FilePath $ssh.Source -ArgumentList $sshArgs -RedirectStandardInput (Join-Path $tmp 'SHA256SUMS') -RedirectStandardOutput (Join-Path $tmp 'verify.out') -RedirectStandardError (Join-Path $tmp 'verify.err') -NoNewWindow -Wait -PassThru
            if ($p.ExitCode -ne 0) { Fail "the checksum list is not signed by the $Product release key; nothing was installed" }
            Write-Host 'Signature checked.'
        }

        try {
            Invoke-WebRequest -UseBasicParsing "$base/$file" -OutFile (Join-Path $tmp $file)
        } catch { Fail "cannot download from $base ($($_.Exception.Message))" }

        $want = $null
        foreach ($line in Get-Content (Join-Path $tmp 'SHA256SUMS')) {
            $p = $line -split '\s+', 2
            if ($p.Count -eq 2 -and $p[1].Trim() -eq $file) { $want = $p[0].ToLower() }
        }
        if (-not $want) { Fail "$file is not in the published checksum list" }
        $got = Get-Sha256 (Join-Path $tmp $file)
        if ($got -ne $want) { Fail 'the download does not match its checksum; nothing was installed' }

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory((Join-Path $tmp $file), (Join-Path $tmp 'x'))
        New-Item -ItemType Directory -Force $dest | Out-Null
        foreach ($c in $Binaries) {
            $src = Join-Path $tmp "x\$c"
            if (-not (Test-Path $src)) { Fail "the archive has no $c" }
            try { Copy-Item -Force $src (Join-Path $dest $c) } catch { Fail "cannot write $dest\$c (is Encrypp open? close it and run this again)" }
        }
        # The short name: a copy of the app, so both commands always run the same version.
        try { Copy-Item -Force (Join-Path $tmp ('x\' + $Binaries[0])) (Join-Path $dest $ShortName) } catch { Fail "cannot write $dest\$ShortName (is $Product open? close it and run this again)" }
    } finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }

    Write-Host "Installed to $dest"
    if ($env:ENCRYP_NO_PATH -eq '1') { return }
    # One line per branch, no else (see above).
    # The user PATH is for every terminal opened from now on; the PATH of this
    # process is for this very window, when the install runs inside it.
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $inUser = (($user -split ';') -contains $dest)
    if (-not $inUser) { [Environment]::SetEnvironmentVariable('Path', (($user.TrimEnd(';') + ';' + $dest).TrimStart(';')), 'User') }
    $inHere = (($env:Path -split ';') -contains $dest)
    if (-not $inHere) { $env:Path = $dest + ';' + $env:Path }
    $own = Test-OwnProcess
    if ($own -and (-not $inUser)) { Write-Host 'Added it to your PATH. Open a new terminal, then type: encrypp (or encrp)' }
    if ($own -and $inUser) { Write-Host 'Type: encrypp (or encrp)' }
    if (-not $own) { Write-Host 'Ready in this window. Type: encrypp (or encrp)' }
}

function Install-Encrypp {
    try { Install-EncryppCore } catch { [Console]::Error.WriteLine('Encrypp install failed: ' + $_.Exception.Message); if (Test-OwnProcess) { exit 1 } }
}

Install-Encrypp
Remove-Item Function:\Install-Encrypp, Function:\Install-EncryppCore, Function:\Test-OwnProcess -ErrorAction SilentlyContinue
