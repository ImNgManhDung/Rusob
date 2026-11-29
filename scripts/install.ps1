$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = if ($env:RUSOB_REPO) { $env:RUSOB_REPO } else { "ImNgManhDung/Rusob" }
$Version = if ($env:RUSOB_VERSION) { $env:RUSOB_VERSION } else { "latest" }

function Assert-ValidRepo([string]$Value) {
    if ($Value.Contains('..') -or ($Value -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$')) {
        throw "Invalid RUSOB_REPO '$Value': expected '<owner>/<name>'"
    }
}

function Assert-ValidVersion([string]$Value) {
    if ($Value.Contains('..') -or ($Value -notmatch '^(latest|v?[0-9A-Za-z._-]+)$')) {
        throw "Invalid RUSOB_VERSION '$Value': unexpected characters"
    }
}

function Normalize-PathEntry([string]$Entry) {
    $Expanded = [Environment]::ExpandEnvironmentVariables($Entry.Trim()).Replace('/', '\').TrimEnd('\')
    if ([string]::IsNullOrWhiteSpace($Expanded)) { return "" }
    try {
        return [System.IO.Path]::GetFullPath($Expanded).TrimEnd('\')
    } catch {
        return $Expanded
    }
}

Assert-ValidRepo $Repo
Assert-ValidVersion $Version

$InstallDir = if ($env:RUSOB_INSTALL_DIR) {
    $env:RUSOB_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA "Rusob\bin"
}

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
$Target = switch ($Arch) {
    ([System.Runtime.InteropServices.Architecture]::X64)   { "x86_64-pc-windows-msvc" }
    ([System.Runtime.InteropServices.Architecture]::Arm64) { "aarch64-pc-windows-msvc" }
    default { throw "Unsupported Windows architecture: $Arch" }
}

if ($Version -eq "latest") {
    $LatestResp = Invoke-WebRequest -Uri "https://github.com/$Repo/releases/latest" -MaximumRedirection 5 -UseBasicParsing
    $ResolvedUri = if ($LatestResp.BaseResponse.ResponseUri) {
        $LatestResp.BaseResponse.ResponseUri.AbsoluteUri
    } elseif ($LatestResp.BaseResponse.RequestMessage.RequestUri) {
        $LatestResp.BaseResponse.RequestMessage.RequestUri.AbsoluteUri
    } else {
        ""
    }
    if ($ResolvedUri -match '/releases/tag/([^/?#]+)') {
        $Version = $Matches[1]
    }
    if (-not $Version -or $Version -eq "latest") {
        throw "Could not resolve latest release tag from GitHub repo '$Repo'"
    }
    Assert-ValidVersion $Version
}

$PkgName = "rusob-$Version-$Target"
$ArchiveName = "$PkgName.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("rusob-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $ArchiveName
    Write-Host "[rusob-install] Downloading $ArchiveName..."
    Invoke-WebRequest -Uri "$BaseUrl/$ArchiveName" -OutFile $ArchivePath -UseBasicParsing

    if ($env:RUSOB_SKIP_VERIFY -eq "1") {
        Write-Warning "[rusob-install] RUSOB_SKIP_VERIFY=1 set; skipping SHA256 verification!"
    } else {
        $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"
        Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing
        $SumsPattern = '^([0-9a-fA-F]{64})\s+\*?(?:\./)?' + [regex]::Escape($ArchiveName) + '\s*$'
        $MatchedLine = Get-Content $SumsPath | Where-Object { $_.TrimEnd("`r") -match $SumsPattern } | Select-Object -First 1
        if (-not $MatchedLine) {
            throw "Checksum entry not found for $ArchiveName in SHA256SUMS.txt (set RUSOB_SKIP_VERIFY=1 to bypass)"
        }
        $null = $MatchedLine.TrimEnd("`r") -match $SumsPattern
        $Expected = $Matches[1].ToLowerInvariant()
        $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Actual -ne $Expected) {
            throw "SHA256 mismatch for $ArchiveName (expected $Expected, got $Actual)"
        }
        Write-Host "[rusob-install] Verified SHA256 checksum"
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item (Join-Path $TmpDir "$PkgName\rust-obfuscator.exe") (Join-Path $InstallDir "rust-obfuscator.exe") -Force
    Copy-Item (Join-Path $TmpDir "$PkgName\cargo-obf.exe") (Join-Path $InstallDir "cargo-obf.exe") -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $NormalizedInstall = Normalize-PathEntry $InstallDir
    $PathEntries = @()
    if (-not [string]::IsNullOrWhiteSpace($UserPath)) {
        $PathEntries = $UserPath -split ';' | ForEach-Object { Normalize-PathEntry $_ } | Where-Object { $_ -ne "" }
    }
    if ($NormalizedInstall -and ($PathEntries -notcontains $NormalizedInstall)) {
        $NewPath = if ([string]::IsNullOrWhiteSpace($UserPath)) { $InstallDir } else { "$UserPath;$InstallDir" }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "[rusob-install] Added $InstallDir to your User PATH (restart terminal to take effect)"
    }

    Write-Host "[rusob-install] Installed rust-obfuscator.exe and cargo-obf.exe to $InstallDir"
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}

