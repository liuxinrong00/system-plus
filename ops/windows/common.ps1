Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Resolve-SystemPlusPath {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )
    if (-not [System.IO.Path]::IsPathRooted($Path)) {
        throw "$Name must be an absolute path."
    }
    $fullPath = [System.IO.Path]::GetFullPath($Path)
    if ([string]::Equals($fullPath, [System.IO.Path]::GetPathRoot($fullPath), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "$Name cannot be a filesystem root."
    }
    return $fullPath.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
}

function Test-SystemPlusChildPath {
    param(
        [Parameter(Mandatory = $true)][string]$Parent,
        [Parameter(Mandatory = $true)][string]$Child
    )
    $parentPath = (Resolve-SystemPlusPath -Path $Parent -Name "Parent path") + [System.IO.Path]::DirectorySeparatorChar
    $childPath = Resolve-SystemPlusPath -Path $Child -Name "Child path"
    return $childPath.StartsWith($parentPath, [System.StringComparison]::OrdinalIgnoreCase)
}

function Assert-SystemPlusVersion {
    param([Parameter(Mandatory = $true)][string]$Version)
    if ($Version -notmatch "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$") {
        throw "Version contains unsafe characters."
    }
}

function Get-SystemPlusReleasePath {
    param(
        [Parameter(Mandatory = $true)][string]$InstallRoot,
        [Parameter(Mandatory = $true)][string]$Version
    )
    Assert-SystemPlusVersion -Version $Version
    $releasesPath = Join-Path (Resolve-SystemPlusPath -Path $InstallRoot -Name "Install root") "releases"
    return Join-Path $releasesPath $Version
}

function Get-SystemPlusCurrentDirectory {
    param([Parameter(Mandatory = $true)][string]$InstallRoot)
    return Join-Path (Resolve-SystemPlusPath -Path $InstallRoot -Name "Install root") "current"
}

function Get-SystemPlusCurrentRelease {
    param([Parameter(Mandatory = $true)][string]$InstallRoot)
    $root = Resolve-SystemPlusPath -Path $InstallRoot -Name "Install root"
    $pointerPath = Join-Path (Get-SystemPlusCurrentDirectory -InstallRoot $root) "release.path"
    if (-not (Test-Path -LiteralPath $pointerPath -PathType Leaf)) {
        throw "Current release pointer is missing."
    }
    $releasePath = Resolve-SystemPlusPath -Path ([System.IO.File]::ReadAllText($pointerPath).Trim()) -Name "Current release"
    $releasesPath = Join-Path $root "releases"
    if (-not (Test-SystemPlusChildPath -Parent $releasesPath -Child $releasePath)) {
        throw "Current release pointer leaves the versioned releases directory."
    }
    if (-not (Test-Path -LiteralPath $releasePath -PathType Container)) {
        throw "Current release directory is missing."
    }
    return $releasePath
}

function Write-SystemPlusAtomicText {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Value
    )
    $directory = Split-Path -Parent $Path
    [System.IO.Directory]::CreateDirectory($directory) | Out-Null
    $temporaryPath = "$Path.next-$([Guid]::NewGuid().ToString('N'))"
    try {
        [System.IO.File]::WriteAllText($temporaryPath, $Value, [System.Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $temporaryPath -Destination $Path -Force
    }
    finally {
        if (Test-Path -LiteralPath $temporaryPath) {
            Remove-Item -LiteralPath $temporaryPath -Force
        }
    }
}

function Set-SystemPlusCurrentRelease {
    param(
        [Parameter(Mandatory = $true)][string]$InstallRoot,
        [Parameter(Mandatory = $true)][string]$ReleasePath,
        [switch]$DryRun
    )
    $root = Resolve-SystemPlusPath -Path $InstallRoot -Name "Install root"
    $release = Resolve-SystemPlusPath -Path $ReleasePath -Name "Release path"
    $releasesPath = Join-Path $root "releases"
    if (-not (Test-SystemPlusChildPath -Parent $releasesPath -Child $release)) {
        throw "Release path leaves the versioned releases directory."
    }
    if (-not (Test-Path -LiteralPath $release -PathType Container)) {
        throw "Release directory is missing."
    }
    $currentDirectory = Get-SystemPlusCurrentDirectory -InstallRoot $root
    $pointerPath = Join-Path $currentDirectory "release.path"
    $previousPath = Join-Path $currentDirectory "previous.path"

    if ($DryRun) {
        Write-SystemPlusDryRun -Action "switch-current-release" -FilePath "Set-CurrentRelease" -Arguments @($release)
        return
    }

    [System.IO.Directory]::CreateDirectory($currentDirectory) | Out-Null
    if (Test-Path -LiteralPath $pointerPath -PathType Leaf) {
        $oldRelease = [System.IO.File]::ReadAllText($pointerPath).Trim()
        if ($oldRelease -and -not [string]::Equals($oldRelease, $release, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-SystemPlusAtomicText -Path $previousPath -Value $oldRelease
        }
    }
    Write-SystemPlusAtomicText -Path $pointerPath -Value $release
}

function Get-SystemPlusCliEntry {
    param([Parameter(Mandatory = $true)][string]$ReleasePath)
    $entry = Join-Path (Join-Path $ReleasePath "dist") (Join-Path "cli" "main.mjs")
    if (-not (Test-Path -LiteralPath $entry -PathType Leaf)) {
        throw "CLI entry point is missing from the release."
    }
    return $entry
}

function Get-SystemPlusServerEntry {
    param([Parameter(Mandatory = $true)][string]$ReleasePath)
    $entry = Join-Path (Join-Path $ReleasePath "dist") (Join-Path "server" "main.mjs")
    if (-not (Test-Path -LiteralPath $entry -PathType Leaf)) {
        throw "Server entry point is missing from the release."
    }
    return $entry
}

function Write-SystemPlusDryRun {
    param(
        [Parameter(Mandatory = $true)][string]$Action,
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Arguments
    )
    $record = [ordered]@{
        action = $Action
        file = $FilePath
        arguments = @($Arguments)
    }
    Write-Output ("DRYRUN " + ($record | ConvertTo-Json -Compress))
}

function Invoke-SystemPlusProcess {
    param(
        [Parameter(Mandatory = $true)][string]$Action,
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Arguments,
        [switch]$DryRun
    )
    if ($DryRun) {
        Write-SystemPlusDryRun -Action $Action -FilePath $FilePath -Arguments $Arguments
        return
    }
    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Action failed with exit code $LASTEXITCODE."
    }
}

function Invoke-SystemPlusConfigCheck {
    param(
        [Parameter(Mandatory = $true)][string]$NodePath,
        [Parameter(Mandatory = $true)][string]$ReleasePath,
        [Parameter(Mandatory = $true)][string]$ConfigPath,
        [switch]$DryRun
    )
    $configuration = Resolve-SystemPlusPath -Path $ConfigPath -Name "Configuration path"
    if (-not (Test-Path -LiteralPath $configuration -PathType Leaf)) {
        throw "Configuration file is missing."
    }
    $cli = Get-SystemPlusCliEntry -ReleasePath $ReleasePath
    Invoke-SystemPlusProcess -Action "config-check-loopback" -FilePath $NodePath -Arguments @(
        $cli,
        "config",
        "check",
        "--config",
        $configuration,
        "--require-loopback"
    ) -DryRun:$DryRun
}

function Assert-SystemPlusNewReleaseSource {
    param(
        [Parameter(Mandatory = $true)][string]$ReleaseSource,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    $source = Resolve-SystemPlusPath -Path $ReleaseSource -Name "Release source"
    $target = Resolve-SystemPlusPath -Path $Destination -Name "Release destination"
    if (-not (Test-Path -LiteralPath (Join-Path (Join-Path $source "dist") (Join-Path "server" "main.mjs")) -PathType Leaf)) {
        throw "Release source does not contain dist/server/main.mjs."
    }
    if (-not (Test-Path -LiteralPath (Join-Path (Join-Path $source "dist") (Join-Path "cli" "main.mjs")) -PathType Leaf)) {
        throw "Release source does not contain dist/cli/main.mjs."
    }
    if (Test-Path -LiteralPath $target) {
        throw "Versioned release destination already exists."
    }
    return $source
}

function Copy-SystemPlusRelease {
    param(
        [Parameter(Mandatory = $true)][string]$ReleaseSource,
        [Parameter(Mandatory = $true)][string]$Destination,
        [switch]$DryRun
    )
    $source = Assert-SystemPlusNewReleaseSource -ReleaseSource $ReleaseSource -Destination $Destination
    if ($DryRun) {
        Write-SystemPlusDryRun -Action "copy-versioned-release" -FilePath "Copy-Item" -Arguments @($source, $Destination)
        return
    }
    $parent = Split-Path -Parent $Destination
    [System.IO.Directory]::CreateDirectory($parent) | Out-Null
    Copy-Item -LiteralPath $source -Destination $Destination -Recurse
}

function Get-SystemPlusTimestamp {
    return [DateTime]::UtcNow.ToString("yyyyMMddTHHmmssZ", [Globalization.CultureInfo]::InvariantCulture)
}
