<#
.SYNOPSIS
    Compiles Personal Security Product (PSP) Release binaries and dependencies into .\bin\
    with PDB paths and other forensic build artifacts stripped for GitHub Releases.

.DESCRIPTION
    Locates MSBuild (via vswhere or PATH), restores NuGet packages, performs a clean
    deterministic Release build of PSP_Console.sln into the repository root's "bin"
    directory, strips any third-party symbol/documentation sidecar files (e.g. NuGet
    *.pdb / *.xml) and NTFS Zone.Identifier streams, and verifies the resulting binaries
    contain no PDB paths, CodeView debug entries, Rich headers, or local machine paths.

.PARAMETER OutputDir
    Target directory for release artifacts. Defaults to "<repo-root>\bin".

.PARAMETER SkipRestore
    Skip the NuGet package restore step (useful for offline rebuilds when packages are
    already restored).

.EXAMPLE
    .\build.ps1

.EXAMPLE
    .\build.ps1 -SkipRestore
#>
[CmdletBinding()]
param(
    [string]$OutputDir,
    [switch]$SkipRestore
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = $PSScriptRoot
$solutionPath = Join-Path $repoRoot "PSP_Console.sln"

if (-not (Test-Path $solutionPath)) {
    throw "Solution file not found at '$solutionPath'."
}

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "bin"
}
$OutputDir = [System.IO.Path]::GetFullPath($OutputDir).TrimEnd('\', '/')

# Guard against accidentally deleting the repository root or a drive root
$driveRoot = [System.IO.Path]::GetPathRoot($OutputDir).TrimEnd('\', '/')
if ($OutputDir.Equals($repoRoot.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase) -or
    $OutputDir.Equals($driveRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to clean unsafe OutputDir: '$OutputDir'."
}

function Find-MSBuild {
    $vswhereCandidates = @(
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe",
        "${env:ProgramFiles}\Microsoft Visual Studio\Installer\vswhere.exe"
    ) | Where-Object { $_ -and (Test-Path $_) }

    foreach ($vswhere in $vswhereCandidates) {
        $found = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" 2>$null |
            Select-Object -First 1
        if ($found -and (Test-Path $found)) {
            return $found
        }
    }

    $cmd = Get-Command "msbuild.exe" -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    throw "MSBuild.exe was not found. Install Visual Studio or Visual Studio Build Tools with MSBuild."
}

function Test-PeForensicCleanliness {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [Parameter(Mandatory = $true)]
        [string[]]$ForbiddenSubstrings
    )

    $issues = [System.Collections.Generic.List[string]]::new()
    $bytes = [System.IO.File]::ReadAllBytes($FilePath)

    if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        $issues.Add("Not a valid MZ/PE executable.")
        return $issues
    }

    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOffset -le 0 -or ($peOffset + 24) -ge $bytes.Length) {
        $issues.Add("Invalid PE header offset.")
        return $issues
    }

    # Check DOS stub gap for MSVC Rich header
    $dosStub = [System.Text.Encoding]::ASCII.GetString($bytes, 0, $peOffset)
    if ($dosStub.Contains("Rich")) {
        $issues.Add("Contains a PE Rich header.")
    }

    # Parse PE sections and Debug Data Directory (directory index 6)
    $numSections = [BitConverter]::ToUInt16($bytes, $peOffset + 6)
    $optSize = [BitConverter]::ToUInt16($bytes, $peOffset + 20)
    $optOffset = $peOffset + 24
    $magic = [BitConverter]::ToUInt16($bytes, $optOffset)
    $ddOffset = if ($magic -eq 0x10B) { $optOffset + 96 } elseif ($magic -eq 0x20B) { $optOffset + 112 } else { -1 }

    if ($ddOffset -gt 0 -and ($ddOffset + 56) -le $bytes.Length) {
        $debugRva = [BitConverter]::ToUInt32($bytes, $ddOffset + 48)
        $debugSize = [BitConverter]::ToUInt32($bytes, $ddOffset + 52)

        if ($debugRva -ne 0 -and $debugSize -gt 0) {
            $secOffset = $optOffset + $optSize
            $debugFileOffset = -1
            for ($i = 0; $i -lt $numSections; $i++) {
                $s = $secOffset + ($i * 40)
                $va = [BitConverter]::ToUInt32($bytes, $s + 12)
                $rawSize = [BitConverter]::ToUInt32($bytes, $s + 16)
                $rawPtr = [BitConverter]::ToUInt32($bytes, $s + 20)
                if ($debugRva -ge $va -and $debugRva -lt ($va + $rawSize)) {
                    $debugFileOffset = $rawPtr + ($debugRva - $va)
                    break
                }
            }

            if ($debugFileOffset -ge 0) {
                $entryCount = [int]($debugSize / 28)
                for ($j = 0; $j -lt $entryCount; $j++) {
                    $entryOff = $debugFileOffset + ($j * 28)
                    $entryTime = [BitConverter]::ToUInt32($bytes, $entryOff + 4)
                    $entryType = [BitConverter]::ToUInt32($bytes, $entryOff + 12)
                    $entryDataSize = [BitConverter]::ToUInt32($bytes, $entryOff + 16)
                    $entryRawPtr = [BitConverter]::ToUInt32($bytes, $entryOff + 24)

                    # Type 16 (IMAGE_DEBUG_TYPE_REPRO) with zero payload & zero timestamp is the empty
                    # deterministic-build marker emitted by Roslyn; reject CodeView (2) or any payload.
                    $isEmptyReproMarker = ($entryType -eq 16 -and $entryDataSize -eq 0 -and $entryRawPtr -eq 0 -and $entryTime -eq 0)
                    if (-not $isEmptyReproMarker) {
                        $issues.Add("Unexpected PE Debug Directory entry (Type=$entryType, SizeOfData=$entryDataSize, Timestamp=0x$($entryTime.ToString('X8'))).")
                    }
                }
            }
        }
    }

    # Scan ASCII and UTF-16LE strings for leaked PDB signatures or local build paths
    $asciiText = [System.Text.Encoding]::ASCII.GetString($bytes)
    $utf16Text = [System.Text.Encoding]::Unicode.GetString($bytes)

    foreach ($needle in $ForbiddenSubstrings) {
        if ([string]::IsNullOrWhiteSpace($needle)) { continue }
        if ($asciiText.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $issues.Add("Contains forbidden ASCII string: '$needle'")
        }
        if ($utf16Text.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $issues.Add("Contains forbidden UTF-16 string: '$needle'")
        }
    }

    return $issues
}

Write-Host "==> Locating MSBuild..." -ForegroundColor Cyan
$msbuild = Find-MSBuild
Write-Host "    Using: $msbuild"

Write-Host "==> Cleaning output directory: $OutputDir" -ForegroundColor Cyan
if (Test-Path $OutputDir) {
    Remove-Item -Path $OutputDir -Recurse -Force
}
New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null

if (-not $SkipRestore) {
    Write-Host "==> Restoring NuGet packages..." -ForegroundColor Cyan
    & $msbuild $solutionPath "/t:Restore" "/v:minimal" "/nologo"
    if ($LASTEXITCODE -ne 0) {
        throw "MSBuild Restore failed with exit code $LASTEXITCODE."
    }
}

# Build PathMap entries (escape commas as %2C so MSBuild treats PathMap as one property value)
$pathMapEntries = [System.Collections.Generic.List[string]]::new()
$pathMapEntries.Add("$repoRoot=.")
if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
    $pathMapEntries.Add("$($env:USERPROFILE)=.")
}
if (-not [string]::IsNullOrWhiteSpace($env:TEMP)) {
    $pathMapEntries.Add("$($env:TEMP)=.")
}
$pathMap = ($pathMapEntries | Select-Object -Unique) -join "%2C"

$outDirWithSlash = "$OutputDir\"

Write-Host "==> Compiling Release binaries into $OutputDir ..." -ForegroundColor Cyan
$msbuildArgs = @(
    $solutionPath,
    "/t:Clean,Build",
    "/p:Configuration=Release",
    "/p:Platform=Any CPU",
    "/p:OutDir=$outDirWithSlash",
    "/p:DebugType=none",
    "/p:DebugSymbols=false",
    "/p:Deterministic=true",
    "/p:ContinuousIntegrationBuild=true",
    "/p:EmbedAllSources=false",
    "/p:EmbedUntrackedSources=false",
    "/p:GenerateDocumentationFile=false",
    "/p:ProduceReferenceAssembly=false",
    "/p:AllowedReferenceRelatedFileExtensions=-",
    "/p:PathMap=$pathMap",
    "/v:minimal",
    "/nologo"
)

& $msbuild @msbuildArgs
if ($LASTEXITCODE -ne 0) {
    throw "MSBuild Release build failed with exit code $LASTEXITCODE."
}

$installBatPath = Join-Path $repoRoot "install.bat"
if (Test-Path $installBatPath) {
    Copy-Item -Path $installBatPath -Destination (Join-Path $OutputDir "install.bat") -Force
}

Write-Host "==> Scrubbing symbol, documentation, and forensic sidecar files..." -ForegroundColor Cyan
$excludedPatterns = @(
    "*.pdb",
    "*.xml",
    "*.vshost.*",
    "*.ilk",
    "*.iobj",
    "*.ipdb",
    "*.exp",
    "*.lib",
    "*.map",
    "*.log",
    "*.tlog",
    "*.cache",
    "*.lastcodeanalysissucceeded",
    "*.deps.json",
    "*.runtimeconfig.dev.json",
    "*.nupkg",
    "*.snupkg"
)

$removedFiles = [System.Collections.Generic.List[string]]::new()
foreach ($pattern in $excludedPatterns) {
    Get-ChildItem -Path $OutputDir -Filter $pattern -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $removedFiles.Add($_.Name)
        Remove-Item -Path $_.FullName -Force
    }
}

# Remove any empty subdirectories left behind
Get-ChildItem -Path $OutputDir -Recurse -Directory -Force -ErrorAction SilentlyContinue |
    Sort-Object { $_.FullName.Length } -Descending |
    ForEach-Object {
        if (-not (Get-ChildItem -Path $_.FullName -Force)) {
            Remove-Item -Path $_.FullName -Force
        }
    }

# Strip NTFS Zone.Identifier (Mark-of-the-Web) Alternate Data Streams if present
Get-ChildItem -Path $OutputDir -Recurse -File -Force | ForEach-Object {
    Unblock-File -Path $_.FullName -ErrorAction SilentlyContinue
}

if ($removedFiles.Count -gt 0) {
    Write-Host "    Removed sidecar artifact(s): $($removedFiles -join ', ')"
} else {
    Write-Host "    No sidecar artifacts found."
}

Write-Host "==> Verifying release artifacts and forensic cleanliness..." -ForegroundColor Cyan

$requiredFiles = @(
    "PSP_Console.exe",
    "PSP_Console.exe.config",
    "PSP_Notifier.exe",
    "Microsoft.Toolkit.Uwp.Notifications.dll",
    "System.ValueTuple.dll",
    "install.bat"
)

foreach ($req in $requiredFiles) {
    $reqPath = Join-Path $OutputDir $req
    if (-not (Test-Path $reqPath)) {
        throw "Required release artifact is missing: '$reqPath'."
    }
}

# Confirm no forbidden sidecar files remain
$leftoverSidecars = Get-ChildItem -Path $OutputDir -Recurse -File -Force |
    Where-Object { $_.Extension -in @(".pdb", ".xml", ".ilk", ".ipdb", ".iobj", ".map", ".log", ".tlog") }
if ($leftoverSidecars) {
    $names = ($leftoverSidecars | Select-Object -ExpandProperty Name) -join ", "
    throw "Forensic/debug sidecar files still present in output directory: $names"
}

# Inspect first-party executables for embedded PDB paths, Debug Directory entries, Rich headers, or local paths
$forbiddenStrings = [System.Collections.Generic.List[string]]::new()
$forbiddenStrings.Add("RSDS")
$forbiddenStrings.Add(".pdb")
$forbiddenStrings.Add($repoRoot)
if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
    $forbiddenStrings.Add($env:USERPROFILE)
}
if (-not [string]::IsNullOrWhiteSpace($env:USERNAME)) {
    $forbiddenStrings.Add("Users\$($env:USERNAME)")
}

$firstPartyBinaries = @("PSP_Console.exe", "PSP_Notifier.exe")
foreach ($binName in $firstPartyBinaries) {
    $binPath = Join-Path $OutputDir $binName
    $issues = @(Test-PeForensicCleanliness -FilePath $binPath -ForbiddenSubstrings $forbiddenStrings.ToArray())
    if ($issues.Count -gt 0) {
        $detail = ($issues | ForEach-Object { "  - $_" }) -join [Environment]::NewLine
        throw "Forensic verification failed for '$binName':`n$detail"
    }
    Write-Host "    [OK] $binName (no PDB paths, no CodeView debug info, no Rich header, no local paths)" -ForegroundColor Green
}

Write-Host ""
Write-Host "==> Release artifacts ready in: $OutputDir" -ForegroundColor Green
Get-ChildItem -Path $OutputDir -File | Sort-Object Name | ForEach-Object {
    $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash
    [PSCustomObject]@{
        File   = $_.Name
        SizeKB = [Math]::Round($_.Length / 1KB, 1)
        SHA256 = $hash
    }
} | Format-Table -AutoSize
