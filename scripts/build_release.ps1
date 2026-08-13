[CmdletBinding()]
param(
    [string]$Version = '1.1.0',
    [Parameter(Mandatory = $true)][string]$DefaultRelayUrl
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$releaseRoot = Join-Path $repoRoot 'release'
$nodeRoot = Join-Path $repoRoot 'kin-node'
$relayRoot = Join-Path $repoRoot 'kin-relay'

python (Join-Path $PSScriptRoot 'release_manifest.py') prepare $releaseRoot $Version
if ($LASTEXITCODE -ne 0) { throw 'Release directory preparation failed.' }

if ((git -C $repoRoot status --porcelain)) { throw 'Release builds require a clean checkout.' }
$tag = $null
try {
    $tag = git -C $repoRoot describe --tags --exact-match 2>$null
} catch {
    $tag = $null
}
if ($tag -ne "v$Version") { throw "Checkout must be exactly at tag v$Version." }
$tagVerified = $false
try {
    git -C $repoRoot verify-tag $tag 2>$null
    $tagVerified = $LASTEXITCODE -eq 0
} catch {
    $tagVerified = $false
}
if (-not $tagVerified) { throw "Tag $tag is not signed by a trusted release key." }

New-Item -ItemType Directory -Force -Path $releaseRoot | Out-Null
& (Join-Path $PSScriptRoot 'build_windows_product.ps1') -Version $Version -DefaultRelayUrl $DefaultRelayUrl -OutputDirectory $releaseRoot
if ($LASTEXITCODE -ne 0) { throw 'Windows product artifact build failed.' }
python -m build --outdir $releaseRoot $nodeRoot
python -m build --outdir $releaseRoot $relayRoot
if ($LASTEXITCODE -ne 0) { throw 'Package build failed.' }

# Validate the exact artifact set and write deterministic SHA256SUMS.
python (Join-Path $PSScriptRoot 'release_manifest.py') write $releaseRoot $Version
if ($LASTEXITCODE -ne 0) { throw 'Exact release artifact manifest validation failed.' }
Write-Host 'Release artifacts built from a clean, signed tag. Upload every file in release/ to the matching GitHub release.'
