[CmdletBinding()]
param(
    [string]$Version = '1.1.0',
    [Parameter(Mandatory = $true)][string]$DefaultRelayUrl,
    [string]$OutputDirectory = '',
    [switch]$Candidate
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$nodeRoot = Join-Path $repoRoot 'kin-node'
$outputRoot = if ($OutputDirectory) { [IO.Path]::GetFullPath($OutputDirectory) } else { Join-Path $repoRoot 'release' }
$temporaryDefaultsRoot = Join-Path ([IO.Path]::GetTempPath()) "KIN-product-defaults-$PID-$([Guid]::NewGuid().ToString('N'))"
$temporaryDefaults = Join-Path $temporaryDefaultsRoot 'product_defaults.json'

$uri = $null
if (-not [Uri]::TryCreate($DefaultRelayUrl, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https') {
    throw 'DefaultRelayUrl must be an absolute HTTPS URL.'
}
if ($uri.IsLoopback -or $uri.Host -in @('example.invalid', 'relay.example.invalid', 'your-relay.example')) {
    throw 'DefaultRelayUrl must be a real non-loopback HTTPS endpoint.'
}
if (-not $Candidate) {
    if ($uri.Host -match '(?i)(\.example|\.invalid|\.localhost|\.test)$') {
        throw 'Official product builds reject reserved or test relay hostnames.'
    }
    $status = git -C $repoRoot status --porcelain
    if ($status) { throw 'Official product builds require a clean checkout.' }
    $tag = git -C $repoRoot describe --tags --exact-match 2>$null
    if ($tag -ne "v$Version") { throw "Official product build must be at v$Version." }
    git -C $repoRoot verify-tag $tag 2>$null
    if ($LASTEXITCODE -ne 0) { throw "Tag $tag is not signed by a trusted release key." }
}

try {
    New-Item -ItemType Directory -Force -Path $temporaryDefaultsRoot | Out-Null
    [IO.File]::WriteAllText($temporaryDefaults, (@{
        default_relay_url=$DefaultRelayUrl.TrimEnd('/')
        product_build=$true
        candidate_build=[bool]$Candidate
    } | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
    python -m pip install --disable-pip-version-check pyinstaller==6.16.0
    if ($LASTEXITCODE -ne 0) { throw 'Could not install the pinned product builder.' }
    New-Item -ItemType Directory -Force -Path $outputRoot | Out-Null
    Push-Location $nodeRoot
    try {
        python -m PyInstaller --noconfirm --clean --onefile --name "KIN-Setup-$Version" `
            --collect-all keyring --collect-all textual --collect-all litellm `
            --add-data "$temporaryDefaults;kin" `
            --hidden-import keyring.backends.Windows `
            --distpath $outputRoot --workpath (Join-Path $repoRoot '.product-build') `
            --specpath (Join-Path $repoRoot '.product-build') `
            kin\windows\launcher.py
        if ($LASTEXITCODE -ne 0) { throw 'Windows product artifact build failed.' }
    } finally { Pop-Location }
} finally {
    Remove-Item -LiteralPath $temporaryDefaults -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $temporaryDefaultsRoot -Force -ErrorAction SilentlyContinue
}

$artifact = Join-Path $outputRoot "KIN-Setup-$Version.exe"
if (-not (Test-Path -LiteralPath $artifact)) { throw 'Expected Windows product artifact was not created.' }
Write-Output $artifact
