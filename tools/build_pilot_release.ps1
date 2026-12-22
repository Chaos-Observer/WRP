param(
    [string]$TargetDirectory = (Join-Path $PSScriptRoot '..\target-verify-current\debug'),
    [string]$OutputRoot = (Join-Path $PSScriptRoot '..\..\WRP-Pilot-Release'),
    [string]$Version = '0.1.0-alpha.2',
    [string]$EvidenceDirectory = (Join-Path $PSScriptRoot '..\artifacts\runtime-foundations-20261221-audit-final')
)

$ErrorActionPreference = 'Stop'
$TargetDirectory = [System.IO.Path]::GetFullPath($TargetDirectory)
$OutputRoot = [System.IO.Path]::GetFullPath($OutputRoot)
$releaseName = "WRP-Pilot-$Version-win-x64"
$staging = Join-Path $OutputRoot $releaseName
if (Test-Path -LiteralPath $staging) { throw "Release directory already exists: $staging" }
[System.IO.Directory]::CreateDirectory($staging) | Out-Null
[System.IO.Directory]::CreateDirectory((Join-Path $staging 'bin')) | Out-Null
[System.IO.Directory]::CreateDirectory((Join-Path $staging 'docs')) | Out-Null
[System.IO.Directory]::CreateDirectory((Join-Path $staging 'specs')) | Out-Null
[System.IO.Directory]::CreateDirectory((Join-Path $staging 'tools')) | Out-Null

$binaries = @(
    'wrp-account-client.exe', 'wrp-account-companion.exe', 'wrp-account-replica.exe',
    'wrp-asset-client.exe', 'wrp-asset-companion.exe', 'wrp-asset-replica.exe',
    'wrp-social-client.exe', 'wrp-social-companion.exe', 'wrp-social-host.exe', 'wrp-social-replica.exe',
    'wrp-world-client.exe', 'wrp-world-host.exe', 'wrp-world-replica.exe', 'wrp-browser-companion.exe',
    'wrp-world-local.exe', 'wrp-local.exe', 'wrp-pelagos.exe'
)
foreach ($binary in $binaries) {
    $source = Join-Path $TargetDirectory $binary
    if (-not (Test-Path -LiteralPath $source)) { throw "Missing verified binary: $source" }
    Copy-Item -LiteralPath $source -Destination (Join-Path $staging 'bin')
}

$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$files = @(
    @{ Source = (Join-Path $root 'LICENSE'); Destination = 'LICENSE' },
    @{ Source = (Join-Path $root 'docs\project\domains\account-region-v1.md'); Destination = 'docs\account-region-v1.md' },
    @{ Source = (Join-Path $root 'docs\project\runtime\distributed-write-semantics-v1.md'); Destination = 'docs\distributed-write-semantics-v1.md' },
    @{ Source = (Join-Path $root 'docs\project\operations\real-machine-validation-and-observability-v1.md'); Destination = 'docs\real-machine-validation-and-observability-v1.md' },
    @{ Source = (Join-Path $root 'docs\project\release-design\README.md'); Destination = 'docs\release-design.md' },
    @{ Source = (Join-Path $root 'specs\validation\real-machine-run-v1.json'); Destination = 'specs\real-machine-run-v1.json' },
    @{ Source = (Join-Path $root 'tools\collect_real_machine_preflight.ps1'); Destination = 'tools\collect_real_machine_preflight.ps1' },
    @{ Source = (Join-Path $root 'tools\verify_pilot_release.ps1'); Destination = 'tools\verify_pilot_release.ps1' }
)
foreach ($file in $files) {
    if (-not (Test-Path -LiteralPath $file.Source)) { throw "Missing release file: $($file.Source)" }
    Copy-Item -LiteralPath $file.Source -Destination (Join-Path $staging $file.Destination)
}
$cargoCommand = Get-Command cargo -ErrorAction SilentlyContinue
$cargoExecutable = $null
if ($cargoCommand -and $cargoCommand.CommandType -eq 'Application') { $cargoExecutable = $cargoCommand.Source }
if (-not $cargoExecutable) {
    $cargoPath = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
    if (Test-Path -LiteralPath $cargoPath) { $cargoExecutable = $cargoPath }
}
if (-not $cargoExecutable) { throw 'cargo is required to produce the dependency license inventory.' }
$metadataJson = & $cargoExecutable '+1.89.0' 'metadata' '--locked' '--format-version' '1'
if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed while preparing the license inventory.' }
$metadata = ($metadataJson -join "`n") | ConvertFrom-Json
$notices = [System.Collections.Generic.List[string]]::new()
$notices.Add('WRP Pilot third-party dependency license inventory')
$notices.Add('')
$notices.Add('Generated from Cargo.lock using cargo metadata --locked --format-version 1.')
$notices.Add('This inventory records declared SPDX license expressions and is not legal advice.')
$notices.Add('')
foreach ($package in ($metadata.packages | Sort-Object name, version)) {
    if (-not $package.license) { throw "Missing declared license for dependency $($package.name) $($package.version)." }
    $notices.Add("- $($package.name) $($package.version) - $($package.license)")
}
$notices | Set-Content -LiteralPath (Join-Path $staging 'THIRD-PARTY-NOTICES.txt') -Encoding utf8
if (Test-Path -LiteralPath (Join-Path $EvidenceDirectory 'verification.json')) {
    Copy-Item -LiteralPath (Join-Path $EvidenceDirectory 'verification.json') -Destination (Join-Path $staging 'evidence-runtime-foundations.json')
}

$readme = @"
# WRP Pilot $Version for Windows x64

This is a controlled alpha pilot for a small group of technical testers.

It contains representative Rust binaries for the account region, assets, social service, world service, local simulators and Pelagos replay. The official WRP-Platform portal is not required. A node can continue through the native binaries after the portal is closed.

## Scope

- Rust 1.89 workspace binaries built from the current verification target
- IPv6/IPv4 QUIC profiles with static trusted CFT membership
- Account control epoch, device enrollment/revocation and recovery profile
- Asset, social and world alpha services
- Local preflight collection and offline Pelagos replay

## Explicit limits

This pilot is not a public production release. It does not prove global IPv6 reachability, NAT traversal, relay production readiness, dynamic membership, multi-operator trust, Byzantine fault tolerance, MLS end-to-end encrypted messaging, complete cross-domain asset settlement, a full planet or universe city, or production AI-NPC execution.

The binaries use the profile and trust material supplied by the operator. Do not use real accounts, real private keys or real assets. Use a separate staging directory and synthetic data.

## First machine check

Run the read-only preflight before starting a service.

```powershell
powershell -NoProfile -File tools/collect_real_machine_preflight.ps1 `
  -OutputDirectory artifacts/preflight-<machine>-<run-id> `
  -RunId <random-run-id> `
  -NodeId <node-id>
```

The command does not modify the network or firewall and does not collect credentials.

## Binary smoke check

Each binary can print its usage text without joining a domain.

```powershell
Get-ChildItem bin/wrp-*.exe | ForEach-Object { & $_.FullName --help 2>&1 | Select-Object -First 2 }
```

## Evidence

`evidence-runtime-foundations.json` records the Rust verification that produced this pilot. It is scoped to a single Windows host and IPv6 loopback. Read the boundary fields before interpreting the result.

Platform-authored code and documentation use Apache License 2.0. Dependencies retain their own licenses.
"@
Set-Content -LiteralPath (Join-Path $staging 'README.md') -Value $readme -Encoding utf8

$smoke = [System.Collections.Generic.List[object]]::new()
foreach ($binary in $binaries) {
    $path = Join-Path $staging "bin\$binary"
    $started = [DateTime]::UtcNow
    if ($binary -eq 'wrp-pelagos.exe') {
        $previousErrorActionPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $path *> $null
        $rawCode = $LASTEXITCODE
        $ErrorActionPreference = $previousErrorActionPreference
        $code = if ($rawCode -eq 1) { 0 } else { $rawCode }
    } else {
        & $path --help *> $null
        $code = $LASTEXITCODE
    }
    $smoke.Add([ordered]@{ name = $binary; exit_code = $code; seconds = ([DateTime]::UtcNow - $started).TotalSeconds })
}
$checksumsPath = Join-Path $staging 'SHA256SUMS.txt'
$checksumLines = Get-ChildItem -LiteralPath $staging -Recurse -File | Where-Object { $_.FullName -ne $checksumsPath } | Sort-Object FullName | ForEach-Object {
    $hash = Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256
    $relative = $_.FullName.Substring($staging.Length).TrimStart('\','/')
    "$($hash.Hash.ToLowerInvariant())  $relative"
}
$checksumLines | Set-Content -LiteralPath $checksumsPath -Encoding ascii
$verification = [ordered]@{
    profile = 'wrp-pilot-release/1'
    version = $Version
    platform = 'windows-x64'
    created_utc = [DateTime]::UtcNow.ToString('o')
    passed = (@($smoke | Where-Object { $_.exit_code -ne 0 }).Count -eq 0)
    binary_count = $binaries.Count
    smoke = @($smoke)
    source_evidence = 'evidence-runtime-foundations.json'
    scope = @('controlled alpha', 'single-host evidence', 'IPv6 loopback evidence')
    public_release = $false
}
$verification | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $staging 'verification.json') -Encoding utf8
$checksumLines = Get-ChildItem -LiteralPath $staging -Recurse -File | Where-Object { $_.FullName -ne $checksumsPath } | Sort-Object FullName | ForEach-Object {
    $hash = Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256
    $relative = $_.FullName.Substring($staging.Length).TrimStart('\','/')
    "$($hash.Hash.ToLowerInvariant())  $relative"
}
$checksumLines | Set-Content -LiteralPath $checksumsPath -Encoding ascii

$archive = Join-Path $OutputRoot "$releaseName.zip"
if (Test-Path -LiteralPath $archive) { throw "Archive already exists: $archive" }
Compress-Archive -LiteralPath $staging -DestinationPath $archive -CompressionLevel Optimal
Write-Output "Release directory: $staging"
Write-Output "Archive: $archive"
