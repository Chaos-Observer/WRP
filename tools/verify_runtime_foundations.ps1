param(
    [string]$OutputDirectory,
    [string]$Toolchain = '1.89.0',
    [string]$TargetDirectory
)

$ErrorActionPreference = 'Stop'
$repository = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (-not $OutputDirectory) {
    $run = 'runtime-foundations-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $OutputDirectory = Join-Path $repository (Join-Path 'artifacts' $run)
}
$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Verification output directory must be new to preserve previous evidence.' }
[System.IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $cargoDirectory = Join-Path $env:USERPROFILE '.cargo/bin'
    if (Test-Path -LiteralPath (Join-Path $cargoDirectory 'cargo.exe')) { $env:PATH = $cargoDirectory + ';' + $env:PATH }
}
$env:CARGO_BUILD_JOBS = '1'
$env:RUSTFLAGS = '-C debuginfo=0'
if (-not $TargetDirectory) { $TargetDirectory = Join-Path $env:TEMP 'wrp-account-test' }
$env:CARGO_TARGET_DIR = [System.IO.Path]::GetFullPath($TargetDirectory)

function Get-WrpSourceManifest {
    $rootUri = [Uri]::new(($repository.TrimEnd('\') + '\'))
    $paths = @(Get-ChildItem -LiteralPath (Join-Path $repository 'crates') -Recurse -File | Where-Object { $_.Extension -in '.rs', '.toml' } | Select-Object -ExpandProperty FullName)
    $paths += @('Cargo.toml', 'Cargo.lock') | ForEach-Object { Join-Path $repository $_ }
    foreach ($directory in @('tools', 'specs', '.cargo')) {
        $root = Join-Path $repository $directory
        if (Test-Path -LiteralPath $root) {
            $paths += @(Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.py', '.mjs', '.json', '.md', '.toml' } | Select-Object -ExpandProperty FullName)
        }
    }
    @($paths | Sort-Object -Unique | ForEach-Object {
        $file = Get-Item -LiteralPath $_
        $fileUri = [Uri]::new($file.FullName)
        [ordered]@{ path = [Uri]::UnescapeDataString($rootUri.MakeRelativeUri($fileUri).ToString()); length = $file.Length; sha256 = (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash.ToLowerInvariant() }
    })
}

$sourceBefore = Get-WrpSourceManifest
$sourceBefore | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'source-before.json') -Encoding utf8
$checks = [System.Collections.Generic.List[object]]::new()
$started = [datetime]::UtcNow.ToString('o')
function Invoke-WrpVerificationCheck {
    param([string]$Name, [string]$Executable, [string[]]$Arguments)
    $start = [datetime]::UtcNow
    $logPath = Join-Path $OutputDirectory ($Name + '.log')
    [System.IO.File]::WriteAllText($logPath, '')
    $previousPreference = $ErrorActionPreference
    try {
        # Windows PowerShell wraps native stderr as ErrorRecord. Cargo writes
        # normal progress to stderr, so the native exit code decides success.
        $ErrorActionPreference = 'Continue'
        & $Executable @Arguments 2>&1 | Tee-Object -FilePath $logPath | Out-Host
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    $checks.Add([ordered]@{ name = $Name; executable = $Executable; arguments = $Arguments; exit_code = $code; started_utc = $start.ToString('o'); duration_seconds = ([datetime]::UtcNow - $start).TotalSeconds })
    if ($code -ne 0) { throw "Verification check failed ($Name), exit code $code" }
}

$failure = $null
Push-Location -LiteralPath $repository
try {
    Invoke-WrpVerificationCheck 'rust-format' 'cargo' @("+$Toolchain", 'fmt', '--all', '--', '--check')
    Invoke-WrpVerificationCheck 'rust-clippy' 'cargo' @("+$Toolchain", 'clippy', '--workspace', '--all-targets', '--locked', '--', '-D', 'warnings')
    Invoke-WrpVerificationCheck 'rust-workspace' 'cargo' @("+$Toolchain", 'test', '--workspace', '--locked')
    Invoke-WrpVerificationCheck 'account-process-acceptance' 'python' @('tools/fixtures/verify_account_region.py', (Join-Path $env:CARGO_TARGET_DIR 'debug'))
    Invoke-WrpVerificationCheck 'route-record-node' 'node' @('conformance/node/check_zero_config_v1.mjs')
    Invoke-WrpVerificationCheck 'route-withdrawal-node' 'node' @('conformance/node/check_route_withdrawal_v1.mjs')
    Invoke-WrpVerificationCheck 'peer-vector-node' 'node' @('conformance/node/check_peer_advertisement_v1.mjs')
    Invoke-WrpVerificationCheck 'transfer-receipt-node' 'node' @('conformance/node/check_transfer_receipt_v1.mjs')
    Invoke-WrpVerificationCheck 'content-manifest-vector-node' 'node' @('conformance/node/check_content_manifest_v1.mjs')
    Invoke-WrpVerificationCheck 'release-design' 'python' @('tools/verify_release_design.py')
    Invoke-WrpVerificationCheck 'ipv6-classifier-powershell51' 'powershell.exe' @('-NoProfile', '-File', 'tools/network/test_public_ipv6_preflight.ps1')
    Invoke-WrpVerificationCheck 'ipv6-classifier-pwsh' 'pwsh' @('-NoProfile', '-File', 'tools/network/test_public_ipv6_preflight.ps1')
} catch {
    $failure = $_.Exception.Message
} finally {
    Pop-Location
    $sourceAfter = Get-WrpSourceManifest
    $sourceAfter | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'source-after.json') -Encoding utf8
    $unchanged = ($sourceBefore | ConvertTo-Json -Depth 5 -Compress) -eq ($sourceAfter | ConvertTo-Json -Depth 5 -Compress)
    if (-not $unchanged) { $failure = 'Source manifest changed during verification. ' + $failure }
    [ordered]@{
        profile = 'wrp-runtime-foundation-verification/2'
        started_utc = $started
        completed_utc = [datetime]::UtcNow.ToString('o')
        toolchain = $Toolchain
        source_unchanged = $unchanged
        passed = ($null -eq $failure -and $checks.Count -eq 10)
        cargo_target_dir = $env:CARGO_TARGET_DIR
        cargo_build_jobs = $env:CARGO_BUILD_JOBS
        rustflags = $env:RUSTFLAGS
        os = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
        architecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        failure = $failure
        checks = @($checks.ToArray())
        boundaries = @('single Windows host', 'IPv6 loopback transport evidence', 'no global IPv6 reachability evidence', 'Web verification is recorded in separate WRP-Platform artifacts', 'no public release acceptance')
    } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'verification.json') -Encoding utf8
}
Write-Output "Evidence saved to $OutputDirectory"
if ($failure) { throw $failure }
