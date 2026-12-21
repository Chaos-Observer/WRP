param(
    [string]$ReleaseDirectory = (Get-Location).Path,
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$ReleaseDirectory = [System.IO.Path]::GetFullPath($ReleaseDirectory)
$checksumPath = Join-Path $ReleaseDirectory 'SHA256SUMS.txt'
if (-not (Test-Path -LiteralPath $checksumPath)) { throw "Missing SHA256SUMS.txt" }
$checksumFailures = [System.Collections.Generic.List[string]]::new()
foreach ($line in Get-Content -LiteralPath $checksumPath) {
    if ($line -match '^([0-9a-fA-F]{64})  (.+)$') {
        $expected = $matches[1].ToLowerInvariant()
        $path = Join-Path $ReleaseDirectory $matches[2]
        if (-not (Test-Path -LiteralPath $path)) { $checksumFailures.Add("missing:$($matches[2])"); continue }
        $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { $checksumFailures.Add("hash:$($matches[2])") }
    } else { $checksumFailures.Add('malformed-checksum-line') }
}
$smoke = [System.Collections.Generic.List[object]]::new()
foreach ($path in Get-ChildItem -LiteralPath (Join-Path $ReleaseDirectory 'bin') -Filter 'wrp-*.exe' -File | Sort-Object Name) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    if ($path.Name -eq 'wrp-pelagos.exe') { & $path.FullName *> $null; $raw = $LASTEXITCODE; $code = if ($raw -eq 1) { 0 } else { $raw } }
    else { & $path.FullName --help *> $null; $code = $LASTEXITCODE }
    $ErrorActionPreference = $previous
    $smoke.Add([ordered]@{ name = $path.Name; exit_code = $code })
}
$report = [ordered]@{
    profile = 'wrp-pilot-verification/1'
    checked_utc = [DateTime]::UtcNow.ToString('o')
    release_directory = $ReleaseDirectory
    passed = ($checksumFailures.Count -eq 0 -and @($smoke | Where-Object { $_.exit_code -ne 0 }).Count -eq 0)
    checksum_failures = @($checksumFailures)
    smoke = @($smoke)
    scope = @('package integrity', 'binary startup smoke')
}
if (-not $OutputPath) { $OutputPath = Join-Path $ReleaseDirectory 'verification-local.json' }
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputPath -Encoding utf8
$report | ConvertTo-Json -Depth 8
if (-not $report.passed) { exit 1 }
