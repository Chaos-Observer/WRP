param(
    [string]$ReleaseDirectory = (Get-Location).Path,
    [ValidateSet('Inventory','Smoke','Check','Play','Suite')][string]$Mode = 'Inventory',
    [string]$OutputPath
)
# Compare the external ZIP digest with an independently obtained value before running this script.
# This script checks internal consistency only. All launch paths require a complete inventory.
$ErrorActionPreference = 'Stop'
function Get-PreviewFileDigest([string]$Path) {
    # Windows PowerShell 5.1 can inherit a module path from a newer shell.
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        try { return [System.BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-','') }
        finally { $stream.Dispose() }
    } finally { $algorithm.Dispose() }
}
$root = (Get-Item -LiteralPath $ReleaseDirectory -Force).FullName
$files = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$pending = [System.Collections.Generic.Stack[string]]::new()
$pending.Push($root)
while ($pending.Count -gt 0) {
    foreach ($entry in Get-ChildItem -Force -LiteralPath $pending.Pop()) {
        if ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw 'Links are not allowed' }
        if ($entry.Name -cnotmatch '^[a-zA-Z0-9_-][a-zA-Z0-9._-]{0,95}$' -or $entry.Name.EndsWith('.')) {
            throw 'Invalid file name'
        }
        if ($entry.PSIsContainer) { $pending.Push($entry.FullName); continue }
        $name = $entry.FullName.Substring($root.Length).TrimStart('\','/').Replace('\','/')
        $files.Add($name,$entry.FullName)
        if ($files.Count -gt 512) { throw 'Unexpected file count' }
    }
}
$required = @('preview.json','SHA256SUMS.txt','Verify.ps1','Check.cmd','check_preview.py','README.md',
              'NOTICE','LICENSE','THIRD-PARTY-NOTICES.txt','sbom.spdx.json','trial-report-v1.json')
foreach ($name in $required) { if (-not $files.ContainsKey($name)) { throw "Missing $name" } }
$hashes = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::Ordinal)
foreach ($line in [System.IO.File]::ReadAllLines($files['SHA256SUMS.txt'])) {
    if ($line -cnotmatch '^([a-f0-9]{64})  ([A-Za-z0-9_.\-/]+)$') { throw 'Malformed checksum' }
    $digest = $Matches[1]
    $name = $Matches[2]
    if ($name -ieq 'SHA256SUMS.txt' -or -not $files.ContainsKey($name)) { throw 'Missing or invalid entry' }
    $hashes.Add($name,$digest)
    if ((Get-PreviewFileDigest $files[$name]) -ine $digest) {
        throw "Digest mismatch for $name"
    }
}
if ($hashes.Count + 1 -ne $files.Count) { throw 'Unexpected files' }
$manifest = [System.IO.File]::ReadAllText($files['preview.json']) | ConvertFrom-Json
if ($manifest.schema -cne 'wrp-preview/1' -or $manifest.target -cne 'x86_64-pc-windows-msvc' -or
    $manifest.channel -cne 'controlled-preview' -or $manifest.signed -ne $false -or
    $manifest.revision -cnotmatch '^[0-9a-f]{40}$') { throw 'Unexpected preview metadata' }
$listed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($item in $manifest.files) {
    $path = [string]$item.path
    if (-not $listed.Add($path) -or $path -ieq 'preview.json' -or -not $hashes.ContainsKey($path) -or
        $hashes[$path] -cne $item.sha256 -or (Get-Item -LiteralPath $files[$path]).Length -ne $item.bytes) {
        throw 'Manifest inventory mismatch'
    }
}
if ($listed.Count + 2 -ne $files.Count) { throw 'Incomplete manifest' }
$programs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($name in $manifest.programs) {
    if ($name -cnotmatch '^wrp-[a-z0-9-]+$' -or -not $programs.Add($name) -or
        -not $listed.Contains("bin/$name.exe")) { throw 'Invalid program inventory' }
}
foreach ($name in @('wrp-trial','wrp-world-replica','wrp-world-client')) {
    if (-not $programs.Contains($name)) { throw "Missing $name" }
}
foreach ($name in $listed) {
    if ($name -like 'bin/*' -and -not ($name -cmatch '^bin/(wrp-[a-z0-9-]+)\.exe$' -and
        $programs.Contains($Matches[1]))) { throw 'Unexpected executable' }
    if ($name -notin $required -and $name -notlike 'bin/*' -and $name -ne 'Play.cmd' -and $name -ne 'Suite.cmd' -and
        $name -notlike 'web/*') { throw 'Unexpected payload' }
}
if ($null -ne $manifest.web) {
    if (-not $listed.Contains('Play.cmd') -or -not $listed.Contains('web/release-manifest.json')) {
        throw 'Missing web client'
    }
    $site = [System.IO.File]::ReadAllText($files['web/release-manifest.json']) | ConvertFrom-Json
    if ($site.schema -cne 'wrp-static-web-release/1' -or $site.signed -ne $false -or
        $site.sources.WRP -cne $manifest.revision -or $manifest.web.revision -cnotmatch '^[0-9a-f]{40}$' -or
        $site.sources.'WRP-Platform' -cne $manifest.web.revision -or $site.version -cne $manifest.web.version -or
        $site.sourceState.WRP -cne 'clean' -or $site.sourceState.'WRP-Platform' -cne 'clean') {
        throw 'Web source mismatch'
    }
    $hasSuite = $null -ne $site.PSObject.Properties['trialProfiles']
    $profiles = 'wrp-local-trial/1,wrp-local-suite/2'
    if ($listed.Contains('Suite.cmd') -ne $hasSuite -or
        ($null -ne $manifest.web.PSObject.Properties['trial_profiles']) -ne $hasSuite -or
        ($hasSuite -and ($site.trialProfiles -isnot [array] -or $manifest.web.trial_profiles -isnot [array] -or
                         $site.trialProfiles.Count -ne 2 -or $manifest.web.trial_profiles.Count -ne 2 -or
                         ($site.trialProfiles -join ',') -cne $profiles -or
                         ($manifest.web.trial_profiles -join ',') -cne $profiles))) {
        throw 'Trial profile mismatch'
    }
    $pages = @('index.html','404.html','world/helios/index.html','sbom.cdx.json','THIRD-PARTY-NOTICES.txt')
    if ($hasSuite) {
        $pages += @('world/alpine/index.html','world/pelagos/index.html','assets/index.html','inbox/index.html')
        foreach ($service in @('world','alpine','account','account-assets','social')) {
            foreach ($role in @('client','replica')) {
                if (-not $programs.Contains("wrp-$service-$role")) { throw 'Missing suite program' }
            }
        }
    }
    $webFiles = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $site.files) {
        $webFile = "web/$($item.path)"
        if (-not $webFiles.Add($webFile) -or -not $hashes.ContainsKey($webFile) -or
            $hashes[$webFile] -cne $item.sha256 -or $webFile -ieq 'web/release-manifest.json' -or
            $item.bytes -gt 2097152 -or (Get-Item -LiteralPath $files[$webFile]).Length -ne $item.bytes) {
            throw 'Web inventory mismatch'
        }
    }
    foreach ($page in $pages) {
        if (-not $webFiles.Contains("web/$page")) { throw 'Missing web page' }
    }
    if ($webFiles.Count + 1 -ne @($listed | Where-Object { $_ -like 'web/*' }).Count) { throw 'Unexpected web files' }
} elseif ($listed.Contains('Play.cmd') -or $listed.Contains('Suite.cmd') -or @($listed | Where-Object { $_ -like 'web/*' }).Count) {
    throw 'Unexpected web client'
}
Write-Host "Verified $($files.Count) files and $($programs.Count) programs. Unsigned controlled preview."
$trial = $files['bin/wrp-trial.exe']
if ($Mode -eq 'Inventory') { return }
if ($Mode -in @('Play','Suite')) {
    if ($null -eq $manifest.web) { throw 'No bundled web client' }
    if ($Mode -eq 'Suite' -and -not $hasSuite) { throw 'No multi-service trial in this package' }
    & $trial ($Mode.ToLowerInvariant())
    if ($LASTEXITCODE -ne 0) { throw 'Trial stopped' }
    return
}
if ($Mode -eq 'Smoke') {
    foreach ($name in $manifest.programs) {
        & $files["bin/$name.exe"] --help *> $null
        if ($LASTEXITCODE -ne 0) { throw "Startup failed for $name" }
    }
}
if (-not $OutputPath) {
    $homeDirectory = [Environment]::GetFolderPath('UserProfile')
    $OutputPath = Join-Path $homeDirectory ("wrp-trial-" + [guid]::NewGuid().ToString('N') + ".json")
}
$destination = [System.IO.Path]::GetFullPath($OutputPath)
if ($destination.StartsWith($root + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
    throw 'Save reports outside of the preview directory'
}
Write-Host "Local report (no automatic upload): $destination"
& $trial check --report $destination
if ($LASTEXITCODE -ne 0) { throw 'Trial failed' }
$report = [System.IO.File]::ReadAllText($destination) | ConvertFrom-Json
if ($report.source_revision -cne $manifest.revision -or $report.passed -ne $true -or
    $report.cleaned -ne $true -or $report.public_reachability_tested -ne $false -or
    $report.scope -cne 'loopback' -or $report.schema -cne 'wrp-trial/1') { throw 'Trial mismatch' }
$schema = [System.IO.File]::ReadAllText($files['trial-report-v1.json']) | ConvertFrom-Json
$steps = @($schema.properties.checks.prefixItems | ForEach-Object { $_.const })
if ($steps.Count -ne 12 -or $report.checks.Count -ne $steps.Count) { throw 'Wrong trial length' }
for ($i = 0; $i -lt $steps.Count; $i++) {
    if ($steps[$i] -cne $report.checks[$i]) { throw 'Wrong trial step' }
}
