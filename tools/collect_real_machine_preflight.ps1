param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,
    [string]$SourceRoot = (Get-Location).Path,
    [string]$RunId,
    [string]$NodeId,
    [int]$QuicPort = 4433,
    [string]$Ipv6ProbeHost,
    [switch]$IncludeSourceManifest
)

$ErrorActionPreference = 'Stop'
$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)
$SourceRoot = [System.IO.Path]::GetFullPath($SourceRoot)
if (-not $RunId) { $RunId = [guid]::NewGuid().ToString('N') }
if (-not $NodeId) { $NodeId = 'unassigned' }
if (Test-Path -LiteralPath $OutputDirectory) { throw "Output directory already exists: $OutputDirectory" }
[System.IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null

$errors = [System.Collections.Generic.List[string]]::new()
function Try-Collect {
    param([string]$Name, [scriptblock]$Action)
    try { & $Action } catch { $errors.Add("${Name}: $($_.Exception.Message)"); $null }
}
function Get-AddressClass {
    param([string]$Address)
    try {
        $ip = [System.Net.IPAddress]::Parse($Address)
        if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            if ([System.Net.IPAddress]::IsLoopback($ip)) { return 'loopback' }
            if ($ip.IsIPv6LinkLocal) { return 'link_local' }
            if ($ip.IsIPv6Multicast) { return 'multicast' }
            $bytes = $ip.GetAddressBytes()
            if (($bytes[0] -band 0xfe) -eq 0xfc) { return 'ula' }
            return 'ipv6_other'
        }
        if ($ip.IsIPv4MappedToIPv6) { return 'ipv4_mapped' }
        if ([System.Net.IPAddress]::IsLoopback($ip)) { return 'loopback' }
        if ($ip.GetAddressBytes()[0] -eq 10) { return 'private_ipv4' }
        if ($ip.GetAddressBytes()[0] -eq 192 -and $ip.GetAddressBytes()[1] -eq 168) { return 'private_ipv4' }
        if ($ip.GetAddressBytes()[0] -eq 172 -and $ip.GetAddressBytes()[1] -ge 16 -and $ip.GetAddressBytes()[1] -le 31) { return 'private_ipv4' }
        return 'ipv4_other'
    } catch { return 'invalid' }
}

$os = Try-Collect 'os' { Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime }
$computer = Try-Collect 'computer' { Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, NumberOfLogicalProcessors, TotalPhysicalMemory, Domain }
$utcNow = [DateTime]::UtcNow
$localNow = [DateTimeOffset]::Now
$time = [ordered]@{
    utc = $utcNow.ToString('o')
    local = $localNow.ToString('o')
    offset_minutes = [int]$localNow.Offset.TotalMinutes
    utc_kind = $utcNow.Kind.ToString()
}

$addresses = Try-Collect 'addresses' {
    Get-NetIPAddress -AddressFamily IPv4,IPv6 -ErrorAction Stop |
        Where-Object { $_.IPAddress } |
        Select-Object InterfaceAlias, AddressFamily, IPAddress, PrefixLength, PrefixOrigin, SuffixOrigin, @{n='class';e={ Get-AddressClass $_.IPAddress }}
}
$routes = Try-Collect 'routes' {
    Get-NetRoute -AddressFamily IPv6 -ErrorAction Stop |
        Select-Object InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, State, PolicyStore
}
$dns = if ($Ipv6ProbeHost) {
    Try-Collect 'dns' { Resolve-DnsName -Name $Ipv6ProbeHost -Type AAAA -ErrorAction Stop | Select-Object Name, Type, IPAddress }
} else { @() }
$udp = Try-Collect 'udp' {
    Get-NetUDPEndpoint -LocalPort $QuicPort -ErrorAction SilentlyContinue |
        Select-Object LocalAddress, LocalPort, OwningProcess
}
$tcp = Try-Collect 'tcp' {
    Get-NetTCPConnection -LocalPort $QuicPort -ErrorAction SilentlyContinue |
        Select-Object LocalAddress, LocalPort, State, OwningProcess
}
$disk = Try-Collect 'disk' {
    Get-PSDrive -PSProvider FileSystem | Select-Object Name, Root, Used, Free, @{n='used_bytes';e={$_.Used}}, @{n='free_bytes';e={$_.Free}}
}

$sourceManifest = $null
if ($IncludeSourceManifest) {
    $excluded = '\\(target|target-[^\\]+|node_modules|artifacts|\.git|dist|test-results)(\\|$)'
    $sourceManifest = Try-Collect 'source_manifest' {
        Get-ChildItem -LiteralPath $SourceRoot -Recurse -File -ErrorAction Stop |
            Where-Object { $_.FullName -notmatch $excluded } |
            Sort-Object FullName |
            ForEach-Object {
                [ordered]@{ path = $_.FullName.Substring($SourceRoot.Length).TrimStart('\\','/'); length = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
            }
    }
}

$result = if ($errors.Count -eq 0) { 'passed' } else { 'preflight_failed' }
$report = [ordered]@{
    profile = 'wrp-real-machine-preflight/1'
    run_id = $RunId
    node_id = $NodeId
    result = $result
    collected_utc = $utcNow.ToString('o')
    operating_system = $os
    computer = $computer
    time = $time
    network = [ordered]@{ addresses = @($addresses); ipv6_routes = @($routes); dns_aaaa = @($dns); udp = @($udp); tcp = @($tcp); quic_port = $QuicPort }
    resources = [ordered]@{ disks = @($disk) }
    errors = @($errors)
    privacy = [ordered]@{ private_keys_collected = $false; credentials_collected = $false; payloads_collected = $false; addresses_redacted = $false }
    source_manifest_included = [bool]$IncludeSourceManifest
}
$report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'preflight.json') -Encoding utf8
if ($sourceManifest) { $sourceManifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'source-manifest.json') -Encoding utf8 }
$checksums = Get-ChildItem -LiteralPath $OutputDirectory -File | ForEach-Object { $h = Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256; "$($h.Hash.ToLowerInvariant())  $($_.Name)" }
$checksums | Set-Content -LiteralPath (Join-Path $OutputDirectory 'checksums.sha256') -Encoding ascii
Write-Output ($report | ConvertTo-Json -Depth 4)
if ($errors.Count -gt 0) { exit 2 }
