[CmdletBinding()]
param(
    [string] $ProbeHost = 'ipv6.google.com',
    [string] $ReportPath,
    [switch] $RedactAddresses
)

$ErrorActionPreference = 'Stop'

function Test-GlobalIpv6Address {
    param([string] $Address)
    try {
        $parsed = [System.Net.IPAddress]::Parse(($Address -split '%')[0])
        if ($parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return $false }
        $bytes = $parsed.GetAddressBytes()
        # IANA Global Unicast Allocation is currently 2000::/3.
        if (($bytes[0] -band 0xE0) -ne 0x20) { return $false }
        # Exclude documentation prefixes inside this allocation.
        if ($bytes[0] -eq 0x20 -and $bytes[1] -eq 0x01 -and $bytes[2] -eq 0x0d -and $bytes[3] -eq 0xb8) { return $false }
        if ($bytes[0] -eq 0x3f -and $bytes[1] -eq 0xff -and ($bytes[2] -band 0xF0) -eq 0) { return $false }
        return $true
    }
    catch {
        return $false
    }
}

$timestamp = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
$errors = [System.Collections.Generic.List[string]]::new()
$upAdapters = @(Get-NetAdapter | Where-Object Status -eq 'Up')
$interfaces = @(
    Get-NetIPInterface -AddressFamily IPv6 |
        Where-Object { $_.ConnectionState -eq 'Connected' } |
        ForEach-Object {
            [pscustomobject]@{
                alias = $_.InterfaceAlias
                index = $_.InterfaceIndex
                router_discovery = [string]$_.RouterDiscovery
                dhcpv6 = [string]$_.Dhcp
                ignore_default_routes = [bool]$_.IgnoreDefaultRoutes
            }
        }
)
$routes = @(
    Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue |
        Where-Object State -eq 'Alive' |
        ForEach-Object {
            $ipInterface = Get-NetIPInterface -AddressFamily IPv6 -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
            [pscustomobject]@{
                alias = $ipInterface.InterfaceAlias
                index = $_.InterfaceIndex
                next_hop = if ($RedactAddresses) { '<redacted>' } else { $_.NextHop }
                metric = $_.RouteMetric
            }
        }
)
$globalAddresses = @(
    Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.AddressState -eq 'Preferred' -and (Test-GlobalIpv6Address $_.IPAddress)
        } |
        ForEach-Object {
            [pscustomobject]@{
                alias = $_.InterfaceAlias
                index = $_.InterfaceIndex
                address = if ($RedactAddresses) { '<redacted>' } else { $_.IPAddress }
                prefix_length = $_.PrefixLength
                origin = [string]$_.PrefixOrigin
                suffix_origin = [string]$_.SuffixOrigin
            }
        }
)

$dns = @()
$dnsError = $null
try {
    $dns = @(Resolve-DnsName -Name $ProbeHost -Type AAAA -DnsOnly -ErrorAction Stop |
        Where-Object Type -eq 'AAAA' |
        Select-Object -ExpandProperty Name)
    if ($dns.Count -eq 0) { $dnsError = 'No AAAA answer returned' }
}
catch {
    $dnsError = $_.Exception.Message
    $errors.Add('DNS AAAA query failed')
}

$probe = [pscustomobject]@{ attempted = $false; succeeded = $false; exit_code = $null; host = $ProbeHost }
try {
    $null = Get-Command curl.exe -ErrorAction Stop
    $probe.attempted = $true
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $probeOutput = & curl.exe -6 -sS -o NUL -w '%{http_code}' --connect-timeout 8 --max-time 12 "https://$ProbeHost/" 2>&1
        $probe.exit_code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    $probe.succeeded = ($LASTEXITCODE -eq 0)
    if (-not $probe.succeeded) { $errors.Add('IPv6-only HTTPS probe failed') }
}
catch {
    $errors.Add("IPv6-only HTTPS probe could not run: $($_.Exception.Message)")
}

if ($globalAddresses.Count -eq 0) { $errors.Add('No preferred global unicast IPv6 address is configured') }
if ($routes.Count -eq 0) { $errors.Add('No alive IPv6 default route is configured') }
if ($dnsError) { $errors.Add('AAAA DNS resolution is unavailable') }

$report = [ordered]@{
    schema = 'wrp-ipv6-preflight/1'
    checked_at_utc = $timestamp
    host_name = [Environment]::MachineName
    os = [System.Environment]::OSVersion.VersionString
    result = if ($errors.Count -eq 0) { 'outbound_ipv6_ready' } else { 'outbound_ipv6_not_ready' }
    inbound_public_reachability = 'not_tested_by_this_script'
    up_adapters = @($upAdapters | ForEach-Object { [pscustomobject]@{ name = $_.Name; index = $_.ifIndex } })
    ipv6_interfaces = $interfaces
    global_ipv6_addresses = $globalAddresses
    default_routes = $routes
    dns_aaaa = [pscustomobject]@{ host = $ProbeHost; records_found = ($dns.Count -gt 0); error = $dnsError }
    ipv6_only_https_probe = $probe
    errors = @($errors)
    interpretation = 'Outbound success does not prove that external peers can reach this host or that WRP QUIC UDP is open.'
}

$json = $report | ConvertTo-Json -Depth 8
if ($ReportPath) {
    $resolvedPath = [System.IO.Path]::GetFullPath($ReportPath)
    $parent = [System.IO.Path]::GetDirectoryName($resolvedPath)
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        throw "Report directory does not exist: $parent"
    }
    [System.IO.File]::WriteAllText($resolvedPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}
Write-Output $json
if ($errors.Count -gt 0) { exit 2 }
exit 0
