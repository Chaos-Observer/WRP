# Offline function tests. Parsing extracts only the classifier function so this
# suite never runs network probes, enumerates adapters or changes configuration.
$ErrorActionPreference = 'Stop'
$tokens = $null
$parseErrors = $null
$scriptPath = Join-Path $PSScriptRoot 'check_public_ipv6.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw 'PowerShell parse errors in IPv6 preflight' }
$definition = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-GlobalIpv6Address' }, $true)
if ($null -eq $definition) { throw 'IPv6 classifier not found' }
. ([scriptblock]::Create($definition.Extent.Text))
$cases = @(
    @{address='2606:4700:4700::1111'; expected=$true},
    @{address='2001:4860:4860::8888'; expected=$true},
    @{address='2400:3200::1'; expected=$true},
    @{address='2a00:1450::1'; expected=$true},
    @{address='::1'; expected=$false},
    @{address='::'; expected=$false},
    @{address='fe80::1%12'; expected=$false},
    @{address='fd00::1'; expected=$false},
    @{address='fc00::1'; expected=$false},
    @{address='ff02::1'; expected=$false},
    @{address='192.168.9.1'; expected=$false},
    @{address='8.8.8.8'; expected=$false},
    @{address='::ffff:8.8.8.8'; expected=$false},
    @{address='2001:db8::1'; expected=$false},
    @{address='3fff::1'; expected=$false},
    @{address='3fff:f::1'; expected=$false},
    @{address='invalid'; expected=$false}
)
foreach ($case in $cases) {
    $actual = Test-GlobalIpv6Address $case.address
    if ($actual -ne $case.expected) { throw "Unexpected classification for $($case.address)" }
}
[pscustomobject]@{ passed=$true; tests=$cases.Count; scope='offline_address_classifier_and_powershell_syntax'; network_changes=$false } | ConvertTo-Json
