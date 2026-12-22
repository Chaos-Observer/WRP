param(
    [string]$OutputRoot = (Join-Path $PSScriptRoot '..\..\..\WRP-Pilot-Release'),
    [string]$TargetDirectory,
    [string]$Version = '0.1.0-alpha.11',
    [string]$WebDirectory
)
# Use a locked, optimized build from a clean commit. Never accept a directory of loose executables.
$ErrorActionPreference = 'Stop'
$arguments = @('-B', (Join-Path $PSScriptRoot 'preview.py'), '--output', $OutputRoot, '--version', $Version)
if ($TargetDirectory) { $arguments += @('--target-dir', $TargetDirectory) }
if ($WebDirectory) { $arguments += @('--web', $WebDirectory) }
& python @arguments
if ($LASTEXITCODE -ne 0) { throw 'Preview packaging failed' }
