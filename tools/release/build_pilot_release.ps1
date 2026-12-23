param(
    [string]$OutputRoot = (Join-Path $PSScriptRoot '..\..\..\WRP-Pilot-Release'),
    [string]$TargetDirectory,
    [string]$Version = '0.1.0-alpha.13',
    [string]$WebDirectory,
    [switch]$WithNative
)
# Use a locked, optimized build from a clean commit. Never accept a directory of loose executables.
$ErrorActionPreference = 'Stop'
$arguments = @('-B', (Join-Path $PSScriptRoot 'preview.py'), '--output', $OutputRoot, '--version', $Version)
if ($TargetDirectory) { $arguments += @('--target-dir', $TargetDirectory) }
if ($WebDirectory) { $arguments += @('--web', $WebDirectory) }
if ($WithNative) { $arguments += @('--with-native') }
& python @arguments
if ($LASTEXITCODE -ne 0) { throw 'Preview packaging failed' }
