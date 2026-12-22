#requires -Version 5.1
<#
.SYNOPSIS
Starts or stops a local ETW trace for Microsoft-Windows-LUA in a lab VM.

.DESCRIPTION
Operator aid for the disposable offline Windows 11 VM procedure in
docs/UAC-VALIDATION.md. Produces a raw ETL file only; sanitize and extract
fixtures locally before committing anything.
#>
[CmdletBinding()]
param(
    [ValidateSet('Start', 'Stop')]
    [string]$Action = 'Start',
    [string]$OutputDirectory = (Join-Path (Get-Location) 'uac-capture')
)

$ErrorActionPreference = 'Stop'
$sessionName = 'SudoletUacCapture'
$providerGuid = '{93c05d69-51a3-485e-877f-1806a8731346}'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell prompt in the disposable lab VM.'
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$etlPath = Join-Path $OutputDirectory 'lua-capture.etl'

if ($Action -eq 'Start') {
    if (Test-Path -LiteralPath $etlPath) {
        throw "Refusing to overwrite existing capture: $etlPath"
    }

    & logman.exe create trace $sessionName -p $providerGuid 0xFFFFFFFF 5 -o $etlPath -ets
    if ($LASTEXITCODE -ne 0) {
        throw "logman.exe create trace failed with exit code $LASTEXITCODE."
    }

    Write-Host "Started $sessionName -> $etlPath"
    Write-Host 'Run one scenario from docs/UAC-VALIDATION.md, record the observed outcome, then run this script with -Action Stop.'
}
else {
    & logman.exe stop $sessionName -ets
    if ($LASTEXITCODE -ne 0) {
        throw "logman.exe stop failed with exit code $LASTEXITCODE."
    }

    if (-not (Test-Path -LiteralPath $etlPath)) {
        throw "Capture file was not found: $etlPath"
    }

    $hash = (Get-FileHash -LiteralPath $etlPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "Stopped $sessionName. Raw capture: $etlPath"
    Write-Host "SHA256: $hash"
    Write-Host 'Keep the ETL local. Extract, sanitize, and review before creating any committed fixture.'
}
