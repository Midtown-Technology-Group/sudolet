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
# Microsoft-Windows-LUA uses high-bit 64-bit keywords; a 32-bit mask enables no events.
$keywordMask = '0xFFFFFFFFFFFFFFFF'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell prompt in the disposable lab VM.'
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$etlPath = [System.IO.Path]::GetFullPath((Join-Path $OutputDirectory 'lua-capture.etl'))
$stateFile = Join-Path ([System.IO.Path]::GetTempPath()) 'sudolet-uac-capture-active.txt'

if ($Action -eq 'Start') {
    if (Test-Path -LiteralPath $stateFile) {
        $active = (Get-Content -LiteralPath $stateFile -Raw).Trim()
        throw "A capture is already recorded as active ($active). Stop it first or remove the stale marker: $stateFile"
    }

    if (Test-Path -LiteralPath $etlPath) {
        throw "Refusing to overwrite existing capture: $etlPath"
    }

    & logman.exe create trace $sessionName -p $providerGuid $keywordMask 5 -o $etlPath -ets
    if ($LASTEXITCODE -ne 0) {
        throw "logman.exe create trace failed with exit code $LASTEXITCODE."
    }

    Set-Content -LiteralPath $stateFile -Value $etlPath -Encoding UTF8
    Write-Host "Started $sessionName -> $etlPath"
    Write-Host 'Run one scenario from docs/UAC-VALIDATION.md, record the observed outcome, then run this script with -Action Stop and the same -OutputDirectory.'
}
else {
    if (-not (Test-Path -LiteralPath $stateFile)) {
        throw "No active capture marker was found: $stateFile"
    }

    $activeEtlPath = (Get-Content -LiteralPath $stateFile -Raw).Trim()
    if (-not [string]::Equals($activeEtlPath, $etlPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Active capture is at $activeEtlPath, not $etlPath. Re-run -Action Stop with the matching -OutputDirectory; the session was not stopped."
    }

    & logman.exe stop $sessionName -ets
    if ($LASTEXITCODE -ne 0) {
        throw "logman.exe stop failed with exit code $LASTEXITCODE."
    }

    if (-not (Test-Path -LiteralPath $activeEtlPath)) {
        throw "Capture file was not found: $activeEtlPath"
    }

    $hash = (Get-FileHash -LiteralPath $activeEtlPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Remove-Item -LiteralPath $stateFile -Force
    Write-Host "Stopped $sessionName. Raw capture: $activeEtlPath"
    Write-Host "SHA256: $hash"
    Write-Host 'Keep the ETL local. Extract, sanitize, and review before creating any committed fixture.'
}
