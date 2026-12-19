#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallDirectory,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$resolved = (Resolve-Path -LiteralPath $InstallDirectory).Path
$uiPath = Join-Path $resolved 'SudoletUI.exe'

if (-not $Uninstall -and -not (Test-Path -LiteralPath $uiPath -PathType Leaf)) {
    throw "SudoletUI.exe was not found in $resolved"
}

$extensions = @('.exe', '.msi', '.bat', '.cmd')
$baseKey = 'HKLM:\SOFTWARE\Classes\SystemFileAssociations'

foreach ($extension in $extensions) {
    $runKey = Join-Path $baseKey ($extension + '\shell\Sudolet.Run')
    if ($Uninstall) {
        if (Test-Path -LiteralPath $runKey) {
            Remove-Item -LiteralPath $runKey -Recurse -Force
        }
        continue
    }

    New-Item -Path $runKey -Force | Out-Null
    Set-ItemProperty -LiteralPath $runKey -Name 'MUIVerb' -Value 'Run with Sudolet'
    Set-ItemProperty -LiteralPath $runKey -Name 'Icon' -Value ('"' + $uiPath + '",0')
    $commandKey = Join-Path $runKey 'command'
    New-Item -Path $commandKey -Force | Out-Null
    Set-Item -LiteralPath $commandKey -Value ('"' + $uiPath + '" --run "%1"')
}

if ($Uninstall) {
    Write-Host 'Removed Sudolet shell verbs.'
}
else {
    Write-Host ('Registered Sudolet shell verbs for ' + ($extensions -join ', ') + ' using ' + $uiPath)
}
