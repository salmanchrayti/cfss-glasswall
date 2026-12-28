#Requires -Version 5.1
#Requires -RunAsAdministrator
<# Removes the CFSS Broker service. Data and the group are kept unless asked. #>
[CmdletBinding()]
param([switch]$RemoveData, [switch]$RemoveGroup)
$ErrorActionPreference = 'Stop'
$service = 'CFSSBroker'
$installDir = Join-Path $env:ProgramFiles 'CFSS'
$data = Join-Path $env:ProgramData 'CFSS'

$existing = Get-Service -Name $service -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') { Stop-Service -Name $service -Force }
    & sc.exe delete $service | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed with $LASTEXITCODE" }
}
$binary = Join-Path $installDir 'cfss-broker.exe'
if (Test-Path -LiteralPath $binary) {
    # The process can take a moment to release its image after stopping.
    for ($i = 0; (Test-Path -LiteralPath $binary); $i++) {
        try { Remove-Item -LiteralPath $binary -Force }
        catch { if ($i -ge 20) { throw }; Start-Sleep -Milliseconds 500 }
    }
}
if ((Test-Path -LiteralPath $installDir) -and -not (Get-ChildItem -LiteralPath $installDir -Force)) {
    Remove-Item -LiteralPath $installDir
}
if ($RemoveData -and (Test-Path -LiteralPath $data)) {
    $item = Get-Item -LiteralPath $data -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "$data is a junction or link. Nothing was deleted; inspect it."
    }
    # rmdir removes junctions found inside the tree without following them.
    & cmd.exe /c rmdir /s /q "$data"
    if (Test-Path -LiteralPath $data) { throw "Could not remove $data" }
}
if ($RemoveGroup -and (Get-LocalGroup -Name 'CFSS Users' -ErrorAction SilentlyContinue)) {
    Remove-LocalGroup -Name 'CFSS Users'
}
Write-Host 'Uninstalled.'
