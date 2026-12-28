#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
Installs the CFSS Broker service. Use on a disposable VM.
Stops at the first failure and does not repair existing state.
#>
[CmdletBinding()]
param(
    [string]$BinaryPath = (Join-Path $PSScriptRoot 'cfss-broker.exe'),
    [string]$PolicyPath = (Join-Path $PSScriptRoot 'strict-exe.yaml'),
    [string]$User = "$env:USERDOMAIN\$env:USERNAME"
)
$ErrorActionPreference = 'Stop'
$service = 'CFSSBroker'
$group = 'CFSS Users'
$installDir = Join-Path $env:ProgramFiles 'CFSS'
$installed = Join-Path $installDir 'cfss-broker.exe'

function Invoke-Sc {
    & sc.exe @args | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "sc.exe $args failed with $LASTEXITCODE" }
}

if (Get-Service -Name $service -ErrorAction SilentlyContinue) {
    throw "$service is already installed. Run uninstall-broker.ps1 first."
}
if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) { throw "Not found: $BinaryPath" }
if (-not (Test-Path -LiteralPath $PolicyPath -PathType Leaf)) { throw "Not found: $PolicyPath" }

if (-not (Get-LocalGroup -Name $group -ErrorAction SilentlyContinue)) {
    New-LocalGroup -Name $group -Description 'May connect to the CFSS Broker' | Out-Null
}
try {
    Add-LocalGroupMember -Group $group -Member $User
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'MemberExists*') { throw }
}

New-Item -ItemType Directory -Path $installDir -Force | Out-Null
Copy-Item -LiteralPath $BinaryPath -Destination $installed -Force

# Created stopped, then moved to the virtual account before the first start.
New-Service -Name $service -BinaryPathName "`"$installed`"" `
    -DisplayName 'CFSS Broker Service' -StartupType Manual | Out-Null
try {
    Invoke-Sc sidtype $service unrestricted
    Invoke-Sc config $service obj= "NT SERVICE\$service"
} catch {
    # Never leave the service registered under LocalSystem.
    & sc.exe delete $service | Out-Host
    throw
}

# The first start creates the protected directories and reports Degraded.
Start-Service -Name $service
$policies = Join-Path $env:ProgramData 'CFSS\Policies'
Copy-Item -LiteralPath $PolicyPath -Destination (Join-Path $policies 'strict-exe-untrusted-v1.yaml') -Force
Restart-Service -Name $service

Write-Host "Installed and running. $User was added to '$group'."
Write-Host 'SIGN OUT AND SIGN IN AGAIN before connecting or running the service test.'
