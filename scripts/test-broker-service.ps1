#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
Start, stop and failure tests against the installed service. DISPOSABLE VM ONLY:
it renames CFSS directories and the CFSS Users group, then restores them.
Take a snapshot first.
#>
[CmdletBinding()]
param(
    [switch]$ConfirmDisposableVm,
    [string]$StatusExe = (Join-Path $PSScriptRoot 'status.exe'),
    [string]$PolicyPath = (Join-Path $PSScriptRoot 'strict-exe.yaml')
)
$ErrorActionPreference = 'Stop'
$service = 'CFSSBroker'
$group = 'CFSS Users'
$data = Join-Path $env:ProgramData 'CFSS'
$policy = Join-Path $data 'Policies\strict-exe-untrusted-v1.yaml'
$results = New-Object System.Collections.ArrayList

if (-not $ConfirmDisposableVm) { throw 'Re-run with -ConfirmDisposableVm on a disposable VM.' }
foreach ($file in $StatusExe, $PolicyPath) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Not found: $file" }
}
if (-not (Get-Service -Name $service -ErrorAction SilentlyContinue)) { throw 'Install the service first.' }
if (-not (& whoami.exe /groups | Select-String -SimpleMatch $group)) {
    throw "This session's token has no '$group' group. Sign out and in again."
}

function Get-Info { Get-CimInstance Win32_Service -Filter "Name='$service'" }

function Wait-Settled {
    for ($i = 0; $i -lt 100; $i++) {
        $info = Get-Info
        if ($info.State -in 'Running', 'Stopped') { return $info }
        Start-Sleep -Milliseconds 200
    }
    throw "Service did not settle: $((Get-Info).State)"
}

function Start-Broker {
    & sc.exe start $service | Out-Null
    Start-Sleep -Milliseconds 500
    return Wait-Settled
}

function Stop-Broker {
    if ((Get-Info).State -ne 'Stopped') { Stop-Service -Name $service -Force }
    return Wait-Settled
}

function Assert($condition, $message) { if (-not $condition) { throw $message } }

function Assert-State($expected) {
    $out = ''
    for ($i = 0; $i -lt 20; $i++) {
        $out = (& cmd.exe /c "`"$StatusExe`" 2>&1") -join "`n"
        if ($out -match "state $expected\b") { return }
        Start-Sleep -Milliseconds 250
    }
    throw "Expected state $expected, got: $out"
}

function Assert-Running($expected) {
    $info = Start-Broker
    Assert ($info.State -eq 'Running') "start failed: exit $($info.ExitCode)/$($info.ServiceSpecificExitCode)"
    Assert-State $expected
}

function Assert-StartFails($step) {
    $info = Start-Broker
    Assert ($info.State -eq 'Stopped') "expected a failed start, state is $($info.State)"
    Assert ($info.ExitCode -eq 1066 -and $info.ServiceSpecificExitCode -eq $step) `
        "expected 1066/$step, got $($info.ExitCode)/$($info.ServiceSpecificExitCode)"
}

# Runs $Body from a stopped service; $Restore always runs.
function Test-Case($Name, [scriptblock]$Body, [scriptblock]$Restore = {}) {
    $verdict = 'PASS'; $detail = ''
    try {
        Stop-Broker | Out-Null
        & $Body
    } catch {
        $verdict = 'FAIL'; $detail = "$_"
    } finally {
        try { Stop-Broker | Out-Null; & $Restore }
        catch { $verdict = 'FAIL'; $detail += " RESTORE FAILED: $_" }
    }
    [void]$results.Add("$verdict  $Name  $detail")
    Write-Host $results[$results.Count - 1]
    if ($detail -like '*RESTORE FAILED*') { throw 'Stopping: revert the VM snapshot.' }
}

Test-Case 'runs as the virtual account' {
    Assert ((Get-Info).StartName -eq "NT SERVICE\$service") "account is $((Get-Info).StartName)"
}
Test-Case 'start reaches Ready' { Assert-Running 'Ready' }
Test-Case 'stop is clean and restart works' {
    Assert-Running 'Ready'
    $info = Stop-Broker
    Assert ($info.State -eq 'Stopped' -and $info.ExitCode -eq 0) "exit $($info.ExitCode)"
    & cmd.exe /c "`"$StatusExe`" >nul 2>&1"
    Assert ($LASTEXITCODE -ne 0) 'status answered while stopped'
    Assert-Running 'Ready'
}
Test-Case 'no policy gives Degraded' {
    Remove-Item -LiteralPath $policy
    Assert-Running 'Degraded'
} { Copy-Item -LiteralPath $PolicyPath -Destination $policy -Force }
Test-Case 'invalid policy fails at step 4' {
    Set-Content -LiteralPath $policy -Value '{' -Encoding Ascii
    Assert-StartFails 4
} { Copy-Item -LiteralPath $PolicyPath -Destination $policy -Force }
Test-Case 'extra ACL entry fails at step 2' {
    & icacls.exe "$data\Audit" /grant '*S-1-5-32-545:(OI)(CI)R' | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'icacls grant failed'
    Assert-StartFails 2
} {
    & icacls.exe "$data\Audit" /remove:g '*S-1-5-32-545' | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'icacls remove failed'
}
Test-Case 'pre-created root fails at step 2' {
    Rename-Item -LiteralPath $data -NewName 'CFSS.testbak'
    New-Item -ItemType Directory -Path $data | Out-Null
    Assert-StartFails 2
} {
    if (Test-Path -LiteralPath "$data.testbak") {
        if (Test-Path -LiteralPath $data) { & cmd.exe /c rmdir /s /q "$data" }
        Rename-Item -LiteralPath "$data.testbak" -NewName 'CFSS'
    }
}
Test-Case 'junction root fails at step 2' {
    Rename-Item -LiteralPath $data -NewName 'CFSS.testbak'
    New-Item -ItemType Directory -Path "$data.target" | Out-Null
    & cmd.exe /c mklink /J "$data" "$data.target" | Out-Null
    Assert ($LASTEXITCODE -eq 0) 'mklink failed'
    Assert-StartFails 2
    Assert (-not (Get-ChildItem -LiteralPath "$data.target" -Force)) 'wrote through the junction'
} {
    if (Test-Path -LiteralPath "$data.testbak") {
        # Without /s this removes the junction only.
        if (Test-Path -LiteralPath $data) { & cmd.exe /c rmdir "$data" }
        if (Test-Path -LiteralPath "$data.target") { Remove-Item -LiteralPath "$data.target" }
        Rename-Item -LiteralPath "$data.testbak" -NewName 'CFSS'
    }
}
Test-Case 'missing client group fails at step 6' {
    Rename-LocalGroup -Name $group -NewName 'CFSS Users testbak'
    Assert-StartFails 6
} {
    if (Get-LocalGroup -Name 'CFSS Users testbak' -ErrorAction SilentlyContinue) {
        Rename-LocalGroup -Name 'CFSS Users testbak' -NewName $group
    }
}
Test-Case 'recovers after all failures' { Assert-Running 'Ready' }
Test-Case 'audit records start and stop' {
    $log = Get-Content -LiteralPath "$data\Audit\audit.log" -Raw
    Assert ($log -match '"op":"ServiceStart"') 'no ServiceStart record'
    Assert ($log -match '"op":"ServiceStop"') 'no ServiceStop record'
}

$failed = @($results | Where-Object { $_ -like 'FAIL*' }).Count
Write-Host "SUMMARY: $($results.Count - $failed) passed, $failed failed"
if ($failed) { exit 1 }
