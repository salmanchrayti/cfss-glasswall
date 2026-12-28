#Requires -Version 5.1
<# Run on the build machine (no elevation). Produces vm-bundle\ to copy to the VM. #>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
# Static C runtime, so that a clean VM needs no redistributable. --target keeps
# the flag away from build scripts and proc macros.
$triple = ((& rustc -vV) -match '^host: ')[0].Substring(6)
$target = Join-Path $root 'target\vm'
$previous = $env:RUSTFLAGS
$env:RUSTFLAGS = '-C target-feature=+crt-static'
try {
    & cargo build --locked --release --target $triple --target-dir $target -p cfss-broker
    if ($LASTEXITCODE -ne 0) { throw 'broker build failed' }
    & cargo build --locked --release --target $triple --target-dir $target -p cfss-client --example status
    if ($LASTEXITCODE -ne 0) { throw 'status build failed' }
} finally {
    $env:RUSTFLAGS = $previous
}
$bundle = Join-Path $root 'vm-bundle'
New-Item -ItemType Directory -Path $bundle -Force | Out-Null
Copy-Item "$target\$triple\release\cfss-broker.exe", "$target\$triple\release\examples\status.exe", `
    "$root\policies\strict-exe.yaml", "$PSScriptRoot\install-broker.ps1", `
    "$PSScriptRoot\uninstall-broker.ps1", "$PSScriptRoot\test-broker-service.ps1" $bundle -Force
Get-FileHash "$bundle\*.exe" -Algorithm SHA256 | Format-Table Hash, Path
Write-Host "Copy this folder to the VM: $bundle"
