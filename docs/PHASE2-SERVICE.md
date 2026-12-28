# Phase 2: service install and lifecycle tests

Phase 1 passed on the owner's Windows in both shells (TESTING.md).
**Nothing in this phase has been run.** The scripts were only parsed for syntax
errors with PowerShell 7.4 on Linux; they target Windows PowerShell 5.1.

## 1. Build (development machine, normal shell, project folder)

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-vm-bundle.ps1
```

Copy `vm-bundle\` to the VM, for example to `C:\cfss-bundle`.

## 2. Install (VM, take a snapshot first, administrator shell)

```powershell
cd C:\cfss-bundle
powershell -ExecutionPolicy Bypass -File .\install-broker.ps1
```

Then **sign out and sign in again**.

## 3. Check as a normal user (VM, normal shell)

```powershell
C:\cfss-bundle\status.exe
```

Expected: `state Ready`, only `GetBrokerStatus` enabled.

## 4. Lifecycle tests (VM, administrator shell)

```powershell
cd C:\cfss-bundle
powershell -ExecutionPolicy Bypass -File .\test-broker-service.ps1 -ConfirmDisposableVm
```

Expected: `SUMMARY: 11 passed, 0 failed`. A failed start reports exit code 1066
with the failed step: 2 storage, 4 policy, 6 pipe or client group.

## 5. Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall-broker.ps1 -RemoveData -RemoveGroup
```

## Send back

The output of steps 3 and 4. If a step fails, also
`sc.exe query CFSSBroker` and `C:\ProgramData\CFSS\Audit\audit.log` if present.
If Defender removes a file, send the threat name from Protection history; do not
add an exclusion under Program Files.

## Not covered

Stop while a client holds a connection (unit tests cover it on an unshared test
pipe only), reboot with the service installed, service recovery settings,
reducing the service's privileges, code signing and an MSI.
