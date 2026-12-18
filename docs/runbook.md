# Runbook: one server, start to finish

For each Windows Server with IIS (or with the .NET Framework, run with
`-IncludeNonIIS`). One run per host at a time. The scripts never restart the
server; you do.

```
1. Update-IISServer -WhatIf          dry run
2. Update-IISServer                  install          FAILED? -> Repair-WindowsUpdate, then 2 again
3. Restart
4. Update-IISServer -RotateKeys      verify and rotate the machine keys
5. Check the applications and sign-ins
6. Intrusion check, clean up, record the result
```

## Before you start

- [ ] Nobody else is patching this host. Pause the RMM patch policy for it.
- [ ] You know whether the site sits behind a load balancer with more nodes.
      Rotate keys on all nodes together.
- [ ] A restart window is agreed. 2016 can take about two hours in total.
- [ ] On a domain controller, another DC is up before you restart it.

## 0. Get the scripts

Server 2016 needs TLS 1.2 turned on first, or the download fails with
*Could not create SSL/TLS secure channel*.

Download and run in one line (the script runs in its own process, so the
window stays open; add parameters at the end):

```powershell
[Net.ServicePointManager]::SecurityProtocol='Tls12'; $f="$env:TEMP\Update-IISServer.ps1"; irm https://raw.githubusercontent.com/pipebreak33/iis-nemesiis-response/main/scripts/Update-IISServer.ps1 -OutFile $f; powershell -NoProfile -ExecutionPolicy Bypass -File $f -RotateKeys -WhatIf
```

```powershell
[Net.ServicePointManager]::SecurityProtocol='Tls12'; $f="$env:TEMP\Repair-WindowsUpdate.ps1"; irm https://raw.githubusercontent.com/pipebreak33/nemesiis-toolkit/main/scripts/Repair-WindowsUpdate.ps1 -OutFile $f; powershell -NoProfile -ExecutionPolicy Bypass -File $f
```

The rest of this runbook writes `.\<script>.ps1` for short. Already patched? Check the
build before anything else:

```powershell
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
```

Fixed builds: 2016 `9784`, 2019 `9625`, 2022 `6019`, 2025 `34034` (or `33922`
with hotpatch). At or above it, only the .NET check and the key rotation are
left; the RMM's old findings disappear after a new scan.

## 1. Dry run

```powershell
.\Update-IISServer.ps1 -RotateKeys -WhatIf
```

The line says what would be installed. `SKIPPED: no IIS` means *not evaluated*:
run with `-IncludeNonIIS` if the host has the .NET Framework.

## 2. Install

```powershell
.\Update-IISServer.ps1 -RotateKeys -IncludeNonIIS
```

| Result | Next |
|---|---|
| `REBOOT REQUIRED` | Step 3 |
| `REBOOT PENDING` | Restart, run step 2 again |
| `FAILED: wusa already running` | Someone else is installing. Wait, restart, run once. |
| `FAILED: ...` with a code | Look it up in [errors.md](errors.md), then run the repair script |
| `OK` | Already patched and rotated, go to step 5 |

### When it fails

```powershell
.\Repair-WindowsUpdate.ps1            # reports what is wrong, changes nothing
.\Repair-WindowsUpdate.ps1 -Apply     # runs the repairs it listed
```

If RestoreHealth cannot find source files, mount an ISO of the same build and
point at it:

```powershell
Get-WindowsImage -ImagePath D:\sources\install.wim   # find the index of your edition
.\Repair-WindowsUpdate.ps1 -Apply -Source wim:D:\sources\install.wim:2
```

With `-Apply` the script waits for a running DISM or a working `TiWorker`
(`-WaitMinutes`, default 60; never stops them); a running `wusa` gives `FAILED`
at once. Set the RMM script timeout to `-WaitMinutes` plus 90 minutes (default
150 minutes).

`FIXED` means run step 2 again (restart first if it says so). `NEEDS ACTION`
names what you have to do by hand: network access, the secure channel or the
servicing stack.

## 3. Restart

Expect 5–15 minutes; longer if an installation was interrupted.

## 4. Verify and rotate

Run step 2 again. It verifies the build and `System.Web`, then rotates the
machine keys and restarts IIS:

```
OK: patched, machine keys rotated for 6 site(s)/app(s) | <host> | 00:00:40
```

## 5. Check

- Open every site; sign in once. Users are signed out by the rotation.
- RD Gateway or other domain sign-ins fail? Check the secure channel first
  (`Test-ComputerSecureChannel`), see [errors.md](errors.md).
- Rollback of the keys: restore `web.config` from `C:\Temp\MachineKeyBackup`,
  `iisreset /restart`.

## 6. Finish

- [ ] Intrusion check on hosts that were exposed before the patch.
- [ ] Delete `C:\Temp\MachineKeyBackup` (holds the old keys) and
      `C:\Temp\IISServerUpdate` once the applications work.
- [ ] Run a patch scan in the RMM so the inventory catches up.
- [ ] Record the result line in the ticket.

## RMM presets

Run as System. Two presets per script are enough:

| Script | Preset | Parameters |
|---|---|---|
| Update-IISServer | Dry run | `-IncludeNonIIS -RotateKeys -CustomField iisPatchStatus -WhatIf` |
| Update-IISServer | Live | `-IncludeNonIIS -RotateKeys -CustomField iisPatchStatus` |
| Repair-WindowsUpdate | Diagnose | `-CustomField iisPatchStatus` |
| Repair-WindowsUpdate | Repair | `-Apply -CustomField iisPatchStatus` (script timeout 150 min, or `-WaitMinutes` + 90) |

Exit code 1 only for `FAILED` (and `NEEDS ACTION` from the repair script), so
`SKIPPED` and `REBOOT PENDING` show as success in the RMM. Read the custom
field, not the job status.
