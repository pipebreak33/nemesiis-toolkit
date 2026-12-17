# nemesiis-toolkit

Everything needed to get a Windows Server patched against the December 2026
IIS and .NET Framework vulnerabilities (CVE-2026-105519, CVE-2026-142748,
"NemesIIS"), and to get past the errors that stop the update from installing.

The patching itself is done by
[`Update-IISServer.ps1`](https://github.com/pipebreak33/iis-nemesiis-response)
in the companion repository, which also documents the background and the
results. This repository is the field kit around it: a repair script, a
catalog of the errors met during the response and a runbook.

| | |
|---|---|
| [`scripts/Repair-WindowsUpdate.ps1`](scripts/Repair-WindowsUpdate.ps1) | Finds why an update does not install and fixes what can be fixed safely |
| [`docs/errors.md`](docs/errors.md) | Every error code and situation met, with the fix that worked |
| [`docs/runbook.md`](docs/runbook.md) | One server from dry run to rotated keys, plus RMM presets |
| [`tests/`](tests) | Pester tests, run on any OS |

## Quick start

One line on the server, as administrator. It turns on TLS 1.2 (Windows
PowerShell 5.1 on Server 2016 uses TLS 1.0 by default and GitHub refuses it),
downloads the script to `%TEMP%` and runs it in its own process, so the window
stays open and parameters work.

Diagnose, changes nothing:

```powershell
[Net.ServicePointManager]::SecurityProtocol='Tls12'; $f="$env:TEMP\Repair-WindowsUpdate.ps1"; irm https://raw.githubusercontent.com/pipebreak33/nemesiis-toolkit/main/scripts/Repair-WindowsUpdate.ps1 -OutFile $f; powershell -NoProfile -ExecutionPolicy Bypass -File $f
```

Repair: the same line with `-Apply` at the end. Any other parameter goes
there too, for example `-Apply -Source wim:D:\sources\install.wim:2`.

The patch script from the companion repository, dry run (drop `-WhatIf` to
install; restart when told, then run again):

```powershell
[Net.ServicePointManager]::SecurityProtocol='Tls12'; $f="$env:TEMP\Update-IISServer.ps1"; irm https://raw.githubusercontent.com/pipebreak33/iis-nemesiis-response/main/scripts/Update-IISServer.ps1 -OutFile $f; powershell -NoProfile -ExecutionPolicy Bypass -File $f -RotateKeys -WhatIf
```

Order: patch script; if it fails, repair script, then the patch script again.
The [runbook](docs/runbook.md) has the whole path.

## Repair-WindowsUpdate.ps1

Reads the server state and the update errors of the last 30 days (event 20
from the Windows Update client, and component store codes in `CBS.log`; CBS
logs harmless codes such as `0x80070002` on almost every run, so those are
ignored there), matches each
code against the [error catalog](docs/errors.md) and plans the repairs:

| Repair | When | What it does |
|---|---|---|
| Disk cleanup | Less than 10 GB free, or `0x80070070` | `DISM /StartComponentCleanup` (no `/ResetBase`, updates stay uninstallable), clears the download cache and temp files older than 7 days |
| Component reset | The Windows Update service does not start or its database is missing, `0xC8000710`, `0xC80001FE`, `0x80070002`, `0x80070003`, `0x8024a105`, `0x80246007`, or `-ResetComponents` | Stops the update services, renames `SoftwareDistribution` and `catroot2`, starts them again |
| Component store repair | `0x80073701`, `0x80073712`, `0x800f081f`, `0x800f0831`, `0x80070490`, DISM CheckHealth reports damage, or `-RepairComponentStore` | `DISM /RestoreHealth` (with `-Source` and `/LimitAccess` if given), then `sfc /scannow` |

What it deliberately does not do:

- **Restart the server.** It tells you when a restart is needed.
- **Stop a running `wusa`, DISM or a working `TiWorker`.** Killing an installation
  left `0x80240009` and a 15-minute restart during the response. It waits.
- **Repair what needs a human:** network access to Microsoft Update, a broken
  secure channel to the domain (needs a domain account), a missing servicing
  stack on 2016. These come back as `NEEDS ACTION` with the next step.

Without `-Apply` nothing is changed. The last line is the result:

```
DRY RUN: would run disk cleanup, component store repair; run again with -Apply | HOST01 | 00:00:41
FIXED: component store repair; run the update again | HOST01 | 00:24:10
NEEDS ACTION: channel Test-ComputerSecureChannel -Repair -Credential <domain account>; a local admin cannot | HOST01 | 00:00:12
```

| Status | Exit | Meaning |
|---|---|---|
| `OK` | 0 | No known problem found |
| `DRY RUN` | 0 | Problems found, repairs listed |
| `FIXED` | 0 | Repairs done; run the update again (restart first if it says so) |
| `REBOOT PENDING` | 0 | Restart first, then run again |
| `NEEDS ACTION` | 1 | A problem it cannot fix; the line says what to do |
| `FAILED` | 1 | A repair failed, or an installation is running |

Parameters: `-Apply`, `-ResetComponents`, `-RepairComponentStore`,
`-Source <wim:path:index>`, `-Days <n>` (default 30), `-MinFreeGB <n>`
(default 10) and `-CustomField <name>` to write the result line to a NinjaOne
text field. Runs on Windows PowerShell 5.1 as administrator or System.

## Tests

```powershell
Invoke-Pester ./tests
```

Windows-only commands are stubbed, so the tests run on macOS and Linux too.
They cover the error mapping, the order of repairs, the dry run, the stops for
a running installation and a pending restart, and the exit codes.

## Disclaimer

Provided as is, without warranty. Run the dry run first and test on a
non-critical host. The repairs change the update cache and the component
store; they do not touch applications or settings, but take a snapshot or
backup before running them on a host you cannot afford to lose.

## License

MIT
