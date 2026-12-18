<div align="center">

# nemesiis-toolkit

**Field kit for getting Windows patched against NemesIIS**

A repair script for Windows Update, a catalog of every error met during the
response and a runbook — December 2026.

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell&logoColor=white)
![Windows Server](https://img.shields.io/badge/Windows%20Server-2016%20%7C%202019%20%7C%202022%20%7C%202025-0078D4?logo=windows&logoColor=white)
![CVE](https://img.shields.io/badge/CVE-2026--105519%20%7C%202026--142748-B60205)
![Tests](https://img.shields.io/badge/Pester-81%20tests-brightgreen)
![Status](https://img.shields.io/badge/status-field%20kit-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

[Quick start](#quick-start) ·
[Symptoms](#which-tool-for-which-symptom) ·
[Repair script](#repair-windowsupdateps1) ·
[Monitoring](#following-a-long-repair) ·
[Errors](docs/errors.md) ·
[Runbook](docs/runbook.md) ·
[Tests](#tests) ·
[Limits](#known-limits)

</div>

The patching itself is done by
[`Update-IISServer.ps1`](https://github.com/pipebreak33/iis-nemesiis-response)
in the companion repository, which also covers the background and the
results. This repository holds what is needed around it: when an update does
not install, start here.

## What is in the repository

| Path | What it is |
|---|---|
| [`scripts/Repair-WindowsUpdate.ps1`](scripts/Repair-WindowsUpdate.ps1) | Finds why updates do not install and fixes what can be fixed safely |
| [`docs/errors.md`](docs/errors.md) | Every error code and situation met during the response, with the fix that worked, plus a worked example from start to finish |
| [`docs/runbook.md`](docs/runbook.md) | One server from dry run to rotated machine keys, with checklists and RMM presets |
| [`tests/`](tests) | Pester tests that run on any OS |

## Quick start

Run on the server as administrator or System. Each line turns on TLS 1.2
(Windows PowerShell 5.1 on Server 2016 uses TLS 1.0 by default, and GitHub
refuses it), downloads the script to `%TEMP%` and runs it in its own process,
so the window stays open and parameters work.

**1. Check the patch status** (changes nothing):

```powershell
[Net.ServicePointManager]::SecurityProtocol='Tls12'; $f="$env:TEMP\Update-IISServer.ps1"; irm https://raw.githubusercontent.com/pipebreak33/iis-nemesiis-response/main/scripts/Update-IISServer.ps1 -OutFile $f; powershell -NoProfile -ExecutionPolicy Bypass -File $f -IncludeNonIIS -RotateKeys -WhatIf
```

Drop `-WhatIf` to install. Restart when told, then run again.

**2. If the update fails, diagnose** (changes nothing):

```powershell
[Net.ServicePointManager]::SecurityProtocol='Tls12'; $f="$env:TEMP\Repair-WindowsUpdate.ps1"; irm https://raw.githubusercontent.com/pipebreak33/nemesiis-toolkit/main/scripts/Repair-WindowsUpdate.ps1 -OutFile $f; powershell -NoProfile -ExecutionPolicy Bypass -File $f
```

**3. Repair:** the same line with `-Apply` at the end. Then go back to step 1.

`$f` only exists in the window that ran the download. In a new window, run
the whole line again rather than `powershell ... -File $f`. GitHub caches raw
files for up to five minutes; right after a change, put the commit hash in the
URL instead of `main`.

## Which tool for which symptom

| Symptom | Start with |
|---|---|
| The RMM reports *Failed OS patch*, or lists vulnerabilities on a host you patched | Check the build first (step 1). The RMM's data may be stale; see the [worked example](docs/errors.md#worked-example-failed-os-patch-on-a-host-that-was-patched) |
| `Update-IISServer.ps1` ends with `FAILED` and a code | Look the code up in the [error catalog](docs/errors.md), then step 2 |
| Windows Update finds nothing, or the RMM's last patch scan is weeks old | Step 2. It checks whether the Windows Update service starts and whether its database exists |
| DISM or SFC reports a damaged component store | Step 2, then step 3. Without internet access: [repair from an ISO](#repairing-from-an-iso) |
| `REBOOT PENDING` that never goes away | Step 2. It tells real servicing restarts apart from file renames left by drivers |
| One server from start to finish | The [runbook](docs/runbook.md) |

## Repair-WindowsUpdate.ps1

### What it checks

- **Build and free space.** Build and UBR, and the free space on the system drive.
- **Installation and scan errors from the last 30 days.** Event 20 in the
  System log, and scan failures (event 25) in the Windows Update client's
  Operational log.
- **Component store codes in `CBS.log`.** Only those codes are read there: CBS
  logs harmless codes such as `0x80070002` on almost every run.
- **The component store.** Whether `DISM /CheckHealth` reports damage.
- **Errors that are history.** An error for an update that is installed now is
  shown as a note and ignored.
- **The Windows Update service.** Dry run: whether it has failed to start
  (events 7023, 7024, 7031) since the last reset, at most the last day, and
  nothing is started. With `-Apply` it starts the service to test it live. A
  missing database `DataStore.edb` and a disabled service are detected in both
  modes; the reset sets a disabled service to manual.
- **Errors that are history, part 2.** Errors older than the last component
  reset are ignored, and so are scan errors older than the last good scan.
  Store codes from `CBS.log` only count while `DISM /CheckHealth` still
  reports damage.
- **Pending restarts.** The servicing and Windows Update flags. File renames
  that drivers leave queued are shown as a note and do not block.
- **The secure channel to the domain** on member servers.
- **Server 2016 without servicing stack KB5134638.**

Each code is matched against the [error catalog](docs/errors.md), which gives
the cause and the repair.

### What it repairs

Repairs run in this order, and only when a finding calls for them:

| Repair | When | What it does |
|---|---|---|
| Disk cleanup | Less than 10 GB free, or `0x80070070` | `DISM /StartComponentCleanup` (without `/ResetBase`, so updates can still be uninstalled), then clears the download cache and temp files older than 7 days |
| Component reset | The Windows Update service does not start, is disabled or its database is missing; `0x80240032`, `0xC8000710`, `0xC80001FE`, `0x80070002`, `0x80070003`, `0x8024a105`, `0x80246007`; or `-ResetComponents` | Stops the update services, renames `SoftwareDistribution` and `catroot2`, starts the services again and checks that `wuauserv` runs |
| Component store repair | `0x80073701`, `0x80073712`, `0x800f081f`, `0x800f0831`, `0x80070490`; CheckHealth reports damage; or `-RepairComponentStore` | `DISM /RestoreHealth` (with `-Source` and `/LimitAccess` if given), then `sfc /scannow` |

The reset comes before the store repair on purpose: RestoreHealth downloads
its repair files through Windows Update, so a broken update service makes it
wait for about 20 minutes and then fail with `0x800f0906`.

### What it never does

- **Restart the server.** It tells you when a restart is needed.
- **Interrupt a running installation.** A running `wusa` gives `FAILED` at
  once. Only a DISM or a working `TiWorker` is waited for, and only with
  `-Apply` (`-WaitMinutes`, default 60); a dry run just notes it. Set the RMM
  script timeout to `-WaitMinutes` plus 90 minutes (default 150). Killing an installation during the response
  left `0x80240009` and a 15-minute restart.
- **Fix what needs a person.** That covers network access to Microsoft
  Update, a broken secure channel (repairing it needs a domain account), and
  a missing servicing stack on 2016. These come back as `NEEDS ACTION` with
  the next step.
- **Change anything without `-Apply`.**

### Result line and exit codes

The last line is the result, in the same format as `Update-IISServer.ps1`:

```
DRY RUN: would run component reset, component store repair; run again with -Apply | HOST01 | 00:00:41
FIXED: component reset, component store repair; run the update again | HOST01 | 00:24:10
NEEDS ACTION: channel Test-ComputerSecureChannel -Repair -Credential <domain account>; a local admin cannot | HOST01 | 00:00:12
FAILED: DISM RestoreHealth 0x800f081f; repair source files not found (CBS_E_SOURCE_MISSING); use -Source with an ISO of the same edition and language | HOST01 | 00:39:41
```

| Status | Exit | Meaning |
|---|---|---|
| `OK` | 0 | No known problem found |
| `DRY RUN` | 0 | Problems found; the repairs it would run are listed |
| `FIXED` | 0 | Repairs done; run the update again (restart first if the line says so) |
| `REBOOT PENDING` | 0 | Restart first, then run again |
| `NEEDS ACTION` | 1 | A problem it cannot fix; the line says what to do |
| `FAILED` | 1 | A repair failed, or an installation is running |

DISM exit codes are shown in hex, with the cause from the catalog.

### Parameters

| Parameter | Default | What it does |
|---|---|---|
| `-Apply` | off | Run the repairs. Without it, nothing is changed |
| `-ResetComponents` | off | Reset the update components even without a finding |
| `-RepairComponentStore` | off | Repair the component store even without a finding |
| `-Source <wim:path:index>` | none | Repair files from an ISO instead of Windows Update |
| `-Days <n>` | 30 | How far back to read errors |
| `-MinFreeGB <n>` | 10 | Free space below which it cleans up |
| `-WaitMinutes <n>` | 60 | With `-Apply`, wait this long for a running DISM or TiWorker (never stopped); 0 = fail at once |
| `-CustomField <name>` | none | Write the result line to a NinjaOne text field |

Requires Windows PowerShell 5.1, run as administrator or System.

### Repairing from an ISO

Windows Update does not have every original file. Defender components from
the 2016 release, for example, fail with `0x800f0805` and then `0x800f081f`.
For those, use an ISO of the same edition and language:

```powershell
dism /online /get-intl | findstr /i "default"           # the installed language
Mount-DiskImage C:\Temp\server2016.iso                  # mounts as a new drive, here E:
Get-WindowsImage -ImagePath E:\sources\install.wim | Format-Table ImageIndex, ImageName
powershell -NoProfile -ExecutionPolicy Bypass -File $f -Apply -RepairComponentStore -Source wim:E:\sources\install.wim:4
```

Datacenter with Desktop Experience is usually index 4.

## Following a long repair

DISM progress can stay at one percentage for a long time. Watch `TiWorker`'s
CPU time and the last line of `CBS.log` instead. Run this in a second window;
it prints a line only when one of them changes, and stops when `TiWorker`
exits:

```powershell
$last = ''; while ($p = Get-Process TiWorker -ErrorAction SilentlyContinue) { $l = (Get-Content C:\Windows\Logs\CBS\CBS.log -Tail 1) -replace '^(\S+ \S+), \w+\s+(\w+)\s+', '$1 $2 '; $s = '{0,5} s  {1}' -f [int]$p.CPU, $l.Substring(0, [Math]::Min(110, $l.Length)); if ($s -ne $last) { '{0:HH:mm:ss}  {1}' -f (Get-Date), $s; $last = $s }; Start-Sleep 3 }; 'TiWorker done ' + (Get-Date -Format HH:mm:ss)
```

| What you see | What it means |
|---|---|
| `Found: … Expected: …` with CPU time rising | The corruption scan is running. Expect about 8 minutes |
| `Corruption detection complete. numCorruptions = n` | The scan is done; the repair starts |
| `Clients specified using Windows Update`, then CPU time rising | It is downloading repair files. Good |
| `Failed to get services collection [0x80080005]` every 2 minutes, CPU time flat | The Windows Update service does not start. Let DISM finish, then run with `-ResetComponents` |
| `Session … initialized by client WindowsUpdateAgent`, over and over | Windows Update's first scan after a reset. Normal; it takes a while |

Never stop DISM or `TiWorker` by hand.

## Error catalog and runbook

[`docs/errors.md`](docs/errors.md) has three parts:

- **Error codes:** the `wusa` and DISM codes, the update database codes
  `0xC8000710` and `0xC80001FE`, and the network codes. Each row gives the
  meaning, the fix, what the script does about it, and whether it was seen in
  production or is only expected.
- **Situations without a code:** for example a Windows Update service that
  does not start, `SKIPPED: no IIS` hiding a missing .NET update, stale RMM
  data, a broken secure channel after patching, and TLS errors when
  downloading.
- **A worked example:** a domain controller that the RMM reported as failed.
  It was patched, but Windows Update had been broken for a month. The example
  goes in the order the causes were found, with the commands for each step.

[`docs/runbook.md`](docs/runbook.md) takes one server from dry run to rotated
machine keys. It has a checklist before you start, what each result line
means, and four RMM presets.

## Tests

```powershell
Invoke-Pester ./tests
```

81 tests. Windows-only commands are stubbed, so the tests also run on macOS
and Linux. They cover:

- the error mapping and the order of repairs, and ignoring errors for updates that are installed since;
- reading the event logs and `CBS.log`;
- the checks of the update service and its database;
- the dry run;
- the stops for a running installation, a running DISM and a pending restart;
- the reset and the check that the service starts afterwards;
- DISM exit codes in hex;
- the exit codes and the custom field.

## Known limits

- **`FIXED` is not re-checked.** After a store repair, `FIXED` is based on
  DISM's exit code; the script does not run CheckHealth again afterwards. Run
  the script once more to confirm.
- **Backups are not deleted.** Each component reset leaves
  `SoftwareDistribution.bak-*` and `catroot2.bak-*`, which can be several GB.
  Delete them by hand once updates work again.
- **Seen in production on Server 2016 only.** The checks and repairs are
  standard Windows servicing and apply to 2019, 2022 and 2025 too, but they
  have not been run on those versions in the field.

## Disclaimer and license

Provided as is, without warranty. Run the dry run first and test on a host
that is not critical. The repairs change the update cache and the component
store. They do not touch applications or settings, but take a snapshot or
backup before running them on a host you cannot afford to lose.

MIT
