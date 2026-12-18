# Error catalog

Every problem met while patching Windows Server against the December 2026 IIS
and .NET Framework flaws, with the fix that worked. **Seen** means it happened
on a production host during the response; **expected** means it is common
enough on Windows Server to plan for. The *Script* column says what
[`Repair-WindowsUpdate.ps1`](../scripts/Repair-WindowsUpdate.ps1) does about it.

Find the code first: the result line of the update script, event 20 from
`WindowsUpdateClient` in the System log, or `HRESULT =` in
`C:\Windows\Logs\CBS\CBS.log`.

```powershell
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WindowsUpdateClient'; Id=20} -MaxEvents 5 | Format-List TimeCreated, Message
```

## Error codes

| Code | wusa exit | Meaning | Fix | Script | |
|---|---|---|---|---|---|
| `0x80240017` | −2145124329 | `wusa` says *not applicable*, although the package matches OS and architecture | On 2016, install the servicing stack first. Expand the `.msu` and add the inner `.cab` with `dism /Online /Add-Package` (≈ 55 min on 2016). `Update-IISServer.ps1` falls back to this by itself. A restart did not change the result. | advises | seen |
| `0x80240016` | −2145124330 | Install not allowed: servicing busy, restart pending, or the RMM's own patch policy installing at the same time | Restart, pause the RMM patch policy for the host, run again. DISM fallback also works. | advises | seen |
| `0x80240009` | −2145124343 | Another installation is in progress. Seen after `wusa` was killed mid-install. | Let it finish. Restart (≈ 15 min in *Getting Windows ready*), then run again. Never kill `wusa`. | advises, never kills `wusa` | seen |
| `0x80073701` | 14081 | Component store damaged (`ERROR_SXS_ASSEMBLY_MISSING`) | `DISM /Online /Cleanup-Image /RestoreHealth`, then `sfc /scannow`, then install again. `Update-IISServer.ps1` repairs and retries once. | repairs | seen |
| `0xFFFFFFFF` | −1 | `wusa` did not finish by itself: the process was stopped from outside, by `Stop-Process`, Task Manager or an RMM job that hit its time limit. Seen after stopping a `wusa` that hung in its applicability search; the update script then reports `FAILED: wusa exit code -1`. | Check `Get-HotFix <KB>`. If you stopped it on purpose because it hung (see *`wusa` hangs* below), install the update `.cab` with DISM or restart and run again. If nobody stopped it, look at the RMM job's time limit: a 2016 install can need an hour. If `TiWorker` was working when it was stopped, restart before the next attempt. | advises | seen |
| `0x80070776` | | Win32 1910, `OR_INVALID_OXID` (*the object exporter specified was not found*), in `CBS.log` next to failed `wusa` runs | Restart and run again | advises | seen |
| `0x800706be` | | RPC call failed: the installer lost its connection to the update service, for example a restart or a service crash in the middle of an install. Often history: the update went in on a later attempt | Check whether the update is installed now; if not, restart and run it again, and if it repeats run `-ResetComponents` | ignores it once the KB is installed, otherwise advises | seen |
| `0x80070032` | | An `.msu` was passed to `Add-WindowsPackage` or DISM, which only take `.cab` on 2016–2022 | `expand.exe -F:*.cab <msu> <dir>`, add the `.cab` | advises | seen |
| `0x80070643` | | Generic installation failure. Seen on Defender definition updates (KB2267602), next to `0x80070070` while the disk was full. | Free space first. For Defender definitions: `Update-MpSignature`; if it still fails, `& "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -RemoveDefinitions -DynamicSignatures`, then update again. For other updates, read `CBS.log` for the real code. | advises | seen |
| `0x80073712` | | Component store corrupt | As `0x80073701` | repairs | expected |
| `0x800f081f` | | RestoreHealth cannot find source files | `-Source wim:D:\sources\install.wim:<index>` from an ISO of the *same build*, with `/LimitAccess` | repairs with `-Source` | expected |
| `0x800f0805` | | `CBS_E_INVALID_PACKAGE` (*the update package was not a valid CSI update*). In `CBS.log` during RestoreHealth: Windows Update has no payload for a damaged component. Seen together with *Failed to get internal update: Windows-Defender-Default-Definitions*. | Windows Update only carries the files of later updates, not every file of the original release. Use `-Source` with an ISO of the same edition and language; it has the 14393.0 files. | advises | seen |
| `0x800f0831` | | A previous update is missing from the store | RestoreHealth, then install the latest cumulative update | repairs | expected |
| `0x80070490` | | Element not found in the component store | RestoreHealth | repairs | expected |
| `0x800f0922` | | Update could not be committed: servicing stack, too small System Reserved partition, or a pending restart | Restart. On 2016, install the latest servicing stack first. | advises | expected |
| `0x80070002`, `0x80070003` | | File or path missing in the update cache | Reset the update components (rename `SoftwareDistribution` and `catroot2`) | repairs | expected |
| `0x80240032` | | Scan rejected its search criteria (`WU_E_INVALID_CRITERIA`). Seen in a scan on a 2016 host whose update service did not start | Reset the update components, then scan again in the RMM. Errors older than the last reset (newest `SoftwareDistribution.bak-*`) are ignored, so a fixed host reports `OK` (not yet run on a host). | repairs | seen |
| `0x8024a105`, `0x80246007` | | Update agent in a bad state, or an incomplete download | Reset the update components | repairs | expected |
| `0xC8000710`, `0xC80001FE` | | Windows Update database (`DataStore.edb`, ESE) out of disk space, then its log could not be written. In the client's Operational log as event 25, *failed to check for updates*. Seen after the disk filled up: the database was lost and the service stopped starting. | Free space, then reset the update components | repairs | seen |
| `0x800f0906` | −2146498298 | DISM RestoreHealth could not download repair files | Windows Update has to work for this. Fix the update service (component reset), or use `-Source` with an ISO | advises | seen |
| `0x80080005` | | In `CBS.log`: CBS could not reach the Windows Update service, every 2 minutes while DISM waits | The update service does not start, see below | advises | seen |
| `0x80070070` | | Disk full | `DISM /StartComponentCleanup`, clear the download cache and old temp files; updates want ≥ 10 GB free | repairs | expected |
| `0x80072efe`, `0x80072ee2`, `0x8024402c` | | No connection to Microsoft Update: dropped, timed out or name not resolved | Check DNS, `netsh winhttp show proxy` and the firewall. `Update-IISServer.ps1` downloads from the Update Catalog, so it needs the same access. | advises | expected |

## Result lines and situations without a code

| What you see | Cause | Fix | |
|---|---|---|---|
| `FAILED: wusa already running` | Two runs on the same host, from two people or two RMM jobs | One run per host. Agree who runs what, wait, restart, run once. | seen |
| `wusa` hangs: open for 30 minutes or more with a few seconds of CPU time, `TrustedInstaller` stopped, no `TiWorker`, the KB not installed and no restart pending (the next run says `FAILED: wusa already running`) | Before it installs anything, `wusa` asks the Windows Update agent whether the package applies, and on 2016 that search can hang. Seen twice on the same host, which had run for 415 days without a restart: once while CBS was busy with another update (`0x800f0816 CBS_E_DPX_JOB_STATE_SAVED` in `CBS.log`), and once with no error at all, where CBS opened a session for 14 seconds and shut down again. `CBS.log` never mentions the KB. | Check `Get-HotFix <KB>`. If it is not there, stopping that `wusa` (`Stop-Process -Id <pid>`) is safe: servicing is idle, so nothing is half-installed. Then either restart and run the update again, or skip `wusa` and its search: expand the `.msu` that `Update-IISServer.ps1` left in its work folder (`expand.exe -F:*.cab <msu> <dir>`) and add the update `.cab` (not `WSUSSCAN.cab`) with `dism /Online /Add-Package /PackagePath:<cab> /NoRestart` (≈ 55 min on 2016). Seen working on the host that hung: DISM added `Package_for_RollupFix~…~14393.9784` and reported success, `Get-HotFix` showed the KB right away, while the UBR stayed at the old value until the restart. `Update-IISServer.ps1` now does this by itself: after 20 minutes with servicing idle (a `TiWorker` that uses no CPU counts as idle), or after 2 hours in all, it stops its own `wusa` and adds the `.cab` with DISM (not yet run on a host). `Repair-WindowsUpdate.ps1` reports it as `FAILED: wusa (PID …) has waited since …` with both options, and does not stop it itself. | seen |
| `FAILED: servicing in progress (…)` | An installation, an earlier repair or a cleanup is still running. Seen right after a repair brought the update service back: `TiWorker` worked for a few seconds and was gone by the time `Get-Process` was run | Wait. An *idle* `TiWorker` does not block; the scripts measure CPU over 5 s. `Repair-WindowsUpdate.ps1 -Apply` now names what runs and since when, and waits for it itself (`-WaitMinutes`, default 60, never stops it); the dry run only notes it. | seen |
| `REBOOT PENDING` again and again | The restart was not done, or a previous update needs a second one | Restart, run, restart, run. `Repair-WindowsUpdate.ps1` checks for a pending restart before it waits for servicing, so it never waits an hour only to ask for a restart. A 2016 host can need three runs: SSU and CU, .NET, then verify and rotate keys. | seen |
| `REBOOT PENDING` that never goes away, `PendingFileRenameOperations` full of `spool\prtprocs\...` | Printer drivers (seen: HP print processors on a domain controller) queue file renames that come back after every start. Not a servicing restart. | `Repair-WindowsUpdate.ps1` only lets the servicing and Windows Update flags block, and lists file renames as a note. Consider whether the print spooler should run on that server at all; Microsoft recommends disabling it on domain controllers. | seen |
| Windows Update service does not start: event 7023 *The specified path is invalid*; `Start-Service wuauserv` fails | `C:\Windows\SoftwareDistribution\DataStore\DataStore.edb` is missing (only `DataStore.jfm` and `Logs` left), after the disk was full. The RMM's patch scans and installs have silently stopped since. Patches installed with `wusa` or DISM still work. | Component reset (`-ResetComponents`): rename `SoftwareDistribution`, Windows creates a new database. Check with `Get-Service wuauserv` afterwards, then run a patch scan in the RMM; the first scan is slow. With `-Apply` the repair script tests the service live with `Start-Service`; a dry run starts nothing and reads events 7023, 7024 and 7031 since the last reset (at most one day), so a fault that a reset already fixed no longer shows as *fails to start*. A disabled service is reported as `disabled` and set to manual by the reset. Not yet run on a host. | seen |
| DISM RestoreHealth waits with no progress, TiWorker CPU time flat | DISM is trying to reach Windows Update and retries every 2 minutes (`0x80080005` in `CBS.log`); it ends with `0x800f0906` after roughly 20 minutes | Let it finish; do not kill it. Then fix the update service or use `-Source`. With `-Apply` the repair script waits for a running DISM (`-WaitMinutes`, default 60, never stops it); the dry run only notes it. | seen |
| RestoreHealth ends with `0x800f081f` although Windows Update works | Detection found damaged files (*Corruption detection complete. numCorruptions = 14*) that Windows Update cannot supply (`0x800f0805`), seen with Defender components from the original 2016 release | Patching is not affected. For a clean CheckHealth: mount an ISO of the same edition and language, `Get-WindowsImage -ImagePath E:\sources\install.wim` for the index (Datacenter with Desktop Experience is usually 4), then `-Apply -Source wim:E:\sources\install.wim:4` | seen |
| A search from PowerShell finds a different number of updates than the automatic scan (13, then 9) | The COM search (`IsInstalled=0 and IsHidden=0`) counts drivers and optional updates differently from the automatic scan; it also writes its own event 26 | Compare like with like; the RMM's own list is the one that matters | seen |
| The RMM's patch scan started, but no new event 25 or 26 appears and *Last OS patch scan* keeps its old date | The scan is queued in the agent, or the agent has not reached the Windows Update agent yet. Seen: the RMM's scan finished in five minutes without an event of its own in the Operational log, so trust the RMM's activity log first | Wait 15–20 minutes and read the RMM's activity log (*Patching Scan Complete*, with approved, rejected and pending counts). If nothing completes, check the Operational log for event 25 and its code; with no event at all, restart the RMM agent service and start the scan again. | seen |
| Patch scan complete, but the vulnerability counts in the RMM stay the same | Vulnerabilities come from a separate vulnerability scan, not the patch scan | Wait for the next vulnerability scan, usually within hours | seen |
| A new `DataStore.edb` of exactly 1 000 MB after a component reset, then a stream of *Session … initialized by client WindowsUpdateAgent* in `CBS.log` | Normal: the database is preallocated, and the first scan after a reset evaluates every update. It takes a while. | Let it finish, then run a patch scan in the RMM | seen |
| Hash mismatches for `MSFT_Mp*.cdxml` in `CBS.log` (*Hashes for file member … do not match*) | Defender's PowerShell module files on 2016, changed by Defender platform updates outside the component store | Harmless for patching; RestoreHealth repairs them | seen |
| DISM progress at 1 % for over 10 minutes | Normal. Progress is per package file and moves in steps. | Watch `TiWorker` CPU time and new `CBS.log` lines instead of the bar. | seen |
| *Working on updates, 30% complete, Don't turn off your computer* on the console after the restart, with the percentage standing still | The offline phase of the cumulative update: the files staged by `wusa` or DISM are put in place before Windows starts. Seen on a 2016 host after a DISM install and 415 days without a restart. The RMM agent and remote sessions are unreachable meanwhile (*no route to target*). | Wait; never power off or reset the VM in this phase, it can leave the system unbootable. Plan 15–30 minutes on 2016, more after a long uptime. If it has not moved for well over an hour, watch disk activity in the hypervisor before doing anything. Afterwards check the UBR, then run the update script again. | seen |
| `SKIPPED: no IIS` reported as success in the RMM | Exit 0 by design, but the .NET update may still be missing | Run with `-IncludeNonIIS`. Read the result line, not the job status. | seen |
| `SKIPPED: unsupported OS` on 2012 / 2012 R2 | Microsoft lists no update for these versions | Not patchable: isolate from the internet or migrate | seen |
| `FAILED: unsupported OS (…, build 7601), no Microsoft update listed, isolate or migrate` on 2008 R2 | Microsoft lists no update. With PowerShell 2.0 the script stops before anything else; with WMF 3.0 or later the build check gives the same line. Older versions of the script failed to parse on 2.0, or reported `SKIPPED` with exit 0 | Not patchable: isolate from the internet or migrate. Exit 1 on purpose, so the host stays red in the RMM | seen (PowerShell 2.0); not yet run on a host with WMF 3.0 |
| RMM shows *Failed OS patch* for an older cumulative update | A monthly CU failed and every month since is missing | Do not retry the old one. The latest CU contains it; install that. Fix the cause first with `Repair-WindowsUpdate.ps1`. | seen |
| `irm : Could not create SSL/TLS secure channel` when downloading a script | Windows PowerShell 5.1 on 2016 uses TLS 1.0; GitHub and the Update Catalog require TLS 1.2 | `[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12` in the same session, then download again. `Update-IISServer.ps1` sets this itself. | seen |
| `-File ... does not exist` right after a failed download | The download failed, so there is no file | Fix the download first | seen |
| RMM still lists critical vulnerabilities and *Failed OS patch* on a patched host | Findings from before the patch. Check the build first: `(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR` and `Get-HotFix -Id <KB>` | Run a patch and vulnerability scan in the RMM; nothing to repair on the host | seen |
| RMM inventory says the update or IIS is missing after patching | The inventory is from before the patch | Run a patch scan in the RMM, then export again | seen |
| Users cannot sign in, RD Gateway refuses connections after patching | Broken secure channel to the domain (`Test-ComputerSecureChannel` = `False`, `nltest /sc_verify` = `ERROR_ACCESS_DENIED`), not the patch | `Test-ComputerSecureChannel -Repair -Credential <domain account>`; a local admin cannot. Restart the Gateway service, look for event 401. Check this before rolling back. | seen; script advises |
| ViewState MAC errors, users signed out after key rotation | Expected effect of new machine keys | Reload the page, sign in again. Web farms need the same keys on every node. | seen |
| `KEYS NOT ROTATED: N site(s)/app(s) rotated, M site(s) skipped (path missing/pool missing)` | A managed site whose folder SYSTEM cannot reach (removed folder, UNC path) or whose app pool no longer exists. Earlier versions reported `OK` when every site was skipped, and stopped half way through the rotation on a missing app pool | Fix or remove the stale site or application, or rotate its keys by hand in IIS Manager (*Machine Key*, *Generate Keys*), then run with `-RotateKeys -Force`. Exchange and SharePoint are skipped on purpose and do not count | expected; not yet run on a host |
| An ASP.NET 2.0/3.5 application does not start after key rotation, configuration error on `validation` | `HMACSHA256` only exists from .NET 4.0. Earlier versions of the script wrote it for every app pool; it now writes `SHA1` for pools on the 2.0 runtime | Set `validation` to `SHA1` in that site's `machineKey`, or run `-RotateKeys -Force` with the current script | expected; not yet run on a host |
| `FAILED: invalid signature on …` | The downloaded package is damaged, was changed by a proxy, or is not signed by Microsoft Corporation (the script checks the signer since the review) | Delete the work folder and run again. If it repeats, check for a TLS-inspecting proxy between the server and the Update Catalog | expected |
| `Repair-WindowsUpdate.ps1` plans the same reset or RestoreHealth on every run, also after `FIXED` | Errors without a KB (scan errors, `CBS.log` codes) counted as active for 30 days. Now an error is history when it is older than the last component reset or the last successful scan, and a store code from `CBS.log` only counts while CheckHealth still finds damage; ignored codes are listed in a `note: ignored` line | Run the current script. A second run after `FIXED` should end with `OK` | expected; not yet run on a host |
| An old copy of the script on the host behaves differently | Copies left in `C:\Temp` from earlier rounds | Run from the RMM library, delete old copies | seen |

## Worked example: "Failed OS patch" on a host that was patched

A Server 2016 domain controller showed *Failed OS patch* for an old
cumulative update in the RMM, with hundreds of open vulnerabilities and a last
patch scan six weeks back. What was really going on, in the order it was found:

1. **The host was patched.** UBR `9784` and `Get-HotFix -Id KB5143581` showed
   the December update, installed by `Update-IISServer.ps1` through `wusa` and
   DISM, which do not need the Windows Update service. The RMM finding was stale.
2. **Windows Update had been dead for a month.** The disk had filled up; the
   update database logged `0xC8000710` and `0xC80001FE` and was then lost
   (`DataStore.edb` missing). The service stopped at start with *The specified
   path is invalid* (event 7023). Every RMM scan and install since failed
   silently.
3. **The first repair attempt waited 20 minutes for nothing.** RestoreHealth
   tried to reach Windows Update (`0x80080005` every 2 minutes) and ended with
   `0x800f0906`.
4. **A restart, then `-ResetComponents`, fixed it.** Windows built a new
   database, the service started, and the first scan found 13 updates. The
   Defender definitions that had failed for a month installed by themselves
   within minutes. The rest were MSRT and printer drivers; no cumulative or
   .NET update was missing, and `Update-IISServer.ps1` confirmed the host as
   patched.
5. **The component store is still not clean.** 14 damaged Defender files from
   the original release are not on Windows Update (`0x800f0805`, then
   `0x800f081f`). They need an ISO; patching is not affected.
6. **Two side findings:** printer drivers kept a file rename queued after every
   start (not a servicing restart), and the print spooler ran on a domain
   controller, with Windows Update offering it printer drivers. Do not approve
   driver updates on a domain controller; disable the spooler if it is not a
   print server.

What to run, in order:

```powershell
# Is it patched? Build and the update itself
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
Get-HotFix -Id KB5143581

# Does Windows Update work? Last scans, the database, the service
Get-WinEvent -LogName Microsoft-Windows-WindowsUpdateClient/Operational -MaxEvents 5 | Format-Table TimeCreated, Id, Message -Wrap
Get-ChildItem C:\Windows\SoftwareDistribution\DataStore | Select-Object Name, Length
Start-Service wuauserv; Get-Service wuauserv

# Repair: diagnose, then repair (restart first if it says REBOOT PENDING)
.\Repair-WindowsUpdate.ps1
.\Repair-WindowsUpdate.ps1 -Apply

# After the repair: what is pending (reads only, installs nothing). Online = $false
# answers from the last scan in seconds; an online search can take 10+ minutes
$q = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $q.Online = $false
$s = $q.Search("IsInstalled=0 and IsHidden=0").Updates
$s | ForEach-Object { '{0,-10} {1}' -f ($_.KBArticleIDs -join ','), $_.Title }

# NemesIIS itself: verify only
.\Update-IISServer.ps1 -IncludeNonIIS -WhatIf
```

Then run a patch scan in the RMM; its findings stay stale until it does.
Check that it reached the host, and what got installed today:

```powershell
Get-WinEvent -LogName Microsoft-Windows-WindowsUpdateClient/Operational -MaxEvents 3 | Format-Table TimeCreated, Id, Message -Wrap
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WindowsUpdateClient'; Id=19,20; StartTime=(Get-Date).Date} -ErrorAction SilentlyContinue | Format-Table TimeCreated, Id, Message -Wrap
```

Event 19 is an installed update, 20 a failed one.

In the example, the RMM's scan completed five minutes after the start with one
update approved, none rejected and none pending: the policy left the printer
drivers out. The vulnerability counts only dropped after the RMM's next
vulnerability scan.

Following a long DISM run: watch `TiWorker` CPU time and the last line of
`CBS.log`, not the progress bar. This loop prints a line only when one of
them changes and stops when `TiWorker` exits:

```powershell
$last = ''; while ($p = Get-Process TiWorker -ErrorAction SilentlyContinue) { $l = (Get-Content C:\Windows\Logs\CBS\CBS.log -Tail 1) -replace '^(\S+ \S+), \w+\s+(\w+)\s+', '$1 $2 '; $s = '{0,5} s  {1}' -f [int]$p.CPU, $l.Substring(0, [Math]::Min(110, $l.Length)); if ($s -ne $last) { '{0:HH:mm:ss}  {1}' -f (Get-Date), $s; $last = $s }; Start-Sleep 3 }; 'TiWorker done ' + (Get-Date -Format HH:mm:ss)
```

## Not a fix

Rotating the machine keys and patching do not remove an attacker who already
got in. Run an intrusion check on every host that was exposed before it was
patched.
