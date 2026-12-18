<#
.SYNOPSIS
    Finds and fixes the Windows Update problems that block a security update
    from installing on Windows Server.
.DESCRIPTION
    Server 2016-2025. Reads the state of the server and the update errors of
    the last days, matches every error code against a catalog of known causes
    and repairs what can be repaired safely. Without -Apply nothing is changed:
    the script only reports what it found and what it would do.

    Repairs, in this order and only when a finding calls for them:
      1. Disk cleanup         low free space or 0x80070070
      2. Component reset      broken or missing update database (the Windows
                              Update service does not start), download cache
      3. Component store      0x80073701, 0x80073712, 0x800f081f and similar,
                              or DISM CheckHealth reporting corruption:
                              DISM RestoreHealth, then SFC

    Never restarts the server and never stops a running wusa, DISM or TiWorker:
    stopping an installation half way leaves 0x80240009 and a long restart.
    Problems it cannot fix (network, secure channel, a missing servicing
    stack) are reported with the next step.

    Result line: <STATUS> | <server> | hh:mm:ss
      OK:             no known problem found
      DRY RUN:        problems found, the repairs it would run are listed
      FIXED:          repairs done, run the update again
      REBOOT PENDING: restart first, then run again
      NEEDS ACTION:   a problem it cannot fix, the line says what to do
      FAILED:         a repair failed or the server is busy installing
    Exit 1 for NEEDS ACTION and FAILED, otherwise 0.
.PARAMETER Apply
    Run the repairs. Without it the script only reports.
.PARAMETER ResetComponents
    Reset the Windows Update components even if no error calls for it.
.PARAMETER RepairComponentStore
    Run DISM RestoreHealth and SFC even if no error calls for it.
.PARAMETER Source
    Repair source for DISM RestoreHealth when Windows Update cannot supply
    the files, for example wim:D:\sources\install.wim:2 from a mounted ISO
    of the same build. Used with /LimitAccess.
.PARAMETER Days
    How many days back to read update errors. Default 30.
.PARAMETER MinFreeGB
    Free space on the system drive below which a cleanup is run. Default 10.
.PARAMETER WaitMinutes
    With -Apply: how long to wait for a running DISM or a working TiWorker,
    for example an earlier repair, before giving up. Default 60, 0 = do not
    wait. Set the RMM script timeout to this plus 90 minutes (default 150).
.PARAMETER CustomField
    Optional NinjaOne text custom field that receives the result line.
.EXAMPLE
    .\Repair-WindowsUpdate.ps1
.EXAMPLE
    .\Repair-WindowsUpdate.ps1 -Apply -Source wim:D:\sources\install.wim:2
.NOTES
    Author:  André
    Created: 2026-12-17
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$ResetComponents,
    [switch]$RepairComponentStore,
    [string]$Source,
    [ValidateRange(1, 365)][int]$Days = 30,
    [ValidateRange(1, 500)][int]$MinFreeGB = 10,
    [ValidateRange(0, 240)][int]$WaitMinutes = 60,
    [string]$CustomField
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Stopwatch = [Diagnostics.Stopwatch]::StartNew()

# ------------------------------------------------------------------ catalog
# Error codes seen while patching, or common enough to expect. Action is the
# repair that fixes it; an empty action means the script can only advise.
$Catalog = [ordered]@{
    '0x80073701' = @{ Action = 'Store';   Cause = 'component store damaged (ERROR_SXS_ASSEMBLY_MISSING)' }
    '0x80073712' = @{ Action = 'Store';   Cause = 'component store damaged (ERROR_SXS_COMPONENT_STORE_CORRUPT)' }
    '0x800f081f' = @{ Action = 'Store';   Cause = 'repair source files not found (CBS_E_SOURCE_MISSING)'; Hint = 'use -Source with an ISO of the same edition and language; Windows Update does not carry every original file' }
    '0x800f0805' = @{ Action = '';        Cause = 'the update package was not a valid CSI update (CBS_E_INVALID_PACKAGE), seen when Windows Update has no repair payload for a damaged component (often Defender files from the original 2016 release)'; Hint = 'use -Source with an ISO of the same edition and language' }
    '0x800f0831' = @{ Action = 'Store';   Cause = 'a previous update is missing from the component store' }
    '0x80070490' = @{ Action = 'Store';   Cause = 'element not found in the component store' }
    '0x80070002' = @{ Action = 'Reset';   Cause = 'file not found in the update cache' }
    '0x80070003' = @{ Action = 'Reset';   Cause = 'path not found in the update cache' }
    '0x80240032' = @{ Action = 'Reset';   Cause = 'scan search criteria rejected (WU_E_INVALID_CRITERIA), seen when the update agent or its database is broken' }
    '0x8024a105' = @{ Action = 'Reset';   Cause = 'Windows Update agent in a bad state' }
    '0x80246007' = @{ Action = 'Reset';   Cause = 'update was not downloaded completely' }
    '0xc8000710' = @{ Action = 'Reset';   Cause = 'Windows Update database ran out of disk space (JET_errDiskFull)' }
    '0xc80001fe' = @{ Action = 'Reset';   Cause = 'Windows Update database log could not be written (JET_errLogWriteFail), usually after a full disk' }
    '0x80070070' = @{ Action = 'Cleanup'; Cause = 'not enough disk space' }
    '0x800f0906' = @{ Action = '';        Cause = 'repair source files could not be downloaded (CBS_E_DOWNLOAD_FAILURE)'; Hint = 'Windows Update has to work for this: run with -ResetComponents, or use -Source with an ISO' }
    '0x80080005' = @{ Action = '';        Cause = 'the Windows Update service did not start for CBS (CO_E_SERVER_EXEC_FAILURE)'; Hint = 'check that wuauserv starts; run with -ResetComponents' }
    '0x80070643' = @{ Action = '';        Cause = 'installation failed (generic), often a Defender definition update'; Hint = 'free space, then Update-MpSignature; for other updates read CBS.log for the real code' }
    '0x80240009' = @{ Action = '';        Cause = 'another installation is in progress'; Hint = 'let it finish, restart, run again; never stop wusa half way' }
    '0x80240016' = @{ Action = '';        Cause = 'install not allowed: servicing busy, restart pending or the RMM patch policy running'; Hint = 'restart, pause the RMM patch policy, run again' }
    '0x80240017' = @{ Action = '';        Cause = 'wusa says not applicable'; Hint = 'on 2016 install the servicing stack first; install the .cab with DISM (Update-IISServer.ps1 does)' }
    '0x80070776' = @{ Action = '';        Cause = 'the object exporter specified was not found (Win32 1910, OR_INVALID_OXID), seen in CBS.log next to failed wusa runs'; Hint = 'restart and run again' }
    '0x800706be' = @{ Action = '';        Cause = 'RPC call failed: the installer lost its connection to the update service, e.g. a restart or service crash mid-install'; Hint = 'restart and run the update again; if it repeats, run with -ResetComponents' }
    '0x800f0922' = @{ Action = '';        Cause = 'update could not be committed: servicing stack, System Reserved partition or a pending restart'; Hint = 'restart; on 2016 install the latest servicing stack first' }
    '0x80070032' = @{ Action = '';        Cause = 'an .msu was passed to DISM or Add-WindowsPackage'; Hint = 'expand the .msu and add the inner .cab' }
    '0x80072efe' = @{ Action = '';        Cause = 'connection to the update server dropped'; Hint = 'check proxy and firewall for the Microsoft Update endpoints' }
    '0x80072ee2' = @{ Action = '';        Cause = 'connection to the update server timed out'; Hint = 'check proxy and firewall for the Microsoft Update endpoints' }
    '0x8024402c' = @{ Action = '';        Cause = 'update server name could not be resolved'; Hint = 'check DNS and the proxy setting (netsh winhttp show proxy)' }
}

# ------------------------------------------------------------------ output

function Format-Code {
    # Exit codes come back as signed ints (-2146498298); the catalog uses hex
    param([int]$Code)
    if ($Code -ge 0 -and $Code -lt 0x10000) { return "$Code" }
    return '0x{0:x8}' -f $Code
}

function Write-Step { param([string]$Text) Write-Output ('  {0:HH:mm:ss}  {1}' -f (Get-Date), $Text) }

function Complete-Run {
    param([string]$Status, [int]$Code = 0)
    $line = '{0} | {1} | {2:hh\:mm\:ss}' -f $Status, $env:COMPUTERNAME, $Stopwatch.Elapsed
    Write-Output $line
    if ($CustomField) {
        # Ninja-Property-Set writes a non-terminating error that Stop would turn terminating
        $ErrorActionPreference = 'Continue'
        $value = '{0:yyyy-MM-dd HH:mm} {1}' -f (Get-Date), $line
        if ($value.Length -gt 199) { $value = $value.Substring(0, 196) + '...' }
        try { $result = Ninja-Property-Set $CustomField $value 2>&1 }
        catch { $result = $_ }
        if ($result) { Write-Warning "Could not set custom field ${CustomField}: $result" }
    }
    exit $Code
}

# ------------------------------------------------------------------ state

function Test-RebootPending {
    # Only servicing and Windows Update decide; they block repairs and installs
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    foreach ($k in $keys) { if (Test-Path $k) { return $true } }
    return $false
}

function Get-FileRenamesPending {
    # File renames queued for the next start. Printer drivers and other software
    # leave these behind, often again after every start; they do not block servicing.
    $pfro = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    if (-not $pfro -or -not $pfro.PendingFileRenameOperations) { return @() }
    return @($pfro.PendingFileRenameOperations | Where-Object { $_ } | ForEach-Object { $_ -replace '^(\*\d)?\\\?\?\\', '' } | Select-Object -Unique)
}

function Test-ServicingBusy {
    # A running DISM blocks, even when it only waits (for example on Windows
    # Update). An idle TiWorker lingers after servicing; only a working one blocks.
    if (Get-Process DismHost, dism -ErrorAction SilentlyContinue) { return $true }
    $before = Get-Process TiWorker -ErrorAction SilentlyContinue
    if (-not $before) { return $false }
    $cpu = ($before | Measure-Object CPU -Sum).Sum
    Start-Sleep -Seconds 5
    $after = Get-Process TiWorker -ErrorAction SilentlyContinue
    if (-not $after) { return $false }
    return ((($after | Measure-Object CPU -Sum).Sum - $cpu) -gt 0.2)
}

function Get-ServicingActivity {
    # Which servicing processes run, and since when, for the progress lines
    $p = @(Get-Process DismHost, dism, TiWorker -ErrorAction SilentlyContinue | Sort-Object StartTime)
    if (-not $p.Count) { return 'nothing' }
    ($p | Group-Object Name | ForEach-Object {
        $first = $_.Group | Select-Object -First 1
        if ($first.StartTime) { '{0} since {1:HH:mm}' -f $_.Name, $first.StartTime } else { $_.Name }
    }) -join ', '
}

function Wait-ServicingIdle {
    # Waits for a running DISM or a working TiWorker to finish; never stops them.
    # Returns $true once idle, $false after the time limit.
    param([int]$Minutes)
    $deadline = (Get-Date).AddMinutes($Minutes)
    $next = Get-Date
    while (Test-ServicingBusy) {
        if ((Get-Date) -ge $deadline) { return $false }
        if ((Get-Date) -ge $next) {
            Write-Step "waiting: servicing busy ($(Get-ServicingActivity)), up to $Minutes min"
            $next = (Get-Date).AddMinutes(5)
        }
        Start-Sleep -Seconds 30
    }
    return $true
}

function Get-WusaHang {
    # A wusa that has run for 30 minutes or more while the servicing engine is
    # idle (TrustedInstaller stopped, no TiWorker) is stuck in its applicability
    # search through the Windows Update agent and never hands its package to CBS.
    # Seen on 2016, with and without another update running. Reported, never stopped.
    $old = @(Get-Process wusa -ErrorAction SilentlyContinue | Where-Object { $_.StartTime -and $_.StartTime -lt (Get-Date).AddMinutes(-30) })
    if (-not $old) { return $null }
    if (Get-Process TiWorker -ErrorAction SilentlyContinue) { return $null }
    $ti = Get-Service TrustedInstaller -ErrorAction SilentlyContinue
    if ($ti -and $ti.Status -eq 'Running') { return $null }
    $w = $old | Sort-Object StartTime | Select-Object -First 1
    [pscustomobject]@{ Id = $w.Id; Started = $w.StartTime }
}

function Get-LastReset {
    # Time of the newest component reset, from the stamp in the renamed folder
    # (a rename keeps the old creation time). $null if there was none.
    $times = foreach ($d in (Get-ChildItem $env:windir -Directory -Filter 'SoftwareDistribution.bak-*' -ErrorAction SilentlyContinue)) {
        $m = [regex]::Match($d.Name, '\.bak-(\d{12})')
        if ($m.Success) { [datetime]::ParseExact($m.Groups[1].Value, 'yyyyMMddHHmm', $null) }
    }
    $times | Sort-Object -Descending | Select-Object -First 1
}

function Get-LastScanSuccess {
    # Event 26 in the client's Operational log = a scan that succeeded
    try { (Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'; Id = 26 } -MaxEvents 1 -ErrorAction Stop).TimeCreated }
    catch { }  # no matching events also lands here
}

function Get-FreeSpaceGB {
    $drive = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'"
    return [math]::Round($drive.FreeSpace / 1GB, 1)
}

function Get-UpdateErrors {
    # Event 20 in System = installation failure, with the HRESULT and the KB.
    # Event 25 in the client's Operational log = scan failure, which is where a
    # broken update database shows up.
    param([int]$Days)
    $since = (Get-Date).AddDays(-$Days)
    $filters = @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 20; StartTime = $since },
               @{ LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'; Id = 25; StartTime = $since }
    $events = foreach ($f in $filters) {
        try { Get-WinEvent -FilterHashtable $f -ErrorAction Stop }
        catch { }  # no matching events also lands here
    }
    foreach ($e in $events) {
        $code = [regex]::Match($e.Message, '0x[0-9A-Fa-f]{8}').Value
        if (-not $code) { continue }
        [pscustomobject]@{
            Code = $code.ToLower()
            Kb   = [regex]::Match($e.Message, 'KB\d{6,8}').Value
            Time = $e.TimeCreated
            From = $(if ($e.Id -eq 25) { 'scan' } else { 'event' })
        }
    }
}

function Get-CbsErrors {
    # CBS.log lines start with a timestamp. CBS logs many harmless HRESULTs
    # (0x80070002 file not found on almost every run), so only the component
    # store codes are taken from here; the rest come from the update events.
    param([int]$Days)
    $log = Join-Path $env:windir 'Logs\CBS\CBS.log'
    if (-not (Test-Path $log)) { return @() }
    $cutoff = (Get-Date).AddDays(-$Days).ToString('yyyy-MM-dd')
    foreach ($line in (Get-Content $log -Tail 30000)) {
        $m = [regex]::Match($line, '^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}).*HRESULT = (0x[0-9A-Fa-f]{8})')
        if (-not $m.Success -or $m.Groups[1].Value -lt $cutoff) { continue }
        $code = $m.Groups[3].Value.ToLower()
        if (-not $Catalog.Contains($code) -or $Catalog[$code].Action -ne 'Store') { continue }
        [pscustomobject]@{ Code = $code; Kb = ''; Time = [datetime]"$($m.Groups[1].Value) $($m.Groups[2].Value)"; From = 'CBS.log' }
    }
}

function Invoke-Dism {
    param([string[]]$Arguments)
    $out = & dism.exe @Arguments 2>&1 | Out-String
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $out }
}

function Test-ComponentStore {
    # CheckHealth only reads the flags a previous scan left, so it is fast
    $r = Invoke-Dism '/Online', '/Cleanup-Image', '/CheckHealth'
    if ($r.Output -match 'repairable|cannot be repaired') { return 'corrupt' }
    if ($r.Output -match 'No component store corruption') { return 'healthy' }
    return 'unknown'
}

function Get-UpdateServiceState {
    param($LastReset)
    # The update database (DataStore.edb) can be lost after a full disk; the
    # service then stops at start with "The specified path is invalid".
    $store = Join-Path $env:windir 'SoftwareDistribution\DataStore'
    if ((Test-Path $store) -and -not (Test-Path (Join-Path $store 'DataStore.edb'))) { return 'database missing' }
    $svc = Get-Service wuauserv -ErrorAction SilentlyContinue
    if (-not $svc) { return 'ok' }
    if ("$($svc.StartType)" -eq 'Disabled') { return 'disabled' }
    if ("$($svc.Status)" -eq 'Running') { return 'ok' }
    # Live test only with -Apply: old start failures in the event log may
    # predate a reset, but a dry run must not start anything.
    if ($Apply) {
        try { Start-Service wuauserv -ErrorAction Stop; return 'ok' }
        catch { return 'fails to start' }
    }
    $since = (Get-Date).AddDays(-1)
    if ($LastReset -and $LastReset -gt $since) { $since = $LastReset }
    try {
        $failed = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7023, 7024, 7031; StartTime = $since } -ErrorAction Stop |
            Where-Object Message -match 'Windows Update')
    }
    catch { $failed = @() }  # no matching events also lands here
    if ($failed.Count) { return 'fails to start' }
    return 'ok'
}

function Get-SecureChannelState {
    $cs = Get-CimInstance Win32_ComputerSystem
    if (-not $cs.PartOfDomain) { return 'n/a' }
    if ($cs.DomainRole -ge 4) { return 'n/a' }  # domain controller
    try { if (Test-ComputerSecureChannel) { 'ok' } else { 'broken' } }
    catch { 'unknown' }
}

function Get-ServerState {
    $lastReset = Get-LastReset
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    [pscustomobject]@{
        Build         = [int]$cv.CurrentBuildNumber
        Ubr           = [int]$cv.UBR
        WusaRunning   = [bool](Get-Process wusa -ErrorAction SilentlyContinue)
        WusaHung      = Get-WusaHang
        ServicingBusy = Test-ServicingBusy
        RebootPending = Test-RebootPending
        FileRenames   = @(Get-FileRenamesPending)
        FreeGB        = Get-FreeSpaceGB
        Errors        = @(Get-UpdateErrors -Days $Days) + @(Get-CbsErrors -Days $Days)
        Store         = Test-ComponentStore
        WuService     = Get-UpdateServiceState -LastReset $lastReset
        LastReset     = $lastReset
        LastScanOk    = Get-LastScanSuccess
        SecureChannel = Get-SecureChannelState
    }
}

# ------------------------------------------------------------------ findings

function Get-Findings {
    # Turns the state into findings: what is wrong, why, and which repair fixes it
    param($State)
    $findings = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    $script:Resolved = New-Object System.Collections.Generic.List[string]
    foreach ($e in ($State.Errors | Sort-Object Time -Descending)) {
        # An error for an update that is installed now is history, not a problem
        if ($e.Kb -and (Get-HotFix -Id $e.Kb -ErrorAction SilentlyContinue)) {
            if (-not $script:Resolved.Contains("$($e.Code) $($e.Kb)")) { $script:Resolved.Add("$($e.Code) $($e.Kb)") }
            continue
        }
        $known = $Catalog[$e.Code]
        # Older than the last component reset or the last good scan: history.
        # CBS.log store codes only count while CheckHealth still finds damage.
        $old = ($State.LastReset -and $e.Time -lt $State.LastReset) -or
               ($e.From -eq 'scan' -and $State.LastScanOk -and $e.Time -lt $State.LastScanOk) -or
               ($e.From -eq 'CBS.log' -and $known.Action -eq 'Store' -and $State.Store -eq 'healthy')
        if ($old) {
            if (-not $script:Resolved.Contains($e.Code)) { $script:Resolved.Add($e.Code) }
            continue
        }
        if ($seen.ContainsKey($e.Code)) { continue }
        $seen[$e.Code] = $true
        $kb = if ($e.Kb) { " $($e.Kb)" } else { '' }
        if ($known) {
            $findings.Add([pscustomobject]@{
                Code = $e.Code; Action = $known.Action; Hint = $known.Hint
                Text = "$($e.Code)$kb ($($e.From), $('{0:yyyy-MM-dd}' -f $e.Time)): $($known.Cause)"
            })
        }
        else {
            $findings.Add([pscustomobject]@{
                Code = $e.Code; Action = ''; Hint = 'unknown code: look it up in CBS.log and WindowsUpdate.log'
                Text = "$($e.Code)$kb ($($e.From), $('{0:yyyy-MM-dd}' -f $e.Time)): not in the catalog"
            })
        }
    }
    if ($State.FreeGB -lt $MinFreeGB) {
        $findings.Add([pscustomobject]@{ Code = 'disk'; Action = 'Cleanup'; Hint = ''
            Text = "only $($State.FreeGB) GB free on $($env:SystemDrive), updates need $MinFreeGB GB" })
    }
    if ($State.Store -eq 'corrupt') {
        $findings.Add([pscustomobject]@{ Code = 'store'; Action = 'Store'; Hint = ''
            Text = 'DISM CheckHealth reports a damaged component store' })
    }
    if ($State.WuService -and $State.WuService -ne 'ok') {
        $findings.Add([pscustomobject]@{ Code = 'wuservice'; Action = 'Reset'; Hint = ''
            Text = "Windows Update service: $($State.WuService); no scans, no downloads, and DISM cannot fetch repair files" })
    }
    if ($ResetComponents) {
        $findings.Add([pscustomobject]@{ Code = 'manual'; Action = 'Reset'; Hint = ''; Text = 'component reset requested (-ResetComponents)' })
    }
    if ($RepairComponentStore) {
        $findings.Add([pscustomobject]@{ Code = 'manual'; Action = 'Store'; Hint = ''; Text = 'component store repair requested (-RepairComponentStore)' })
    }
    if ($State.SecureChannel -eq 'broken') {
        $findings.Add([pscustomobject]@{ Code = 'channel'; Action = ''
            Hint = 'Test-ComputerSecureChannel -Repair -Credential <domain account>; a local admin cannot'
            Text = 'secure channel to the domain is broken (sign-ins and RD Gateway fail, not the patch)' })
    }
    if ($State.Build -eq 14393 -and $State.Ubr -lt 9784 -and -not (Get-HotFix -Id KB5134638 -ErrorAction SilentlyContinue)) {
        $findings.Add([pscustomobject]@{ Code = 'ssu'; Action = ''
            Hint = 'install servicing stack KB5134638 before the cumulative update (Update-IISServer.ps1 queues it)'
            Text = "Server 2016 at 14393.$($State.Ubr) without servicing stack KB5134638" })
    }
    return , $findings
}

function Get-Plan {
    # Repairs in a fixed order: space first, then the update cache, then the store
    param($Findings)
    $wanted = @($Findings | ForEach-Object { $_.Action } | Where-Object { $_ })
    return @('Cleanup', 'Reset', 'Store' | Where-Object { $wanted -contains $_ })
}

# ------------------------------------------------------------------ repairs

function Set-UpdateServices {
    param([ValidateSet('Stop', 'Start')][string]$To)
    # msiserver stays: an installer outside Windows Update may be running
    $names = 'wuauserv', 'bits', 'cryptsvc'
    if ($To -eq 'Stop') { foreach ($n in $names) { Stop-Service $n -Force -ErrorAction SilentlyContinue } }
    else { foreach ($n in 'cryptsvc', 'bits', 'wuauserv') { Start-Service $n -ErrorAction SilentlyContinue } }
}

function Invoke-Cleanup {
    $before = Get-FreeSpaceGB
    Write-Step 'cleanup: DISM StartComponentCleanup (keeps the ability to uninstall updates)'
    $r = Invoke-Dism '/Online', '/Cleanup-Image', '/StartComponentCleanup'
    if ($r.ExitCode -notin 0, 3010) { Write-Step "cleanup: DISM exit code $(Format-Code $r.ExitCode), continuing" }
    Write-Step 'cleanup: update download cache and Windows temp files older than 7 days'
    Set-UpdateServices Stop
    try {
        Get-ChildItem (Join-Path $env:windir 'SoftwareDistribution\Download') -Force -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Get-ChildItem (Join-Path $env:windir 'Temp') -Recurse -Force -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-7) } |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
    finally { Set-UpdateServices Start }
    $after = Get-FreeSpaceGB
    Write-Step "cleanup: $before GB -> $after GB free"
    if ($after -lt $MinFreeGB) { throw "still only $after GB free after cleanup, free space by hand" }
}

function Invoke-ComponentReset {
    # Renames the update database and the catalog cache; Windows rebuilds both.
    # The update history in Settings is lost, installed updates are not.
    $stamp = Get-Date -Format 'yyyyMMddHHmm'
    Write-Step 'reset: stopping update services'
    Set-UpdateServices Stop
    try {
        foreach ($dir in (Join-Path $env:windir 'SoftwareDistribution'), (Join-Path $env:windir 'System32\catroot2')) {
            if (Test-Path $dir) {
                # A second reset in the same minute must not collide with the first
                $name = "$(Split-Path $dir -Leaf).bak-$stamp"; $n = 1
                while (Test-Path (Join-Path (Split-Path $dir) $name)) { $name = "$(Split-Path $dir -Leaf).bak-$stamp-$n"; $n++ }
                Rename-Item $dir $name
                Write-Step "reset: renamed $dir to $name"
            }
        }
    }
    finally {
        if ("$((Get-Service wuauserv -ErrorAction SilentlyContinue).StartType)" -eq 'Disabled') {
            Set-Service wuauserv -StartupType Manual
            Write-Step 'reset: Windows Update service was disabled, set to manual'
        }
        Write-Step 'reset: starting update services'
        Set-UpdateServices Start
    }
    if ((Get-Service wuauserv).Status -ne 'Running') {
        $msg = 'Windows Update service still does not start after the reset; see event 7023 in the System log'
        if (-not $Source) { throw "$msg, or repair the store with -Source and an ISO" }
        Write-Step "reset: $msg; continuing with -Source"
    }
}

function Invoke-StoreRepair {
    $dismArgs = @('/Online', '/Cleanup-Image', '/RestoreHealth')
    if ($Source) { $dismArgs += "/Source:$Source", '/LimitAccess' }
    Write-Step "store: DISM RestoreHealth$(if ($Source) { " from $Source" }) (10-30 min, progress stalls at times)"
    $r = Invoke-Dism $dismArgs
    if ($r.ExitCode -notin 0, 3010) {
        $hint = if ($Source) { 'check that the ISO matches the build, or do an in-place repair' } else { 'run again with -Source and an ISO of the same build' }
        $code = Format-Code $r.ExitCode
        if ($Catalog.Contains($code) -and $Catalog[$code].Hint) { $hint = "$($Catalog[$code].Cause); $($Catalog[$code].Hint)" }
        throw "DISM RestoreHealth $code; $hint"
    }
    Write-Step 'store: SFC /scannow'
    & sfc.exe /scannow | Out-Null
    Write-Step "store: SFC exit code $LASTEXITCODE (details in CBS.log)"
}

# ------------------------------------------------------------------ main

function Assert-NotBlocked {
    # Ends the run when something else is installing or a restart is due. The
    # restart check comes before any waiting: a pending restart often has a
    # working TiWorker that would never finish by itself.
    param($State)
    if ($State.WusaHung) {
        Complete-Run ("FAILED: wusa (PID {0}) has waited since {1:HH:mm} with servicing idle; if Get-HotFix does not show the KB, stop it with Stop-Process -Id {0}, then restart and run the update again, or add the update .cab with dism /Online /Add-Package" -f $State.WusaHung.Id, $State.WusaHung.Started) 1
    }
    if ($State.WusaRunning) { Complete-Run 'FAILED: wusa is installing, let it finish (do not stop it), then run again' 1 }
    if ($State.RebootPending) { Complete-Run 'REBOOT PENDING: restart first, then run again' }
}

function Invoke-Main {
    try {
        Write-Step 'reading server state and update errors'
        $state = Get-ServerState
        Write-Step ("build {0}.{1}, {2} GB free, component store {3}, secure channel {4}, {5} error(s) in {6} days" -f
            $state.Build, $state.Ubr, $state.FreeGB, $state.Store, $state.SecureChannel, @($state.Errors).Count, $Days)

        # Never interfere with an installation that is running
        Assert-NotBlocked $state
        if ($state.ServicingBusy) {
            $activity = Get-ServicingActivity
            if (-not $Apply) {
                Write-Step "note: servicing busy ($activity); with -Apply the script waits for it, up to $WaitMinutes min"
            }
            elseif ($WaitMinutes -le 0) {
                Complete-Run "FAILED: servicing in progress ($activity), wait and run again" 1
            }
            else {
                Write-Step "servicing busy ($activity), most often an earlier repair or update; waiting, never stopping it"
                $deadline = (Get-Date).AddMinutes($WaitMinutes)
                do {
                    $left = [int][math]::Ceiling(($deadline - (Get-Date)).TotalMinutes)
                    if ($left -le 0 -or -not (Wait-ServicingIdle -Minutes $left)) {
                        Complete-Run "FAILED: servicing still busy after $WaitMinutes min ($(Get-ServicingActivity)), run again later" 1
                    }
                    Write-Step 'servicing idle, reading the state again'
                    $state = Get-ServerState
                    Assert-NotBlocked $state
                } while ($state.ServicingBusy)
            }
        }

        $findings = Get-Findings $state
        foreach ($f in $findings) {
            Write-Step "found: $($f.Text)"
            if ($f.Hint) { Write-Step "       -> $($f.Hint)" }
        }
        if ($script:Resolved.Count) {
            Write-Step "note: ignored $($script:Resolved -join ', '): history (update installed since, or older than the last reset or good scan)"
        }
        $plan = Get-Plan $findings
        $advice = @($findings | Where-Object { -not $_.Action })

        if (@($state.FileRenames).Count) {
            $first = @($state.FileRenames)[0]
            Write-Step "note: $(@($state.FileRenames).Count) file rename(s) queued for the next start, e.g. $first; not from Windows Update, does not block"
        }

        if (-not $plan.Count) {
            if ($advice.Count) {
                $first = $advice[0]
                $more = if ($advice.Count -gt 1) { " (+$($advice.Count - 1) more)" } else { '' }
                Complete-Run "NEEDS ACTION: $($first.Code) $($first.Hint)$more" 1
            }
            Complete-Run 'OK: no known Windows Update problem found'
        }

        $names = @{ Cleanup = 'disk cleanup'; Reset = 'component reset'; Store = 'component store repair' }
        $planText = ($plan | ForEach-Object { $names[$_] }) -join ', '
        if (-not $Apply) { Complete-Run "DRY RUN: would run $planText; run again with -Apply" }

        foreach ($step in $plan) {
            switch ($step) {
                'Cleanup' { Invoke-Cleanup }
                'Reset'   { Invoke-ComponentReset }
                'Store'   { Invoke-StoreRepair }
            }
        }
        if (Test-RebootPending) { Complete-Run "FIXED: $planText; restart, then run the update again" }
        Complete-Run "FIXED: $planText; run the update again"
    }
    catch {
        Complete-Run "FAILED: $($_.Exception.Message)" 1
    }
}

if ($MyInvocation.InvocationName -ne '.') { Invoke-Main }
