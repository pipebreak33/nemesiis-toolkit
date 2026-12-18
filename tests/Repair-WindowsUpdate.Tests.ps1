# Pester 5+ tests for Repair-WindowsUpdate.ps1. Run on any OS: Windows-only
# commands are stubbed, nothing touches the machine.
#   Invoke-Pester ./tests
#
# Author:  André
# Created: 2026-12-17

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot '..\scripts\Repair-WindowsUpdate.ps1'

    # Stubs so the script can be dot-sourced and mocked outside Windows
    foreach ($name in 'Get-CimInstance', 'Test-ComputerSecureChannel', 'Get-HotFix', 'Ninja-Property-Set', 'Get-Service', 'Start-Service', 'Stop-Service', 'Set-Service') {
        if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
            New-Item "function:global:$name" -Value { [CmdletBinding()] param([Parameter(ValueFromRemainingArguments)]$Rest) } -Force | Out-Null
        }
    }
    if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
        function global:Get-WinEvent { [CmdletBinding()] param([hashtable]$FilterHashtable, [string]$LogName, [int]$MaxEvents) }
    }

    . $script:ScriptPath

    function New-State {
        param([hashtable]$Override = @{})
        $s = [ordered]@{
            Build = 17763; Ubr = 9625; WusaRunning = $false; WusaHung = $null; ServicingBusy = $false
            RebootPending = $false; LastReset = $null; LastScanOk = $null; FreeGB = 40; Errors = @(); Store = 'healthy'; WuService = 'ok'; SecureChannel = 'ok'
        }
        foreach ($k in $Override.Keys) { $s[$k] = $Override[$k] }
        [pscustomobject]$s
    }
    function New-Err { param($Code, $Kb = '', $DaysAgo = 1, $From = 'event')
        [pscustomobject]@{ Code = $Code; Kb = $Kb; Time = (Get-Date).AddDays(-$DaysAgo); From = $From } }
}

Describe 'Get-Findings' {
    BeforeEach { Mock Get-HotFix { $null } }

    It 'maps a known code to its repair' {
        $f = Get-Findings (New-State @{ Errors = @(New-Err '0x80073701' 'KB5143581') })
        $f.Count | Should -Be 1
        $f[0].Action | Should -Be 'Store'
        $f[0].Text | Should -Match 'KB5143581'
    }

    It 'gives advice, not a repair, for a code it cannot fix' {
        $f = Get-Findings (New-State @{ Errors = @(New-Err '0x80240009') })
        $f[0].Action | Should -BeNullOrEmpty
        $f[0].Hint | Should -Match 'never stop wusa'
    }

    It 'ignores an error for an update that is installed now' {
        Mock Get-HotFix { [pscustomobject]@{ HotFixID = 'KB5143582' } }
        $f = Get-Findings (New-State @{ Errors = @(New-Err '0x800706be' 'KB5143582') })
        $f.Count | Should -Be 0
        $script:Resolved | Should -Be @('0x800706be KB5143582')
    }

    It 'keeps an error for an update that is still missing' {
        $f = Get-Findings (New-State @{ Errors = @(New-Err '0x800706be' 'KB5143582') })
        $f[0].Text | Should -Match 'RPC call failed'
        $f[0].Hint | Should -Match 'ResetComponents'
    }

    It 'reports unknown codes' {
        $f = Get-Findings (New-State @{ Errors = @(New-Err '0x8badf00d') })
        $f[0].Text | Should -Match 'not in the catalog'
    }

    It 'reports each code once' {
        $f = Get-Findings (New-State @{ Errors = @((New-Err '0x80073701' -DaysAgo 1), (New-Err '0x80073701' -DaysAgo 3 -From 'CBS.log')) })
        $f.Count | Should -Be 1
    }

    It 'asks for a cleanup when the disk is low' {
        $f = Get-Findings (New-State @{ FreeGB = 4.2 })
        $f[0].Action | Should -Be 'Cleanup'
    }

    It 'repairs the store when CheckHealth reports corruption' {
        (Get-Findings (New-State @{ Store = 'corrupt' }))[0].Action | Should -Be 'Store'
    }

    It 'resets the components when the update service is broken' {
        $f = Get-Findings (New-State @{ WuService = 'database missing' })
        $f[0].Action | Should -Be 'Reset'
        $f[0].Text | Should -Match 'database missing'
    }

    It 'resets the components for a broken update database' {
        (Get-Findings (New-State @{ Errors = @(New-Err '0xc80001fe' -From 'scan') }))[0].Action | Should -Be 'Reset'
    }

    It 'advises on a broken secure channel' {
        $f = Get-Findings (New-State @{ SecureChannel = 'broken' })
        $f[0].Code | Should -Be 'channel'
        $f[0].Action | Should -BeNullOrEmpty
    }

    It 'flags Server 2016 without the servicing stack' {
        $f = Get-Findings (New-State @{ Build = 14393; Ubr = 9612 })
        $f[0].Code | Should -Be 'ssu'
    }

    It 'does not flag Server 2016 that is already patched' {
        (Get-Findings (New-State @{ Build = 14393; Ubr = 9784 })).Count | Should -Be 0
    }

    It 'ignores a scan error older than the last component reset' {
        $f = Get-Findings (New-State @{ LastReset = (Get-Date).AddDays(-1); Errors = @(New-Err '0x80240032' -DaysAgo 3 -From 'scan') })
        $f.Count | Should -Be 0
        $script:Resolved | Should -Contain '0x80240032'
    }
    It 'keeps an error that is newer than the last component reset' {
        $f = Get-Findings (New-State @{ LastReset = (Get-Date).AddDays(-3); Errors = @(New-Err '0x80240032' -DaysAgo 1 -From 'scan') })
        $f[0].Action | Should -Be 'Reset'
    }
    It 'ignores a scan error older than the last successful scan' {
        $f = Get-Findings (New-State @{ LastScanOk = (Get-Date).AddHours(-1); Errors = @(New-Err '0xc80001fe' -DaysAgo 2 -From 'scan') })
        $f.Count | Should -Be 0
    }
    It 'gives no store action for a CBS.log code while the store is healthy' {
        $f = Get-Findings (New-State @{ Store = 'healthy'; Errors = @(New-Err '0x80073701' -From 'CBS.log') })
        @($f | Where-Object Action -eq 'Store').Count | Should -Be 0
    }
    It 'keeps a CBS.log store code while the store is damaged' {
        $f = Get-Findings (New-State @{ Store = 'corrupt'; Errors = @(New-Err '0x80073701' -From 'CBS.log') })
        @($f | Where-Object Action -eq 'Store').Count | Should -BeGreaterThan 0
    }

    It 'adds forced repairs from the switches' {
        $ResetComponents = $true
        $RepairComponentStore = $true
        $f = Get-Findings (New-State)
        ($f | ForEach-Object Action) | Should -Be @('Reset', 'Store')
    }
}

Describe 'Get-Plan' {
    It 'orders repairs: cleanup, reset, store' {
        $f = @([pscustomobject]@{ Action = 'Store' }, [pscustomobject]@{ Action = 'Cleanup' }, [pscustomobject]@{ Action = '' }, [pscustomobject]@{ Action = 'Store' })
        Get-Plan $f | Should -Be @('Cleanup', 'Store')
    }
    It 'is empty with only advice' {
        @(Get-Plan @([pscustomobject]@{ Action = '' })).Count | Should -Be 0
    }
}

Describe 'Test-ServicingBusy' {
    It 'is busy while DISM runs, even when it only waits' {
        Mock Get-Process { [pscustomobject]@{ Name = 'DismHost'; CPU = 2 } } -ParameterFilter { $Name -contains 'DismHost' }
        Test-ServicingBusy | Should -BeTrue
    }
    It 'is not busy with an idle TiWorker' {
        Mock Get-Process { $null } -ParameterFilter { $Name -contains 'DismHost' }
        Mock Get-Process { [pscustomobject]@{ Name = 'TiWorker'; CPU = 556 } } -ParameterFilter { $Name -contains 'TiWorker' }
        Mock Start-Sleep {}
        Test-ServicingBusy | Should -BeFalse
    }
}

Describe 'Wait-ServicingIdle' {
    BeforeEach { Mock Start-Sleep {}; Mock Write-Step {}; Mock Get-ServicingActivity { 'DISM' } }
    It 'returns true once servicing goes idle after a while' {
        $script:polls = 0
        Mock Test-ServicingBusy { $script:polls++; $script:polls -le 3 }
        Wait-ServicingIdle -Minutes 10 | Should -BeTrue
        Should -Invoke Start-Sleep -Times 3
    }
    It 'returns false at the deadline' {
        $script:clock = Get-Date
        Mock Get-Date { $script:clock = $script:clock.AddMinutes(1); $script:clock }
        Mock Test-ServicingBusy { $true }
        Wait-ServicingIdle -Minutes 3 | Should -BeFalse
    }
}

Describe 'Get-LastReset' {
    BeforeEach { $script:savedWindir = $env:windir; $env:windir = $TestDrive }
    AfterEach { $env:windir = $script:savedWindir; Get-ChildItem $TestDrive -Filter 'SoftwareDistribution.bak-*' | Remove-Item -Recurse -Force }
    It 'takes the newest stamp from the renamed folders' {
        foreach ($n in 'SoftwareDistribution.bak-202612010900', 'SoftwareDistribution.bak-202612171430-1') {
            New-Item (Join-Path $TestDrive $n) -ItemType Directory | Out-Null
        }
        Get-LastReset | Should -Be ([datetime]'2026-12-17 14:30')
    }
    It 'is empty without a reset' {
        Get-LastReset | Should -BeNullOrEmpty
    }
}

Describe 'Set-UpdateServices' {
    It 'leaves msiserver alone' {
        Mock Stop-Service {}
        Mock Start-Service {}
        Set-UpdateServices Stop
        Should -Invoke Stop-Service -Times 3
        Should -Invoke Stop-Service -Times 0 -ParameterFilter { $Name -eq 'msiserver' }
    }
}

Describe 'Invoke-Cleanup' {
    BeforeEach {
        $script:savedWindir = $env:windir; $env:windir = $TestDrive
        Mock Write-Step {}
        Mock Set-UpdateServices {}
        Mock Invoke-Dism { [pscustomobject]@{ ExitCode = 0; Output = '' } }
        $MinFreeGB = 10
    }
    AfterEach { $env:windir = $script:savedWindir }
    It 'restarts the services in finally, also when removal fails' {
        Mock Get-FreeSpaceGB { 20 }
        Mock Get-ChildItem { throw 'boom' }
        { Invoke-Cleanup } | Should -Throw
        Should -Invoke Set-UpdateServices -Times 1 -ParameterFilter { $To -eq 'Start' }
    }
    It 'restarts the services after a normal run' {
        Mock Get-FreeSpaceGB { 20 }
        { Invoke-Cleanup } | Should -Not -Throw
        Should -Invoke Set-UpdateServices -Times 1 -ParameterFilter { $To -eq 'Stop' }
        Should -Invoke Set-UpdateServices -Times 1 -ParameterFilter { $To -eq 'Start' }
    }
    It 'throws when still below the free space limit' {
        Mock Get-FreeSpaceGB { 3 }
        { Invoke-Cleanup } | Should -Throw '*still only 3 GB free*'
        Should -Invoke Set-UpdateServices -Times 1 -ParameterFilter { $To -eq 'Start' }
    }
}

Describe 'Get-WusaHang' {
    BeforeEach {
        Mock Get-Process { [pscustomobject]@{ Id = 1152; StartTime = (Get-Date).AddMinutes(-45) } } -ParameterFilter { $Name -contains 'wusa' }
        Mock Get-Process { $null } -ParameterFilter { $Name -contains 'TiWorker' }
        Mock Get-Service { [pscustomobject]@{ Name = 'TrustedInstaller'; Status = 'Stopped' } }
    }
    It 'reports an old wusa while servicing is idle' {
        (Get-WusaHang).Id | Should -Be 1152
    }
    It 'leaves a young wusa alone' {
        Mock Get-Process { [pscustomobject]@{ Id = 1152; StartTime = (Get-Date).AddMinutes(-10) } } -ParameterFilter { $Name -contains 'wusa' }
        Get-WusaHang | Should -BeNullOrEmpty
    }
    It 'leaves wusa alone while TrustedInstaller runs' {
        Mock Get-Service { [pscustomobject]@{ Name = 'TrustedInstaller'; Status = 'Running' } }
        Get-WusaHang | Should -BeNullOrEmpty
    }
    It 'leaves wusa alone while TiWorker exists' {
        Mock Get-Process { [pscustomobject]@{ Name = 'TiWorker'; CPU = 3 } } -ParameterFilter { $Name -contains 'TiWorker' }
        Get-WusaHang | Should -BeNullOrEmpty
    }
}

Describe 'Get-UpdateServiceState' {
    BeforeEach {
        $script:savedWindir = $env:windir
        $env:windir = $TestDrive
        New-Item (Join-Path $TestDrive 'SoftwareDistribution/DataStore') -ItemType Directory -Force | Out-Null
    }
    AfterEach { $env:windir = $script:savedWindir }

    It 'reports a missing update database' {
        Get-UpdateServiceState | Should -Be 'database missing'
    }
    It 'reports a service that fails to start now with -Apply' {
        $Apply = $true
        New-Item (Join-Path $TestDrive 'SoftwareDistribution/DataStore/DataStore.edb') -ItemType File -Force | Out-Null
        Mock Get-Service { [pscustomobject]@{ Status = 'Stopped'; StartType = 'Manual' } }
        Mock Start-Service { throw 'Service cannot be started' }
        Get-UpdateServiceState | Should -Be 'fails to start'
    }
    It 'is ok with -Apply when a stopped service starts (old failures are history)' {
        $Apply = $true
        New-Item (Join-Path $TestDrive 'SoftwareDistribution/DataStore/DataStore.edb') -ItemType File -Force | Out-Null
        Mock Get-Service { [pscustomobject]@{ Status = 'Stopped'; StartType = 'Manual' } }
        Mock Start-Service { }
        Get-UpdateServiceState | Should -Be 'ok'
        Should -Invoke Start-Service -Times 1
    }
    Context 'dry run' {
        BeforeEach {
            New-Item (Join-Path $TestDrive 'SoftwareDistribution/DataStore/DataStore.edb') -ItemType File -Force | Out-Null
            Mock Get-Service { [pscustomobject]@{ Status = 'Stopped'; StartType = 'Manual' } }
            Mock Start-Service { }
        }
        It 'never starts the service and reports a recent start failure from the log' {
            $Apply = $false
            Mock Get-WinEvent { [pscustomobject]@{ Id = 7023; Message = 'The Windows Update service terminated with the following error: The specified path is invalid.' } }
            Get-UpdateServiceState | Should -Be 'fails to start'
            Should -Invoke Start-Service -Times 0
        }
        It 'is ok without start failures in the log' {
            $Apply = $false
            Mock Get-WinEvent { throw 'No events were found' }
            Get-UpdateServiceState | Should -Be 'ok'
            Should -Invoke Start-Service -Times 0
        }
        It 'only looks at events since the last reset' {
            $Apply = $false
            $reset = (Get-Date).AddHours(-2)
            Mock Get-WinEvent { throw 'No events were found' }
            Get-UpdateServiceState -LastReset $reset | Should -Be 'ok'
            Should -Invoke Get-WinEvent -ParameterFilter { $FilterHashtable.StartTime -eq $reset }
        }
        It 'still detects a disabled service' {
            $Apply = $false
            Mock Get-Service { [pscustomobject]@{ Status = 'Stopped'; StartType = 'Disabled' } }
            Get-UpdateServiceState | Should -Be 'disabled'
        }
    }
    It 'reports a disabled service without starting it' {
        $Apply = $true
        New-Item (Join-Path $TestDrive 'SoftwareDistribution/DataStore/DataStore.edb') -ItemType File -Force | Out-Null
        Mock Get-Service { [pscustomobject]@{ Status = 'Stopped'; StartType = 'Disabled' } }
        Mock Start-Service { }
        Get-UpdateServiceState | Should -Be 'disabled'
        Should -Invoke Start-Service -Times 0
    }
    It 'is ok when running' {
        New-Item (Join-Path $TestDrive 'SoftwareDistribution/DataStore/DataStore.edb') -ItemType File -Force | Out-Null
        Mock Get-Service { [pscustomobject]@{ Status = 'Running'; StartType = 'Manual' } }
        Get-UpdateServiceState | Should -Be 'ok'
    }
}

Describe 'Format-Code' {
    It 'shows signed exit codes as hex' { Format-Code -2146498298 | Should -Be '0x800f0906' }
    It 'keeps small exit codes' { Format-Code 3010 | Should -Be '3010' }
}

Describe 'Get-CbsErrors' {
    BeforeEach {
        $script:savedWindir = $env:windir
        $env:windir = $TestDrive
        New-Item (Join-Path $TestDrive 'Logs/CBS') -ItemType Directory -Force | Out-Null
    }
    AfterEach { $env:windir = $script:savedWindir }

    It 'keeps recent component store codes and drops old, unknown and noisy ones' {
        $today = Get-Date -Format 'yyyy-MM-dd'
        $old = (Get-Date).AddDays(-90).ToString('yyyy-MM-dd')
        @(
            "$today 10:01:02, Error CBS Failed to resolve package [HRESULT = 0x80073701 - ERROR_SXS_ASSEMBLY_MISSING]"
            "$today 10:01:03, Info CBS Something [HRESULT = 0x800f080d - CBS_E_MANIFEST_INVALID_ITEM]"
            "$today 10:01:04, Info CBS Failed to get file [HRESULT = 0x80070002 - ERROR_FILE_NOT_FOUND]"
            "$old 09:00:00, Error CBS Old failure [HRESULT = 0x80073712 - ERROR_SXS_COMPONENT_STORE_CORRUPT]"
        ) | Set-Content (Join-Path $TestDrive 'Logs/CBS/CBS.log')
        $e = @(Get-CbsErrors -Days 30)
        $e.Count | Should -Be 1
        $e[0].Code | Should -Be '0x80073701'
        $e[0].From | Should -Be 'CBS.log'
    }

    It 'returns nothing without a log' {
        Remove-Item (Join-Path $TestDrive 'Logs') -Recurse -Force
        @(Get-CbsErrors -Days 30).Count | Should -Be 0
    }
}

Describe 'Get-UpdateErrors' {
    It 'reads code and KB from event 20' {
        Mock Get-WinEvent { [pscustomobject]@{ TimeCreated = (Get-Date); Message = 'Installation Failure: Windows failed to install the following update with error 0x80073701: 2026-10 Cumulative Update for Windows Server 2016 for x64-based Systems (KB5126868).' } }
        $e = @(Get-UpdateErrors -Days 30)
        $e[0].Code | Should -Be '0x80073701'
        $e[0].Kb | Should -Be 'KB5126868'
    }
    It 'reads scan failures from the Operational log' {
        Mock Get-WinEvent { [pscustomobject]@{ Id = 25; TimeCreated = (Get-Date); Message = 'Windows Update failed to check for updates with error 0xC80001FE.' } } -ParameterFilter { $FilterHashtable.Id -eq 25 }
        Mock Get-WinEvent { throw 'No events were found' } -ParameterFilter { $FilterHashtable.Id -eq 20 }
        $e = @(Get-UpdateErrors -Days 30)
        $e[0].Code | Should -Be '0xc80001fe'
        $e[0].From | Should -Be 'scan'
    }
    It 'returns nothing when there are no events' {
        Mock Get-WinEvent { throw 'No events were found' }
        @(Get-UpdateErrors -Days 30).Count | Should -Be 0
    }
}

Describe 'Get-FileRenamesPending' {
    It 'returns the paths without the prefix and the empty entries' {
        Mock Get-ItemProperty { [pscustomobject]@{ PendingFileRenameOperations = @('*1\??\C:\Windows\System32\spool\prtprocs\x64\5_hpcpp215.dll', '', '\??\C:\Temp\a.tmp', '') } }
        Get-FileRenamesPending | Should -Be @('C:\Windows\System32\spool\prtprocs\x64\5_hpcpp215.dll', 'C:\Temp\a.tmp')
    }
    It 'is empty when nothing is queued' {
        Mock Get-ItemProperty { $null }
        @(Get-FileRenamesPending).Count | Should -Be 0
    }
}

Describe 'Invoke-StoreRepair' {
    It 'adds the source with LimitAccess' {
        $Source = 'wim:D:\sources\install.wim:2'
        Mock Invoke-Dism { [pscustomobject]@{ ExitCode = 0; Output = '' } }
        Mock Write-Step {}
        function sfc.exe { $global:LASTEXITCODE = 0 }
        Invoke-StoreRepair
        Should -Invoke Invoke-Dism -Times 1 -ParameterFilter {
            ($Arguments -join ' ') -eq '/Online /Cleanup-Image /RestoreHealth /Source:wim:D:\sources\install.wim:2 /LimitAccess'
        }
    }
    It 'fails with advice when DISM fails' {
        $Source = $null
        Mock Invoke-Dism { [pscustomobject]@{ ExitCode = 0x800f081f; Output = '' } }
        Mock Write-Step {}
        { Invoke-StoreRepair } | Should -Throw '*0x800f081f*-Source*'
    }
    It 'explains a failed download of repair files' {
        $Source = $null
        Mock Invoke-Dism { [pscustomobject]@{ ExitCode = -2146498298; Output = '' } }
        Mock Write-Step {}
        { Invoke-StoreRepair } | Should -Throw 'DISM RestoreHealth 0x800f0906; repair source files could not be downloaded*-ResetComponents*'
    }
}

Describe 'Invoke-ComponentReset' {
    BeforeEach {
        $script:savedWindir = $env:windir
        $env:windir = $TestDrive
        New-Item (Join-Path $TestDrive 'SoftwareDistribution') -ItemType Directory -Force | Out-Null
        New-Item (Join-Path $TestDrive 'System32/catroot2') -ItemType Directory -Force | Out-Null
        Mock Set-UpdateServices {}
        Mock Write-Step {}
        Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
    }
    AfterEach { $env:windir = $script:savedWindir }

    It 'renames the cache folders and restarts the services' {
        Invoke-ComponentReset
        Test-Path (Join-Path $TestDrive 'SoftwareDistribution') | Should -BeFalse
        @(Get-ChildItem $TestDrive -Filter 'SoftwareDistribution.bak-*').Count | Should -Be 1
        @(Get-ChildItem (Join-Path $TestDrive 'System32') -Filter 'catroot2.bak-*').Count | Should -Be 1
        Should -Invoke Set-UpdateServices -Times 1 -ParameterFilter { $To -eq 'Start' }
    }
    It 'fails when the update service still does not start' {
        $Source = $null
        Mock Get-Service { [pscustomobject]@{ Status = 'Stopped' } }
        { Invoke-ComponentReset } | Should -Throw '*still does not start*'
    }
    It 'continues with -Source when the update service does not start' {
        $Source = 'wim:D:\sources\install.wim:4'
        Mock Get-Service { [pscustomobject]@{ Status = 'Stopped' } }
        { Invoke-ComponentReset } | Should -Not -Throw
    }
    It 'sets a disabled update service to manual before starting it' {
        Mock Get-Service { [pscustomobject]@{ Status = 'Running'; StartType = 'Disabled' } }
        Mock Set-Service {}
        Invoke-ComponentReset
        Should -Invoke Set-Service -Times 1 -ParameterFilter { "$Rest $StartupType" -match 'Manual' }
    }
    It 'starts the services again when a rename fails' {
        Mock Rename-Item { throw 'in use' }
        { Invoke-ComponentReset } | Should -Throw
        Should -Invoke Set-UpdateServices -Times 1 -ParameterFilter { $To -eq 'Start' }
    }
}

Describe 'Invoke-Main' {
    BeforeAll {
        function Get-Result {
            try { Invoke-Main } catch { }
            # The first Complete-Run is the real outcome; the catch block calls it again
            , $script:runs[0]
        }
    }
    BeforeEach {
        Mock Write-Step {}
        Mock Get-HotFix { $null }
        $script:runs = [System.Collections.ArrayList]::new()
        Mock Complete-Run { [void]$script:runs.Add(@($Status, $Code)); throw 'stop' }
        Mock Invoke-Cleanup {}
        Mock Invoke-ComponentReset {}
        Mock Invoke-StoreRepair {}
        Mock Test-RebootPending { $false }
        $Apply = $false
        $Source = $null
    }


    It 'stops when wusa is installing and never touches it' {
        Mock Get-ServerState { New-State @{ WusaRunning = $true; Errors = @(New-Err '0x80073701') } }
        $r = Get-Result
        $r[0] | Should -Match '^FAILED: wusa is installing'
        $r[1] | Should -Be 1
        Should -Invoke Invoke-StoreRepair -Times 0
    }

    It 'names a hung wusa and how to stop it, but does not stop it' {
        Mock Stop-Process {}
        Mock Get-ServerState { New-State @{ WusaRunning = $true; WusaHung = [pscustomobject]@{ Id = 1152; Started = [datetime]'2026-12-17 15:32' } } }
        $r = Get-Result
        $r[0] | Should -Match '^FAILED: wusa \(PID 1152\) has waited since 15:32 with servicing idle;.*Stop-Process -Id 1152.*dism /Online /Add-Package'
        $r[1] | Should -Be 1
        Should -Invoke Stop-Process -Times 0
    }

    It 'stops when servicing is busy and waiting is off' {
        Mock Get-ServerState { New-State @{ ServicingBusy = $true } }
        Mock Get-ServicingActivity { 'TiWorker since 20:49' }
        $Apply = $true; $WaitMinutes = 0
        (Get-Result)[0] | Should -Match '^FAILED: servicing in progress \(TiWorker since 20:49\)'
    }
    It 'waits for busy servicing with -Apply, then repairs' {
        $script:reads = 0
        Mock Get-ServerState { $script:reads++; if ($script:reads -eq 1) { New-State @{ ServicingBusy = $true; Errors = @(New-Err '0x80073701') } } else { New-State @{ Errors = @(New-Err '0x80073701') } } }
        Mock Get-ServicingActivity { 'DISM since 20:31' }
        Mock Wait-ServicingIdle { $true }
        Mock Stop-Process {}
        $Apply = $true; $WaitMinutes = 60
        (Get-Result)[0] | Should -Match '^FIXED'
        Should -Invoke Wait-ServicingIdle -Times 1
        Should -Invoke Invoke-StoreRepair -Times 1
        Should -Invoke Stop-Process -Times 0
    }
    It 'gives up when servicing stays busy' {
        Mock Get-ServerState { New-State @{ ServicingBusy = $true } }
        Mock Get-ServicingActivity { 'DISM since 20:31' }
        Mock Wait-ServicingIdle { $false }
        $Apply = $true; $WaitMinutes = 60
        (Get-Result)[0] | Should -Match '^FAILED: servicing still busy after 60 min'
    }
    It 'waits again when servicing is busy again after the reread' {
        $script:reads = 0
        Mock Get-ServerState { $script:reads++; New-State @{ ServicingBusy = ($script:reads -le 2); Errors = @(New-Err '0x80073701') } }
        Mock Get-ServicingActivity { 'DISM since 20:31' }
        Mock Wait-ServicingIdle { $true }
        $Apply = $true; $WaitMinutes = 60
        (Get-Result)[0] | Should -Match '^FIXED'
        Should -Invoke Wait-ServicingIdle -Times 2
    }
    It 'gives up when servicing is busy again and the deadline has passed' {
        Mock Get-ServerState { New-State @{ ServicingBusy = $true } }
        Mock Get-ServicingActivity { 'DISM' }
        $script:waits = 0
        Mock Wait-ServicingIdle { $script:waits++; $true }
        Mock Get-Date { [datetime]::Now.AddMinutes(5 * $script:waits) }
        $Apply = $true; $WaitMinutes = 7
        (Get-Result)[0] | Should -Match '^FAILED: servicing still busy after 7 min'
    }
    It 'stops when wusa shows up while waiting' {
        $script:reads = 0
        Mock Get-ServerState { $script:reads++; if ($script:reads -eq 1) { New-State @{ ServicingBusy = $true } } else { New-State @{ WusaRunning = $true } } }
        Mock Get-ServicingActivity { 'DISM' }
        Mock Wait-ServicingIdle { $true }
        $Apply = $true; $WaitMinutes = 60
        (Get-Result)[0] | Should -Match '^FAILED: wusa is installing'
    }
    It 'reports a pending restart at once, without waiting for servicing' {
        Mock Get-ServerState { New-State @{ RebootPending = $true; ServicingBusy = $true } }
        Mock Wait-ServicingIdle { $true }
        $Apply = $true; $WaitMinutes = 60
        (Get-Result)[0] | Should -Match '^REBOOT PENDING'
        Should -Invoke Wait-ServicingIdle -Times 0
    }
    It 'reports OK after a fix: errors older than the reset no longer repeat it' {
        $reset = (Get-Date).AddHours(-1)
        Mock Get-ServerState { New-State @{ LastReset = $reset; Errors = @((New-Err '0x80240032' -DaysAgo 2 -From 'scan'), (New-Err '0x80073701' -DaysAgo 2 -From 'CBS.log')) } }
        $Apply = $true
        (Get-Result)[0] | Should -Match '^OK:'
        Should -Invoke Invoke-ComponentReset -Times 0
        Should -Invoke Invoke-StoreRepair -Times 0
    }
    It 'does not wait in a dry run' {
        Mock Get-ServerState { New-State @{ ServicingBusy = $true; Errors = @(New-Err '0x80073701') } }
        Mock Get-ServicingActivity { 'TiWorker' }
        Mock Wait-ServicingIdle { $true }
        (Get-Result)[0] | Should -Match '^DRY RUN'
        Should -Invoke Wait-ServicingIdle -Times 0
    }

    It 'asks for a restart before repairing' {
        Mock Get-ServerState { New-State @{ RebootPending = $true; Errors = @(New-Err '0x80073701') } }
        $Apply = $true
        $r = Get-Result
        $r[0] | Should -Match '^REBOOT PENDING'
        $r[1] | Should -Be 0
        Should -Invoke Invoke-StoreRepair -Times 0
    }

    It 'does not stop for file renames left by drivers' {
        Mock Get-ServerState { New-State @{ FileRenames = @('C:\Windows\System32\spool\prtprocs\x64\5_hpcpp215.dll'); Errors = @(New-Err '0x80073701') } }
        $r = Get-Result
        $r[0] | Should -Match '^DRY RUN: would run component store repair'
        Should -Invoke Write-Step -ParameterFilter { $Text -like 'note: 1 file rename*' }
    }

    It 'reports OK on a clean server' {
        Mock Get-ServerState { New-State }
        $r = Get-Result
        $r[0] | Should -Match '^OK:'
        $r[1] | Should -Be 0
    }

    It 'needs action, with exit 1, for problems it cannot fix' {
        Mock Get-ServerState { New-State @{ SecureChannel = 'broken'; Errors = @(New-Err '0x80072efe') } }
        $r = Get-Result
        $r[0] | Should -Match '^NEEDS ACTION: 0x80072efe .*\(\+1 more\)'
        $r[1] | Should -Be 1
    }

    It 'only reports without -Apply' {
        Mock Get-ServerState { New-State @{ FreeGB = 3; Errors = @(New-Err '0x80073701') } }
        $r = Get-Result
        $r[0] | Should -Be 'DRY RUN: would run disk cleanup, component store repair; run again with -Apply'
        $r[1] | Should -Be 0
        Should -Invoke Invoke-Cleanup -Times 0
        Should -Invoke Invoke-StoreRepair -Times 0
    }

    It 'repairs in order with -Apply' {
        Mock Get-ServerState { New-State @{ FreeGB = 3; Errors = @((New-Err '0x80073701'), (New-Err '0x80070002')) } }
        $script:order = @()
        Mock Invoke-Cleanup { $script:order += 'Cleanup' }
        Mock Invoke-ComponentReset { $script:order += 'Reset' }
        Mock Invoke-StoreRepair { $script:order += 'Store' }
        $Apply = $true
        $r = Get-Result
        $script:order | Should -Be @('Cleanup', 'Reset', 'Store')
        $r[0] | Should -Be 'FIXED: disk cleanup, component reset, component store repair; run the update again'
    }

    It 'says to restart when a repair left a restart pending' {
        Mock Get-ServerState { New-State @{ Errors = @(New-Err '0x80073701') } }
        Mock Test-RebootPending { $true }
        $Apply = $true
        (Get-Result)[0] | Should -Match '^FIXED: component store repair; restart'
    }

    It 'fails when a repair fails' {
        Mock Get-ServerState { New-State @{ Errors = @(New-Err '0x80073701') } }
        Mock Invoke-StoreRepair { throw 'DISM RestoreHealth exit code 5' }
        $Apply = $true
        $r = Get-Result
        $r[0] | Should -Be 'FAILED: DISM RestoreHealth exit code 5'
        $r[1] | Should -Be 1
    }
}

Describe 'Complete-Run (real exit)' {
    It 'prints the result line, exits with the code and writes a truncated custom field' {
        $long = 'NEEDS ACTION: ' + ('x' * 300)
        $cmd = @"
`$env:COMPUTERNAME = 'HOST01'
function Ninja-Property-Set { param(`$n, `$v) Set-Content '$TestDrive/field.txt' "`$n=`$v" }
. '$($script:ScriptPath)' -CustomField status
`$Stopwatch = [Diagnostics.Stopwatch]::StartNew()
Complete-Run '$long' 1
"@
        $out = pwsh -NoProfile -Command $cmd
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match '^NEEDS ACTION: x+ \| HOST01 \| 00:00:0\d$'
        $field = Get-Content "$TestDrive/field.txt" -Raw
        $field | Should -Match '^status=\d{4}-\d{2}-\d{2} \d{2}:\d{2} NEEDS ACTION'
        ($field.Trim().Length - 'status='.Length) | Should -Be 199
    }
}
