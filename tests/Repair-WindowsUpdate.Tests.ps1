# Pester 5+ tests for Repair-WindowsUpdate.ps1. Run on any OS: Windows-only
# commands are stubbed, nothing touches the machine.
#   Invoke-Pester ./tests

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot '..\scripts\Repair-WindowsUpdate.ps1'

    # Stubs so the script can be dot-sourced and mocked outside Windows
    foreach ($name in 'Get-WinEvent', 'Get-CimInstance', 'Test-ComputerSecureChannel', 'Get-HotFix', 'Ninja-Property-Set') {
        if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
            New-Item "function:global:$name" -Value { param() } -Force | Out-Null
        }
    }

    . $script:ScriptPath

    function New-State {
        param([hashtable]$Override = @{})
        $s = [ordered]@{
            Build = 17763; Ubr = 9625; WusaRunning = $false; ServicingBusy = $false
            RebootPending = $false; FreeGB = 40; Errors = @(); Store = 'healthy'; SecureChannel = 'ok'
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
        { Invoke-StoreRepair } | Should -Throw '*-Source*'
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
    }
    AfterEach { $env:windir = $script:savedWindir }

    It 'renames the cache folders and restarts the services' {
        Invoke-ComponentReset
        Test-Path (Join-Path $TestDrive 'SoftwareDistribution') | Should -BeFalse
        @(Get-ChildItem $TestDrive -Filter 'SoftwareDistribution.bak-*').Count | Should -Be 1
        @(Get-ChildItem (Join-Path $TestDrive 'System32') -Filter 'catroot2.bak-*').Count | Should -Be 1
        Should -Invoke Set-UpdateServices -Times 1 -ParameterFilter { $To -eq 'Start' }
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
    }


    It 'stops when wusa is installing and never touches it' {
        Mock Get-ServerState { New-State @{ WusaRunning = $true; Errors = @(New-Err '0x80073701') } }
        $r = Get-Result
        $r[0] | Should -Match '^FAILED: wusa is installing'
        $r[1] | Should -Be 1
        Should -Invoke Invoke-StoreRepair -Times 0
    }

    It 'stops when TiWorker is working' {
        Mock Get-ServerState { New-State @{ ServicingBusy = $true } }
        (Get-Result)[0] | Should -Match '^FAILED: servicing in progress'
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
