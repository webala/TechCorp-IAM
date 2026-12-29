#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
    $implementation = Join-Path $PSScriptRoot '../../../scripts/Find-IdentityExceptions.ps1'
}


Describe 'Identity exceptions' -Tag Integration {
    BeforeEach { $f = New-IdentityTestFixture }
    It '<Id> classifies <Code> with <Risk> severity' -ForEach @(
        @{Id='EXC-001';Code='TERMINATED_WITH_ACCESS';Risk='Critical';State='Terminated';Target='E1';Group='sg-it-admins'}
        @{Id='EXC-002';Code='TERMINATED_WITH_ACCESS';Risk='High';State='Terminated';Target='E1';Group='Read'}
        @{Id='EXC-003';Code='TERMINATED_NO_GROUP_ACCESS';Risk='Informational';State='Terminated';Target='E1';Group=$null}
        @{Id='EXC-004';Code='ORPHANED_IDENTITY';Risk='Critical';State='Active';Target='Orphan';Group='SG-IT-Admins'}
        @{Id='EXC-005';Code='ORPHANED_IDENTITY';Risk='High';State='Active';Target='Orphan';Group='Read'}
        @{Id='EXC-006';Code='UNKNOWN_ROLE';Risk='Medium';State='Active';Target='E1';Group='SG-IT-Admins'}
        @{Id='EXC-007';Code='INVALID_STATUS';Risk='High';State='Unverified';Target='E1';Group='Read'}
    ) {
        Set-TestEmployees $f @((New-TestEmployee E1 Unmapped $State))
        $members = @{Orphan='Read'}
        if ($Group) { $members[$Target] = $Group }
        Set-TestMemberships $f $members
        $rows = @(& $implementation -Snapshot (Get-TestSnapshot $f) | Where-Object EmployeeId -eq $Target)
        $rows.Count | Should-Be 1
        $r = $rows[0]
        $r.Finding | Should-Be $Code
        $r.Severity | Should-Be $Risk
        $r.RequiresInvestigation | Should-Be ($Risk -ne 'Informational')
        $r.RemediationPerformed | Should-BeFalse
        ($r.ActualGroups -is [array] -and $r.PrivilegedGroups -is [array]) | Should-BeTrue
        if ($Group) { $r.ActualGroups[0] | Should-BeString $Group -CaseSensitive }
        else { $r.ActualGroups.Count | Should-Be 0 }
        if ($Group -eq 'SG-IT-Admins') { $r.PrivilegedGroups[0] | Should-BeString $Group -CaseSensitive }
        else { $r.PrivilegedGroups.Count | Should-Be 0 }
        if ($Target -eq 'Orphan') {
            $r.EmploymentStatus | Should-BeNull
            $r.RecommendedAction | Should-MatchString 'Investigate'
        }
        else { $r.EmploymentStatus | Should-Be $State }
    }
    It 'EXC-008 refuses a missing privileged policy' -Tag Negative {
        $local = New-IdentityTestFixture -CopyScripts
        Remove-Item -LiteralPath "$($local.Data)/privileged-groups.json"
        { & "$($local.Scripts)/Find-IdentityExceptions.ps1" } | Should-Throw '*privileged-groups.json*'
    }
    It 'EXC-009 refuses <Case> without partial output' -Tag Negative -ForEach @(
        @{Case='invalid JSON';Json='{bad'}
        @{Case='empty list';Json='[]'}
        @{Case='scalar';Json='"Admin"'}
        @{Case='boolean entry';Json='[false]'}
        @{Case='blank name';Json='[" "]'}
        @{Case='null entry';Json='["Admin",null]'}
    ) {
        Write-FixtureData $f privileged-groups.json $Json
        $snapshot = Get-TestSnapshot $f
        $received = [Collections.Generic.List[object]]::new()
        { & $implementation -Snapshot $snapshot | ForEach-Object { $received.Add($_) } } | Should-Throw
        $received.Count | Should-Be 0
    }
    It 'EXC-010 excludes ordinary drift when no exception exists' {
        Set-TestEmployees $f @((New-TestEmployee))
        Set-TestMemberships $f @{E1='Other'}
        @(& $implementation -Snapshot (Get-TestSnapshot $f)).Count | Should-Be 0
    }
    It 'EXC-011 excludes compliant employees and retains only unresolved and directory-only IDs' {
        $rows = @(& $implementation -Snapshot (Get-TestSnapshot $f))
        $rows.EmployeeId | Should-BeCollection @('EMP004','EMP008','EMP009') -IgnoreOrder
    }
    It 'EXC-012 completes without remediation or source changes' {
        $before = Get-ChildItem -LiteralPath $f.Data -File | Get-FileHash
        $rows = @(& $implementation -Snapshot (Get-TestSnapshot $f))
        $rows.Count | Should-Be 3
        foreach ($item in $rows) {
            $item.RemediationPerformed | Should-BeFalse
            $item.RecommendedAction | Should-NotBeWhiteSpaceString
        }
        foreach ($file in $before) { (Get-FileHash -LiteralPath $file.Path).Hash | Should-Be $file.Hash }
    }
    It 'EXC-013 recognises additional privileged groups and preserves all orphan evidence' {
        Set-TestPrivilegedGroups $f @('LabOwners','Admin')
        Set-TestMemberships $f @{Orphan=@('Read','LabOwners','LABOWNERS')}
        $r = & $implementation -Snapshot (Get-TestSnapshot $f) | Where-Object EmployeeId -eq Orphan
        $r.ActualGroups | Should-BeCollection @('Read','LabOwners') -IgnoreOrder
        $r.PrivilegedGroups | Should-BeCollection @('LabOwners')
        $r.Severity | Should-Be 'Critical'
    }
}
