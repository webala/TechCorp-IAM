#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
    $implementation = Join-Path $PSScriptRoot '../../../scripts/Compare-IdentityAccess.ps1'
}


Describe 'Identity reconciliation' -Tag Integration {
    BeforeEach { $f = New-IdentityTestFixture }
    It 'REC-001 matches approved access and returns one result per HR employee' {
        $rows = @(& $implementation -SourceText (Get-TestSourceText $f))
        $rows.Count | Should-Be 8
        $row = $rows | Where-Object EmployeeId -eq EMP002
        $row.IsCompliant | Should-BeTrue
        $row.Findings | Should-BeCollection @('COMPLIANT')
        $row.MatchedGroups | Should-BeCollection @('SG-Procurement-Officers')
        foreach ($field in 'EmployeeId','JobRole','EmploymentStatus') { ($row.$field -is [string]) | Should-BeTrue }
    }
    It 'REC-002 identifies only missing approved groups' {
        $r = & $implementation -SourceText (Get-TestSourceText $f) | Where-Object EmployeeId -eq EMP003
        $r.IsCompliant | Should-BeFalse
        $r.Findings | Should-BeCollection @('MISSING_ACCESS')
        $r.MissingGroups | Should-BeCollection @('SG-Finance-Officers')
    }
    It 'REC-003 identifies only excess access' {
        $r = & $implementation -SourceText (Get-TestSourceText $f) | Where-Object EmployeeId -eq EMP006
        $r.IsCompliant | Should-BeFalse
        $r.Findings | Should-BeCollection @('EXCESS_ACCESS')
        $r.ExcessGroups | Should-BeCollection @('SG-IT-Admins')
    }
    It 'REC-004 separates missing, excess and matched groups and preserves the role policy' {
        Set-TestRoleMappings $f @{FinanceOfficer=@('Read','Write','Write')}
        Set-TestMemberships $f @{EMP001=@('Read','Admin'); EMP006=@('Read','Write')}
        $rows = @(& $implementation -SourceText (Get-TestSourceText $f))
        $r = $rows[0]
        $r.Findings | Should-BeCollection @('MISSING_ACCESS','EXCESS_ACCESS') -IgnoreOrder
        $r.ExpectedGroups | Should-BeCollection @('Read','Write') -IgnoreOrder
        $r.ActualGroups | Should-BeCollection @('Read','Admin') -IgnoreOrder
        $r.MissingGroups | Should-BeCollection @('Write')
        $r.ExcessGroups | Should-BeCollection @('Admin')
        $r.MatchedGroups | Should-BeCollection @('Read')
        $rows[5].IsCompliant | Should-BeTrue
    }
    It '<Id> preserves observed access and null compliance for <Expected>' -ForEach @(
        @{Id='REC-005';State='Active';Expected='UNKNOWN_ROLE'}
        @{Id='REC-006';State='Unknown';Expected='INVALID_STATUS'}
        @{Id='REC-007';State='Terminated';Expected='PENDING_TERMINATION_REVIEW'}
        @{Id='REC-013';State="Act`u{00AD}ive";Expected='INVALID_STATUS'}
    ) {
        Set-TestEmployees $f @((New-TestEmployee E1 Unmapped $State))
        Set-TestMemberships $f @{E1='Admin'}
        $r = & $implementation -SourceText (Get-TestSourceText $f)
        $r.Findings | Should-BeCollection @($Expected)
        $r.ActualGroups | Should-BeCollection @('Admin')
        foreach ($field in 'IsCompliant','ExpectedGroups','MissingGroups','ExcessGroups','MatchedGroups') {
            ($null -eq $r.$field) | Should-BeTrue
        }
    }
    It 'REC-008 preserves unmatched IDs separately with all memberships' {
        $other = $null
        Set-TestMemberships $f @{EMP004='Admin';EMP009=@('Read','Write')}
        $rows = @(& $implementation -SourceText (Get-TestSourceText $f) -DirectoryOnly ([ref]$other))
        $rows.Count | Should-Be 8
        ($other -is [array]) | Should-BeTrue
        $other.Count | Should-Be 1
        $other[0].EmployeeId | Should-Be 'EMP009'
        $other[0].ActualGroups | Should-BeCollection @('Read','Write') -IgnoreOrder
    }
    It 'REC-009 deduplicates repeated memberships' {
        Set-TestMemberships $f @{EMP001=@('Read','READ','Read')}
        $rows = @(& $implementation -SourceText (Get-TestSourceText $f))
        $rows[0].ActualGroups | Should-BeCollection @('Read')
    }
    It 'REC-010 normalises identifiers, roles, groups and statuses' {
        Set-TestEmployees $f @((New-TestEmployee ' E1 ' ' reADER ' ' ACTIVE '))
        Set-TestMemberships $f @{' e1 '=' read '}
        $r = & $implementation -SourceText (Get-TestSourceText $f)
        $r.IsCompliant | Should-BeTrue
        $r.EmployeeId | Should-BeString 'E1' -CaseSensitive
    }
    It 'REC-011 returns an empty group array when memberships are absent' {
        $r = & $implementation -SourceText (Get-TestSourceText $f) | Where-Object EmployeeId -eq EMP007
        ($r.ActualGroups -is [array]) | Should-BeTrue
        $r.ActualGroups.Count | Should-Be 0
        $r.MissingGroups | Should-BeCollection @('SG-Procurement-Officers')
    }
    It 'REC-012 distinguishes a known empty mapping from an unknown role' {
        Set-TestRoleMappings $f @{FinanceOfficer=@(); ProcurementOfficer=@()}
        $rows = @(& $implementation -SourceText (Get-TestSourceText $f))
        ($rows[0].ExpectedGroups -is [array]) | Should-BeTrue
        $rows[0].ExpectedGroups.Count | Should-Be 0
        $rows[0].ExcessGroups.Count | Should-Be 2
        $rows[6].IsCompliant | Should-BeTrue
        $rows[6].MatchedGroups.Count | Should-Be 0
    }
    It 'REC-014 rejects ambiguous normalised roles before output' -Tag Negative {
        Write-FixtureData $f role-mappings.json '{"Reader":["Read"]," reader ":["Write"]}'
        $received = [Collections.Generic.List[object]]::new()
        { & $implementation -SourceText (Get-TestSourceText $f) | ForEach-Object { $received.Add($_) } } | Should-Throw '*same role*'
        $received.Count | Should-Be 0
    }
}
