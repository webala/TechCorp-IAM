#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
    $implementation = Join-Path $PSScriptRoot '../../../scripts/Find-AccessConflicts.ps1'
}


Describe 'Separation of duties' -Tag Integration {
    BeforeEach {
        $f = New-IdentityTestFixture
        $finance = 'SG-Finance-Officers'
        $buy = 'SG-Procurement-Officers'
        $admin = 'SG-IT-Admins'
    }
    It 'SOD-T01 reproduces the two original conflicts from synthetic records' {
        $hits = @(& $implementation -Snapshot (Get-TestSnapshot $f))
        $hits.Count | Should-Be 2
        $hits.EmployeeId | Should-BeCollection @('EMP001','EMP006')
        $hits.RuleId | Should-BeCollection @('SOD-001','SOD-002')
        $hits.Severity | Should-BeCollection @('High','Critical')
        foreach ($hit in $hits) {
            $hit.Finding | Should-Be 'SOD_VIOLATION'
            $hit.RequiresInvestigation | Should-BeTrue
            $hit.RemediationPerformed | Should-BeFalse
        }
    }
    It 'SOD-T02 ignores a single conflicting group and unindexed memberships' {
        Set-TestMemberships $f @{EMP001=$finance; EMP002=@('Unrelated','Other')}
        @(& $implementation -Snapshot (Get-TestSnapshot $f)).Count | Should-Be 0
    }
    It 'SOD-T03 emits one ordered finding per complete pair for an identity' {
        Set-TestMemberships $f @{EMP001=@($admin,$buy,$finance)}
        $hits = @(& $implementation -Snapshot (Get-TestSnapshot $f))
        $hits.RuleId | Should-BeCollection @('SOD-001','SOD-002','SOD-009')
        $hits[0].ConflictingGroups | Should-BeCollection @($buy,$finance)
        $hits[1].ConflictingGroups | Should-BeCollection @($finance,$admin)
    }
    It 'SOD-T04 ignores duplicate memberships and preserves policy spelling' {
        Set-TestMemberships $f @{EMP001=@($finance,$finance,$admin.ToLowerInvariant(),$admin)}
        $hits = @(& $implementation -Snapshot (Get-TestSnapshot $f))
        $hits.Count | Should-Be 1
        $hits[0].ConflictingGroups[1] | Should-BeString $admin -CaseSensitive
    }
    It '<Id> detects a conflict for <Condition>' -ForEach @(
        @{Id='SOD-T05';Condition='a compliant toxic role';State='Active';Role='Toxic'}
        @{Id='SOD-T06';Condition='a terminated employee';State='Terminated';Role='Reader'}
        @{Id='SOD-T07';Condition='a directory-only identity';State='Absent';Role='Reader'}
        @{Id='SOD-T08';Condition='an unmapped role';State='Active';Role='Unknown'}
        @{Id='SOD-T13';Condition='an invalid status';State='Unverified';Role='Reader'}
    ) {
        if ($State -ne 'Absent') { Set-TestEmployees $f @((New-TestEmployee E1 $Role $State)) }
        Set-TestMemberships $f @{E1=@($finance,$admin)}
        Set-TestRoleMappings $f @{Reader=@('Read');Toxic=@($finance,$admin)}
        $snap = Get-TestSnapshot $f
        if ($Role -eq 'Toxic') { $snap.Employees[0].IsCompliant | Should-BeTrue }
        $hits = @(& $implementation -Snapshot $snap)
        $hits.Count | Should-Be 1
        $hits[0].EmployeeId | Should-Be 'E1'
        $hits[0].RuleId | Should-Be 'SOD-002'
    }
    It 'SOD-T14 rejects a missing policy file' -Tag Negative {
        $local = New-IdentityTestFixture -CopyScripts
        Remove-Item -LiteralPath "$($local.Data)/sod-rules.json"
        { & "$($local.Scripts)/Find-AccessConflicts.ps1" } | Should-Throw '*Missing configuration*'
    }
    It '<Id> refuses <Reason> before emitting findings' -Tag Negative -ForEach @(
        @{Id='SOD-T09';Reason='duplicate IDs';Value='{"RuleId":" r1 ","Name":"B","Severity":"High","Description":"B","ConflictingGroups":["A","B"]}'}
        @{Id='SOD-T10';Reason='reversed pair';Value='{"RuleId":"R2","Name":"B","Severity":"High","Description":"B","ConflictingGroups":["pay"," BUY "]}'}
        @{Id='SOD-T11';Reason='duplicate JSON properties';Value='{"RuleId":"R2","ruleid":"R3","Name":"B","Severity":"High","Description":"B","ConflictingGroups":["A","B"]}'}
        @{Id='SOD-T12';Reason='unrecognised severity';Value='{"RuleId":"R2","Name":"B","Severity":"Urgent","Description":"B","ConflictingGroups":["A","B"]}'}
        @{Id='SOD-T15';Reason='null entry';Value='null'}
        @{Id='SOD-T16';Reason='trailing comma';Value=''}
        @{Id='SOD-T17';Reason='malformed JSON';Value='{bad'}
    ) {
        $first = ConvertTo-Json -InputObject (New-TestConflictRule R1 @('Buy','Pay')) -Compress
        Set-TestMemberships $f @{E1=@('Buy','Pay')}
        Write-FixtureData $f sod-rules.json "[$first,$Value]"
        $snapshot = Get-TestSnapshot $f
        $received = [Collections.Generic.List[object]]::new()
        { & $implementation -Snapshot $snapshot | ForEach-Object { $received.Add($_) } } | Should-Throw
        $received.Count | Should-Be 0
    }
    It 'SOD-T18 rejects <Case>' -Tag Negative -ForEach @(
        @{Case='empty array';Json='[]'}
        @{Case='object root';Json='{"RuleId":"R1"}'}
    ) {
        Write-FixtureData $f sod-rules.json $Json
        { & $implementation -Snapshot (Get-TestSnapshot $f) } | Should-Throw '*non-empty array*'
    }
    It 'SOD-T19 rejects a missing <_>' -Tag Negative -ForEach @('RuleId','Name','Description','Severity','ConflictingGroups') {
        $rule = New-TestConflictRule R1 @('A','B')
        $rule.Remove($_)
        Set-TestConflictRules $f @($rule)
        { & $implementation -Snapshot (Get-TestSnapshot $f) } | Should-Throw
    }
    It 'SOD-T20 rejects <Case>' -Tag Negative -ForEach @(
        @{Case='blank name';Field='Name';Bad=' '}
        @{Case='scalar groups';Field='ConflictingGroups';Bad='Buy'}
        @{Case='too few groups';Field='ConflictingGroups';Bad=@('Buy')}
        @{Case='too many groups';Field='ConflictingGroups';Bad=@('Buy','Pay','Admin')}
        @{Case='blank group';Field='ConflictingGroups';Bad=@('Buy',' ')}
        @{Case='non-string group';Field='ConflictingGroups';Bad=@('Buy',42)}
        @{Case='same group twice';Field='ConflictingGroups';Bad=@('Buy',' buy ')}
        @{Case='duplicate pair';Field='ConflictingGroups';Bad=@('Buy','Pay')}
    ) {
        $first = New-TestConflictRule R1 @('Buy','Pay')
        $second = New-TestConflictRule R2 @('A','B')
        $second[$Field] = $Bad
        Set-TestConflictRules $f @($first,$second)
        { & $implementation -Snapshot (Get-TestSnapshot $f) } | Should-Throw
    }
    It 'SOD-T21 preserves the configured severity <_> for a single rule' -ForEach @('Critical','High','Medium','Low','Informational') {
        $level = $_
        Set-TestConflictRules $f @((New-TestConflictRule R1 @($finance,$admin) $level))
        $hits = @(& $implementation -Snapshot (Get-TestSnapshot $f))
        $hits.Count | Should-Be 1
        $hits[0].Severity | Should-Be $level
    }
    It 'SOD-T22 matches an ordered full scan across all six identity categories' {
        Set-TestEmployees $f @(
            New-TestEmployee E1 Toxic
            New-TestEmployee E2 Reader
            New-TestEmployee E3 Unmapped
            New-TestEmployee E4 Reader Unverified
            New-TestEmployee E5 Reader Terminated
            New-TestEmployee E6 Toxic
            New-TestEmployee E7 Toxic
        )
        Set-TestRoleMappings $f @{Toxic=@('Buy','Pay','Admin');Reader=@('Read')}
        $held = @{E6=@('Pay','Right-1')}
        foreach ($id in 'E1','E2','E3','E4','E5','E8') { $held[$id] = @('Buy','pay','PAY','Admin') }
        $held.E1 += 'Unrelated'
        $held.E2 += @('Right-30','left-30')
        $held.E8 += @('Left-1','Right-1')
        Set-TestMemberships $f $held
        $rules = @(
            New-TestConflictRule R2 @('Pay','Admin')
            foreach ($i in 1..30) { New-TestConflictRule "Sparse-$i" @("Left-$i","Right-$i") Low }
            New-TestConflictRule R1 @('Buy','Pay')
            New-TestConflictRule R3 @('Buy','Admin')
        )
        Set-TestConflictRules $f $rules
        $snap = Get-TestSnapshot $f
        $expected = @(
            foreach ($row in ($snap.Employees + $snap.DirectoryOnly)) {
                foreach ($rule in $rules) {
                    $a,$b = $rule.ConflictingGroups
                    if ($row.ActualGroups -contains $a -and $row.ActualGroups -contains $b) {
                        "$($row.EmployeeId)/$($rule.RuleId)"
                    }
                }
            }
        )
        $actual = @(& $implementation -Snapshot $snap | ForEach-Object { "$($_.EmployeeId)/$($_.RuleId)" })
        $expected.Count | Should-Be 20
        $actual | Should-BeCollection $expected
    }
}
