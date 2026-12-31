#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
    $detector = Join-Path $PSScriptRoot '../../../scripts/Find-AccessConflicts.ps1'
    $first = '{"RuleId":"R1","Name":"Buy","Description":"Lab","Severity":"High","ConflictingGroups":["SG-Procurement-Officers","SG-Finance-Officers"]}'
    $second = '{"ruleID":"R2","NAME":"Pay","Description":"Lab","Severity":"Critical","ConflictingGroups":["SG-Finance-Officers","SG-IT-Admins"]}'
}

Describe 'SoD rule property allowlist' -Tag Regression,SecurityRegression {
    BeforeEach { $f = New-IdentityTestFixture }

    It 'accepts exactly the five documented fields with case-insensitive names' {
        Write-FixtureData $f sod-requirements.json (New-TestSoDRequirementsJson -Scope 1,2,3,4,5,8 -Prohibited @{'1,2'='High'; '2,5'='Critical'})
        Write-FixtureData $f sod-rules.json "[$first,$second]"
        Set-TestReportBaseline $f 8 9
        $hits = @(& $detector -Snapshot (Get-TestSnapshot $f))
        $hits.RuleId | Should-BeCollection @('R1','R2')
        (Invoke-TestReport $f).Summary.FindingsByCategory.SeparationOfDuties | Should-Be 2
    }

    It 'POL-T11 rejects <Case> in the last rule before returning any findings' -Tag Negative -ForEach @(
        @{Case='a disabled flag'; Extra='"Enabled":false'}
        @{Case='an escaped flag'; Extra='"En\u0061bled":true'}
        @{Case='a misspelling'; Extra='"Severty":"Low"'}
        @{Case='a padded key'; Extra='" Name ":null'}
        @{Case='a nested extension'; Extra='"PrivateMarker":{"Reason":"Lab"}'}
        @{Case='an invisible character'; Extra='"Na\u00ADme":"Lab"'}
    ) {
        $bad = $second.Replace('}', ',' + $Extra + '}')
        Write-FixtureData $f sod-rules.json "[$first,$bad]"
        $snapshot = Get-TestSnapshot $f
        $received = [Collections.Generic.List[object]]::new()
        $completed = $true
        $message = ''
        try {
            & $detector -Snapshot $snapshot -Completed ([ref]$completed) |
                ForEach-Object { $received.Add($_) }
        }
        catch { $message = $_.Exception.Message }
        $message | Should-Be 'Rule 2 contains an unsupported property.'
        $completed | Should-BeFalse
        $received.Count | Should-Be 0
    }

    It 'blocks publication despite a matching baseline for <Case>' -Tag Negative -ForEach @(
        @{Case='Enabled set to false (RPT-043)'; Extra='"Enabled":false'}
        @{Case='a misspelled severity'; Extra='"Severty":"Low"'}
    ) {
        $bad = $second.Replace('}', ',' + $Extra + '}')
        Write-FixtureData $f sod-rules.json "[$first,$bad]"
        Set-TestReportBaseline $f 8 9
        Assert-ReportRejected $f -Stage 'source validation*'
    }
}
