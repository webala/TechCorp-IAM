#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
}

Describe 'Observed duties across identity states' -Tag SecurityRegression,Integration {
    BeforeEach {
        $f = New-IdentityTestFixture
        $names = @{
            FM='SG-Finance-Managers'; FO='SG-Finance-Officers'; IT='SG-IT-Admins'
            AU='SG-Auditors'; PO='SG-Procurement-Officers'
        }
    }

    It '<Id> checks <Grants> for <State>' -ForEach @(
        @{Id='RPT-055'; Grants='FM IT'; State='Active'; Rules=@('SOD-006')}
        @{Id='RPT-056'; Grants='FM AU'; State='Active'; Rules=@('SOD-007')}
        @{Id='RPT-057'; Grants='FM FO'; State='Active'; Rules=@()}
        @{Id='RPT-058'; Grants='FM FO IT'; State='Active'; Rules=@('SOD-002','SOD-006')}
        @{Id='RPT-059'; Grants='FM FO AU'; State='Active'; Rules=@('SOD-005','SOD-007')}
        @{Id='RPT-060'; Grants='FM PO'; State='Active'; Rules=@('SOD-004')}
        @{Id='RPT-061'; Grants='FM IT'; State='Terminated'; Rules=@('SOD-006')}
        @{Id='RPT-062'; Grants='FM AU'; State='Orphan'; Rules=@('SOD-007')}
        @{Id='RPT-063'; Grants='FM IT'; State='Unmapped'; Rules=@('SOD-006')}
        @{Id='RPT-064'; Grants='FM IT'; State='MissingOfficer'; Rules=@('SOD-006')}
        @{Id='DEC-003'; Grants='PO AU'; State='Active'; Rules=@('SOD-008')}
        @{Id='DEC-004'; Grants='PO IT'; State='Active'; Rules=@('SOD-009')}
    ) {
        $employee = New-TestEmployee E1 FinanceManager
        switch ($State) {
            'Orphan' { $employee.EmployeeId = 'Other' }
            'Terminated' { $employee.Status = 'Terminated' }
            'Unmapped' { $employee.JobRole = 'Unmapped' }
        }
        Set-TestEmployees $f @($employee)
        $groups = @($names[$Grants.Split(' ')])
        Set-TestMemberships $f @{E1=$groups}
        Set-TestReportBaseline $f 1 $groups.Count
        $report = Invoke-TestReport $f
        $items = @($report.Findings | Where-Object EmployeeId -eq E1)
        $hits = @($items | Where-Object Finding -eq SOD_VIOLATION)
        $hits.Count | Should-Be $Rules.Count
        if ($Rules.Count) { $hits.RuleId | Should-BeCollection $Rules -IgnoreOrder }
        foreach ($hit in $hits) {
            $hit.Severity | Should-Be ($hit.RuleId -in 'SOD-005','SOD-008' ? 'High' : 'Critical')
            $hit.RequiresInvestigation | Should-BeTrue
        }
        switch ($State) {
            'Terminated' { ($items.Finding -contains 'TERMINATED_WITH_ACCESS') | Should-BeTrue }
            'Orphan' { ($items.Finding -contains 'ORPHANED_IDENTITY') | Should-BeTrue }
            'Unmapped' { ($items.Finding -contains 'UNKNOWN_ROLE') | Should-BeTrue }
            'MissingOfficer' {
                ($items | Where-Object Finding -eq MISSING_ACCESS).AffectedGroups | Should-BeCollection @($names.FO)
            }
        }
    }
}

Describe 'SoD completeness before report publication' -Tag SecurityRegression,Integration {
    BeforeEach {
        $f = New-IdentityTestFixture -CopyScripts
        $source = Get-TestSourceText $f
        $rules = @($source['sod-rules.json'] | ConvertFrom-Json -AsHashtable)
    }

    It '<Id> rejects <Fault> even with approved fixture hashes' -ForEach @(
        @{Id='RPT-065'; Fault='removed rule'}
        @{Id='RPT-066'; Fault='lowered severity'}
        @{Id='RPT-067'; Fault='unapproved restriction'}
    ) {
        switch ($Fault) {
            'removed rule' { $rules = @($rules | Where-Object RuleId -ne 'SOD-001') }
            'lowered severity' { $rules[0].Severity = 'Low' }
            'unapproved restriction' {
                $rules += New-TestConflictRule Extra @('SG-Finance-Managers','SG-Finance-Officers')
            }
        }
        Set-TestConflictRules $f $rules
        Set-TestReportBaseline $f 8 9
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
    }

    It 'RPT-068 refuses a pending decision with a matching hash' {
        $req = $source['sod-requirements.json'] | ConvertFrom-Json -AsHashtable
        $permission = $req.Decisions | Where-Object { $_.GroupAId -eq 'GRP-002' -and $_.GroupBId -eq 'GRP-003' }
        $permission.Decision | Should-Be 'Permitted'
        $permission.Decision = 'PendingReview'
        Write-FixtureData $f sod-requirements.json (ConvertTo-Json $req -Depth 5)
        Set-TestReportBaseline $f 8 9
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
    }

    It 'RPT-069 refuses unapproved requirements even if semantically unchanged' {
        Add-Content -LiteralPath (Get-FixtureDataPath $f sod-requirements.json) -Value ' '
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
    }

    It 'RPT-070 detects requirements changed after capture' {
        Add-Content -LiteralPath "$($f.Scripts)/Find-AccessConflicts.ps1" -Value 'Add-Content -LiteralPath "$PSScriptRoot/../data/sod-requirements.json" -Value " "'
        Assert-ReportRejected $f -Copied -Stage 'snapshot consistency checks'
    }

    It 'RPT-071 rejects missing requirements' {
        Remove-Item -LiteralPath (Get-FixtureDataPath $f sod-requirements.json) -ErrorAction Stop
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
    }

    It '<Id> rejects <Fault> from the validator' -ForEach @(
        @{Id='RPT-072'; Fault='no result'; Action='return'}
        @{Id='RPT-073'; Fault='findings with a complete verdict'; Action='$r.Findings = @("MISSING_REQUIRED_RULE"); $r'}
        @{Id='RPT-073'; Fault='a false count'; Action='$r.PairCount++; $r'}
        @{Id='RPT-073'; Fault='multiple results'; Action='$r; $r'}
        @{Id='RPT-073'; Fault='a string verdict'; Action='$r.IsComplete = "true"; $r'}
        @{Id='RPT-073'; Fault='an unexpected failure status'; Action='Add-Member -InputObject $r -NotePropertyName Status -NotePropertyValue Failed; $r'}
    ) {
        $path = Join-Path $f.Scripts 'Test-SoDPolicyCompleteness.ps1'
        Move-Item -LiteralPath $path -Destination "$($f.Scripts)/OriginalCoverage.ps1" -ErrorAction Stop
        Set-Content -LiteralPath $path -Value @(
            'param($Snapshot)'
            '$r = & "$PSScriptRoot/OriginalCoverage.ps1" -Snapshot $Snapshot'
            $Action
        )
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
    }

    It 'RPT-073 independently rejects a false clean verdict after a count-preserving pair swap' {
        $rules[0].ConflictingGroups = @('SG-Finance-Officers','SG-Finance-Managers')
        Set-TestConflictRules $f $rules
        Set-TestReportBaseline $f 8 9
        Set-Content -LiteralPath "$($f.Scripts)/Test-SoDPolicyCompleteness.ps1" -Value @'
param($Snapshot)
[pscustomobject]@{
    IsComplete=$true; ScopeCount=6; PairCount=15; DecisionCount=15
    RequiredRuleCount=9; RuleCount=9; FindingCount=0; Findings=@()
}
'@
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
    }

    It 'RPT-074 publishes all original findings with the verified coverage summary and eight hashes' {
        $report = Invoke-TestReport $f Both
        $report.Metadata.SourceSha256.Count | Should-Be 8
        $report.Metadata.SourceSha256['sod-requirements.json'] | Should-Be (Get-FileHash -LiteralPath (Get-FixtureDataPath $f sod-requirements.json)).Hash
        $report.Metadata.SoDCompleteness.IsComplete | Should-BeTrue
        $report.Summary.TotalFindings | Should-Be 9
        $report.Findings | Where-Object Finding -eq SOD_VIOLATION |
            ForEach-Object RuleId | Should-BeCollection @('SOD-001','SOD-002')
        $saved = Get-Content -LiteralPath "$($f.Reports)/$($report.Metadata.RunId)/report.json" -Raw | ConvertFrom-Json
        $saved.Metadata.SoDCompleteness.IsComplete | Should-BeTrue
    }
}
