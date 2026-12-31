#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
    $implementation = Join-Path $PSScriptRoot '../../../scripts/New-IdentitySecurityReport.ps1'
}


Describe 'Security report' -Tag Integration {
    BeforeEach { $f = New-IdentityTestFixture }

    It 'RPT-001 runs the approved report on the isolated project with no default publication' {
        $r = Invoke-TestReport $f
        $r.Metadata.ExecutionStatus | Should-Be 'Success'
        $r.Metadata.ControlsExecuted.Count | Should-Be 3
        $r.Metadata.SourceSha256.Count | Should-Be 8
        $r.Metadata.SchemaVersion | Should-Be '1.0.0'
        $r.Metadata.GeneratedAtUtc | Should-MatchString 'Z$'
        @(Get-ChildItem -LiteralPath $f.Reports -Force).Count | Should-Be 0

    }

    It 'RPT-002 distinguishes findings from affected identities and counts investigations' {
        $summary = (Invoke-TestReport $f).Summary
        $expected = @{TotalIdentities=9;TotalEmployees=8;DirectoryOnlyIdentities=1;EvaluatedEmployees=6
            UnevaluatedEmployees=2;CompliantEmployees=2;NonCompliantEmployees=4;ComplianceRate=33.33
            TotalFindings=9;AffectedIdentities=7;InvestigationRequired=9;CriticalIdentities=2}
        foreach ($key in $expected.Keys) { $summary.$key | Should-Be $expected[$key] -Because $key }
        $summary.FindingsByCategory.Values | Should-BeCollection @(4,3,2)
        $summary.FindingsBySeverity.Values | Should-BeCollection @(3,3,3,0,0)
        $summary.IdentitiesByHighestSeverity.Values | Should-BeCollection @(2,2,3,0,0)
    }
    It 'RPT-003 keeps stable finding IDs across repeated runs, casing changes and distinct rules' {
        $a = Invoke-TestReport $f
        $b = Invoke-TestReport $f
        $a.Metadata.RunId | Should-NotBe $b.Metadata.RunId
        $a.Findings.FindingId | Should-BeCollection $b.Findings.FindingId -IgnoreOrder
        foreach ($file in 'employees.csv','memberships.csv','sod-rules.json') {
            $raw = Get-Content -LiteralPath "$($f.Data)/$file" -Raw
            Write-FixtureData $f $file $raw.Replace('EMP006','emp006').Replace('SOD-002','sod-002')
        }
        Set-TestReportBaseline $f 8 9
        $c = Invoke-TestReport $f
        (Compare-Object $a.Findings.FindingId $c.Findings.FindingId -CaseSensitive) | Should-BeNull
        ($c.Findings.FindingId -ccontains 'EMP006-SOD_VIOLATION-SOD-002') | Should-BeTrue
        ($c.Findings.FindingId -ccontains 'EMP006-EXCESS_ACCESS') | Should-BeTrue
    }
    It 'RPT-004 separates ambiguous employee and rule ID boundaries' {
        Set-TestEmployees $f @((New-TestEmployee A),(New-TestEmployee 'A-SOD_VIOLATION-B'))
        Set-TestMemberships $f @{ A=@('Admin','Pay'); 'A-SOD_VIOLATION-B'=@('Read','Pay') }
        Set-TestConflictRules $f @(
            New-TestConflictRule 'B-SOD_VIOLATION-C' @('Admin','Pay')
            New-TestConflictRule 'C' @('Read','Pay')
        )
        Write-FixtureData $f sod-requirements.json (New-TestSoDRequirementsJson -Scope 1,2,3,4,5,8,11,12 -Prohibited @{'11,12'='High'; '8,11'='High'})
        Set-TestReportBaseline $f 2 4
        $sod = @((Invoke-TestReport $f).Findings | Where-Object Category -eq SeparationOfDuties)
        $sod.Count | Should-Be 2
        $sod[0].FindingId | Should-NotBe $sod[1].FindingId
    }
    It 'RPT-005 aggregates multiple missing and excess groups separately and keeps each SoD violation' {
        Set-TestEmployees $f @((New-TestEmployee))
        Set-TestRoleMappings $f @{Reader=@('Read','Buy','Write')}
        Set-TestMemberships $f @{E1=@('Admin','ADMIN','Pay','Read')}
        Set-TestPrivilegedGroups $f @('Admin')
        Set-TestConflictRules $f @(
            New-TestConflictRule SOD-001 @('Admin','Pay') Critical
            New-TestConflictRule SOD-002 @('Read','Pay') Low
        )
        Write-FixtureData $f sod-requirements.json (New-TestSoDRequirementsJson -Scope 8,9,10,11,12 -Prohibited @{'11,12'='Critical'; '8,11'='Low'})
        Set-TestReportBaseline $f 1 4
        $r = Invoke-TestReport $f
        $r.Findings.Count | Should-Be 4
        $r.Findings.FindingId | Should-BeCollection @('E1-MISSING_ACCESS','E1-EXCESS_ACCESS','E1-SOD_VIOLATION-SOD-001','E1-SOD_VIOLATION-SOD-002')
        $r.Findings[0].AffectedGroups | Should-BeCollection @('Buy','Write') -IgnoreOrder
        $r.Findings[1].AffectedGroups | Should-BeCollection @('Admin','Pay') -IgnoreOrder
        $r.Findings.Severity | Should-BeCollection @('Medium','Critical','Critical','Low')
        $r.IdentityRisk[0].FindingCount | Should-Be 4
        $r.IdentityRisk[0].HighestSeverity | Should-Be 'Critical'
        $r.Summary.IdentitiesByHighestSeverity.Low | Should-Be 0
    }
    It 'RPT-006 preserves exception flags and excludes compliant and intermediate records' {
        Set-TestEmployees $f @((New-TestEmployee E1 Reader Terminated),(New-TestEmployee E2),(New-TestEmployee E3 Reader Other))
        Set-TestMemberships $f @{E2='Read'}
        Set-TestReportBaseline $f 3 1
        $r = Invoke-TestReport $f
        $r.Findings.Finding | Should-BeCollection @('TERMINATED_NO_GROUP_ACCESS','INVALID_STATUS')
        $r.Findings[0].Severity | Should-Be 'Informational'
        $r.Findings[0].RequiresInvestigation | Should-BeFalse
        $r.Findings[0].AffectedGroups.Count | Should-Be 0
        $r.Summary.InvestigationRequired | Should-Be 1
        $r.Summary.IdentitiesByHighestSeverity.Informational | Should-Be 1
    }
    It 'RPT-007 evaluates privilege only on excess groups and retains conflicts for compliant roles' {
        Set-TestRoleMappings $f @{Owner=@('Admin');Reader=@('Read','Pay')}
        Set-TestEmployees $f @((New-TestEmployee E1 Owner),(New-TestEmployee E2))
        Set-TestMemberships $f @{E1=@('Admin','Pay');E2=@('Read','Pay')}
        Set-TestConflictRules $f @((New-TestConflictRule A @('Read','Pay') Low))
        Set-TestPrivilegedGroups $f @('Admin')
        Write-FixtureData $f sod-requirements.json (New-TestSoDRequirementsJson -Scope 8,11,12 -Prohibited @{'8,11'='Low'})
        Set-TestReportBaseline $f 2 4
        $r = Invoke-TestReport $f
        $r.Summary.CompliantEmployees | Should-Be 1
        $r.Findings.Finding | Should-BeCollection @('EXCESS_ACCESS','SOD_VIOLATION')
        $r.Findings.Severity | Should-BeCollection @('High','Low')
        $r.Findings[0].AffectedGroups | Should-BeCollection @('Pay')
        $r.Findings[1].EmployeeId | Should-Be E2
    }
    It 'RPT-008 returns the finding contract without remediation' {
        foreach ($item in (Invoke-TestReport $f).Findings) {
            $item.PSObject.Properties.Name | Should-BeCollection @('FindingId','EmployeeId','Category','Finding','Severity','RuleId','AffectedGroups','RequiresInvestigation','RecommendedAction','RemediationPerformed')
            ($item.AffectedGroups -is [string[]]) | Should-BeTrue
            ($item.RequiresInvestigation -is [bool]) | Should-BeTrue
            $item.RemediationPerformed | Should-BeFalse
            $item.RecommendedAction | Should-NotBeWhiteSpaceString
            if ($item.Category -ne 'SeparationOfDuties') { $item.RuleId | Should-BeNull }
        }
    }
    It 'RPT-009 returns null compliance when no employee is eligible' {
        Set-TestEmployees $f @((New-TestEmployee E1 Reader Invalid))
        Set-TestMemberships $f @{E1='Read'}
        Set-TestReportBaseline $f 1 1
        $r = Invoke-TestReport $f
        $r.Summary.ComplianceRate | Should-BeNull
        $r.Summary.EvaluatedEmployees | Should-Be 0
        $r.Findings.Count | Should-Be 1
    }
    It 'RPT-010 returns empty arrays and complete zero counts when clean' {
        Set-TestEmployees $f @((New-TestEmployee))
        Set-TestMemberships $f @{E1='Read'}
        Set-TestReportBaseline $f 1 1
        $r = Invoke-TestReport $f
        ($r.Findings -is [array] -and $r.IdentityRisk -is [array]) | Should-BeTrue
        $r.Summary.ComplianceRate | Should-Be 100
        $r.Summary.AffectedIdentities | Should-Be 0
        $r.Summary.FindingsBySeverity.Values | Should-BeCollection @(0,0,0,0,0)
    }
    It 'RPT-011 rejects an incomplete <Source> population' -Tag Negative -ForEach @(
        @{Source='HR';Employees=9;Memberships=9}
        @{Source='directory';Employees=8;Memberships=10}
    ) {
        Set-TestReportBaseline $f $Employees $Memberships
        Assert-ReportRejected $f -Stage 'source validation*'
    }
    It 'RPT-012 rejects an unapproved change to <_>' -Tag Negative -ForEach @('privileged-groups.json','sod-rules.json','role-mappings.json','group-catalog.json') {
        Add-Content -LiteralPath "$($f.Data)/$_" -Value ' '
        Assert-ReportRejected $f -Stage 'source validation*'
    }
    It 'RPT-013 rejects a <Case> baseline' -Tag Negative -ForEach @(
        @{Case='missing'}, @{Case='duplicate-field'}, @{Case='malformed'}, @{Case='zero-count'}
    ) {
        $path = "$($f.Data)/report-baseline.json"
        switch ($Case) {
            'missing' { Remove-Item -LiteralPath $path }
            'duplicate-field' {
                $text = Get-Content -LiteralPath $path -Raw
                Write-FixtureData $f report-baseline.json ('{"EmployeeCount":150000,' + $text.TrimStart().Substring(1))
            }
            'malformed' { Write-FixtureData $f report-baseline.json '{' }
            'zero-count' { Set-TestReportBaseline $f 0 9 }
        }
        Assert-ReportRejected $f -Stage 'source validation*'
    }
    It 'RPT-014 rejects relative workspace roots' -Tag Negative {
        $relative = Split-Path -Leaf $f.Root
        { & $implementation -ProjectRoot $relative } | Should-Throw '*absolute project*'
    }
    It 'ROOT-001 loads code only from the installation and leaves fixture data untouched' {
        $before = Get-ChildItem -LiteralPath $f.Data -File | Get-FileHash
        foreach ($name in 'Import-GroupCatalog','GroupPolicy','SoDRequirements','Test-SoDPolicyCompleteness','Import-IdentityData','Compare-IdentityAccess','Find-IdentityExceptions','Find-AccessConflicts','Export-IdentityReport') {
            Set-Content -LiteralPath "$($f.Scripts)/$name.ps1" -Value 'throw "Unexpected code source"'
        }
        $r = Invoke-TestReport $f Both
        $r.Summary.TotalFindings | Should-Be 9
        (Test-Path -LiteralPath "$($f.Reports)/$($r.Metadata.RunId)/report.json") | Should-BeTrue
        foreach ($file in $before) { (Get-FileHash -LiteralPath $file.Path).Hash | Should-Be $file.Hash }
    }
    It 'ROOT-002 fails on missing synthetic <_> without falling back to the project' -Tag Negative -ForEach @(
        'memberships.csv','employees.csv','role-mappings.json','sod-rules.json','privileged-groups.json','group-catalog.json'
    ) {
        Remove-Item -LiteralPath "$($f.Data)/$_"
        Assert-ReportRejected $f -Stage 'source validation*'
    }
    It 'ROOT-003 rejects an empty root' -Tag Negative {
        { & $implementation -ProjectRoot '' } | Should-Throw
    }
}

Describe 'Isolated detector faults' -Tag Integration {
    BeforeEach { $f = New-IdentityTestFixture -CopyScripts }
    It 'RPT-015 runs reconciliation once for all three controls' {
        Add-Content -LiteralPath "$($f.Scripts)/Compare-IdentityAccess.ps1" -Value 'Add-Content -LiteralPath (Join-Path $PSScriptRoot "../calls.txt") -Value "once"'
        $r = & "$($f.Scripts)/New-IdentitySecurityReport.ps1"
        $r.Metadata.ControlsExecuted.Count | Should-Be 3
        @(Get-Content -LiteralPath "$($f.Root)/calls.txt").Count | Should-Be 1
    }
    It 'RPT-016 stops on <Failure> in <Detector>' -Tag Negative -ForEach @(
        @{Failure='exception';Detector='Find-AccessConflicts';Stage='access conflict detection'}
        @{Failure='silent return';Detector='Find-AccessConflicts';Stage='access conflict detection'}
        @{Failure='silent return';Detector='Find-IdentityExceptions';Stage='identity exception detection'}
        @{Failure='silent return';Detector='Compare-IdentityAccess';Stage='source validation*'}
    ) {
        $path = Join-Path $f.Scripts "$Detector.ps1"
        if ($Failure -eq 'exception') { Add-Content -LiteralPath $path -Value 'throw "Synthetic component failure"' }
        else { Set-Content -LiteralPath $path -Value '' }
        Assert-ReportRejected $f -Copied -Stage $Stage
    }
    It 'RPT-017 rejects duplicate <_> findings before publication' -Tag Negative -ForEach @('SoD','exception') {
        if ($_ -eq 'SoD') {
            Add-Content -LiteralPath "$($f.Scripts)/Find-AccessConflicts.ps1" -Value @'
[pscustomobject]@{
    EmployeeId='EMP006'; RuleId='sod-002'; Finding='SOD_VIOLATION'; Severity='Critical'
    ConflictingGroups=@('SG-Finance-Officers','SG-IT-Admins'); RequiresInvestigation=$true; RemediationPerformed=$false
}
'@
        }
        else {
            Add-Content -LiteralPath "$($f.Scripts)/Find-IdentityExceptions.ps1" -Value 'New-IdentityException -Identity $directoryOnly[0] -Finding "ORPHANED_IDENTITY"'
        }
        Assert-ReportRejected $f -Copied -Stage 'finding validation and risk aggregation'
    }
    It 'RPT-018 rejects source changes after capturing the snapshot' -Tag Negative {
        Add-Content -LiteralPath "$($f.Scripts)/Find-AccessConflicts.ps1" -Value 'Add-Content -LiteralPath (Join-Path $PSScriptRoot "../data/employees.csv") -Value ""'
        Assert-ReportRejected $f -Copied -Stage 'snapshot consistency checks'
    }
}
