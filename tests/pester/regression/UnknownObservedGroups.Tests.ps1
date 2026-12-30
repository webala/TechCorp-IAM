#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
}

Describe 'Unknown observed membership evidence' -Tag SecurityRegression,Integration {
    BeforeEach {
        $f = New-IdentityTestFixture -CopyScripts
        Set-TestEmployees $f @((New-TestEmployee E1 Reader))
        Set-TestMemberships $f @{E1=@('Read','SG-Unlisted')}
        Set-TestReportBaseline $f 1 2
    }

    It 'POL-T13 RPT-050 keeps the grant alongside all approved access and exports one actionable finding' {
        $row = & "$($f.Scripts)/Compare-IdentityAccess.ps1"
        $row.ActualGroups | Should-BeCollection @('Read','SG-Unlisted') -IgnoreOrder
        $row.ExpectedGroups | Should-BeCollection @('Read')
        $row.MatchedGroups | Should-BeCollection @('Read')
        $row.ExcessGroups | Should-BeCollection @('SG-Unlisted')
        $row.Findings | Should-BeCollection @('EXCESS_ACCESS')
        $row.IsCompliant | Should-BeFalse
        $r = Invoke-TestReport $f Both
        $r.Summary.CompliantEmployees | Should-Be 0
        $r.Summary.NonCompliantEmployees | Should-Be 1
        $r.Summary.ComplianceRate | Should-Be 0
        $r.Summary.TotalFindings | Should-Be 1
        $dir = Join-Path $f.Reports $r.Metadata.RunId
        $saved = Get-Content -LiteralPath "$dir/report.json" -Raw | ConvertFrom-Json
        foreach ($report in $r,$saved) {
            $item = $report.Findings[0]
            $item.Finding | Should-Be EXCESS_ACCESS
            $item.Severity | Should-Be High
            $item.RequiresInvestigation | Should-BeTrue
            $item.AffectedGroups | Should-BeCollection @('SG-Unlisted')
            $item.RecommendedAction | Should-MatchString 'catalogue'
        }
        (Import-Csv -LiteralPath "$dir/findings.csv").AffectedGroups | Should-Be 'SG-Unlisted'
        $row.UnknownObservedGroups | Should-BeCollection @('SG-Unlisted')
    }

    It 'POL-T14 preserves a retired grant as the only excess and requires investigation' {
        Set-TestMemberships $f @{E1=@('Read','SG-Legacy-Finance')}
        $row = (Get-TestSnapshot $f).Employees[0]
        $row.ActualGroups | Should-BeCollection @('Read','SG-Legacy-Finance') -IgnoreOrder
        $row.UnknownObservedGroups.Count | Should-Be 0
        $row.MatchedGroups | Should-BeCollection @('Read')
        $row.ExcessGroups | Should-BeCollection @('SG-Legacy-Finance')
        $row.IsCompliant | Should-BeFalse

        $r = Invoke-TestReport $f
        $r.Summary.TotalFindings | Should-Be 1
        $r.Findings[0].Finding | Should-Be 'EXCESS_ACCESS'
        $r.Findings[0].RequiresInvestigation | Should-BeTrue
        $r.Findings[0].AffectedGroups | Should-BeCollection @('SG-Legacy-Finance')
    }

    It 'distinguishes known retired grants, normalised duplicates and unknown names' {
        Set-TestMemberships $f @{' e1 '=@(' rEAD ',' SG-Unlisted ','sg-unlisted','SG-Legacy-Finance','GRP-005')}
        $row = (Get-TestSnapshot $f).Employees[0]
        $row.ActualGroups.Count | Should-Be 4
        $row.UnknownObservedGroups | Should-BeCollection @('SG-Unlisted','GRP-005') -IgnoreOrder
        ($row.UnknownObservedGroups -ccontains 'SG-Unlisted') | Should-BeTrue
        $row.ExcessGroups | Should-BeCollection @('SG-Unlisted','GRP-005','SG-Legacy-Finance') -IgnoreOrder
        $row.MatchedGroups | Should-BeCollection @('Read')
        $row.IsCompliant | Should-BeFalse
    }

    It 'keeps unknown-only access as excess with a missing or empty expectation' {
        Set-TestMemberships $f @{E1='SG-Unlisted'}
        $row = (Get-TestSnapshot $f).Employees[0]
        $row.MissingGroups | Should-BeCollection @('Read')
        $row.Findings | Should-BeCollection @('MISSING_ACCESS','EXCESS_ACCESS')
        Set-TestRoleMappings $f @{Reader=@()}
        $row = (Get-TestSnapshot $f).Employees[0]
        $row.IsCompliant | Should-BeFalse
        $row.ExcessGroups | Should-BeCollection @('SG-Unlisted')
        $row.UnknownObservedGroups | Should-BeCollection @('SG-Unlisted')
    }

    It 'keeps <Finding> review open without declaring compliance' -ForEach @(
        @{State='Terminated'; Role='Reader'; Finding='TERMINATED_WITH_ACCESS'}
        @{State='Invalid'; Role='Reader'; Finding='INVALID_STATUS'}
        @{State='Active'; Role='Unmapped'; Finding='UNKNOWN_ROLE'}
    ) {
        Set-TestEmployees $f @((New-TestEmployee E1 $Role $State))
        $row = (Get-TestSnapshot $f).Employees[0]
        $row.IsCompliant | Should-BeNull
        $row.ExcessGroups | Should-BeNull
        $row.UnknownObservedGroups | Should-BeCollection @('SG-Unlisted')
        $item = (Invoke-TestReport $f).Findings[0]
        $item.Finding | Should-Be $Finding
        $item.RequiresInvestigation | Should-BeTrue
        $item.AffectedGroups | Should-BeCollection @('Read','SG-Unlisted') -IgnoreOrder
        $item.RecommendedAction | Should-MatchString 'catalogue'
    }

    It 'preserves a directory-only unknown grant separately from a compliant employee' {
        Set-TestMemberships $f @{E1='Read'; Orphan='SG-Unlisted'}
        $snap = Get-TestSnapshot $f
        $snap.Employees[0].IsCompliant | Should-BeTrue
        ($snap.Employees[0].UnknownObservedGroups -is [string[]]) | Should-BeTrue
        $snap.Employees[0].UnknownObservedGroups.Count | Should-Be 0
        $snap.DirectoryOnly[0].UnknownObservedGroups | Should-BeCollection @('SG-Unlisted')
        $item = (Invoke-TestReport $f).Findings[0]
        $item.Finding | Should-Be ORPHANED_IDENTITY
        $item.EmployeeId | Should-Be Orphan
        $item.AffectedGroups | Should-BeCollection @('SG-Unlisted')
        $item.RecommendedAction | Should-MatchString 'catalogue'
    }

    It 'still rejects the same name as a policy reference' {
        Set-TestRoleMappings $f @{Reader=@('Read','SG-Unlisted')}
        Set-TestReportBaseline $f 1 2
        { & "$($f.Scripts)/Compare-IdentityAccess.ps1" } | Should-Throw '*role-mappings.json*unknown*'
        Assert-ReportRejected $f -Stage 'source validation*'
    }

    It 'retains unknown evidence alongside a privileged excess grant and a conflict' {
        Set-TestMemberships $f @{E1=@('Read','SG-Unlisted','SG-IT-Admins','SG-Finance-Officers')}
        Set-TestReportBaseline $f 1 4
        $r = Invoke-TestReport $f
        $r.Summary.TotalFindings | Should-Be 2
        $excess = $r.Findings | Where-Object Finding -eq EXCESS_ACCESS
        $excess.Severity | Should-Be Critical
        $excess.AffectedGroups | Should-BeCollection @('SG-Unlisted','SG-IT-Admins','SG-Finance-Officers') -IgnoreOrder
        ($r.Findings | Where-Object Finding -eq SOD_VIOLATION).RuleId | Should-Be 'SOD-002'
    }

    It 'rejects an unknown grant reassigned to a different identity during comparison' {
        Set-TestEmployees $f @((New-TestEmployee E1),(New-TestEmployee E2))
        Set-TestReportBaseline $f 2 2
        $path = Join-Path $f.Scripts 'Compare-IdentityAccess.ps1'
        Move-Item -LiteralPath $path -Destination "$($f.Scripts)/OriginalCompare.ps1"
        Set-Content -LiteralPath $path -Value @'
param($Snapshot, [ref]$DirectoryOnly)
$Snapshot.Memberships[1].EmployeeId = 'E2'
& "$PSScriptRoot/OriginalCompare.ps1" -Snapshot $Snapshot -DirectoryOnly $DirectoryOnly
'@
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
    }

    It 'blocks publication if comparison <Case>' -ForEach @(
        @{Case='drops the unknown grant'; Fault='$row.ActualGroups = [string[]]@("Read")'}
        @{Case='hides its unknown classification'; Fault='Add-Member -InputObject $row -NotePropertyName UnknownObservedGroups -NotePropertyValue ([string[]]@()) -Force'}
        @{Case='matches the unknown grant'; Fault='$row.MatchedGroups = $row.ActualGroups'}
        @{Case='reports the grant as expected'; Fault='$row.ExpectedGroups = $row.ActualGroups'}
        @{Case='claims compliance'; Fault='$row.ExcessGroups = [string[]]@(); $row.IsCompliant = $true; $row.Findings = @("COMPLIANT")'}
    ) {
        $path = Join-Path $f.Scripts 'Compare-IdentityAccess.ps1'
        Move-Item -LiteralPath $path -Destination "$($f.Scripts)/OriginalCompare.ps1"
        Set-Content -LiteralPath $path -Value @(
            'param($Snapshot, [ref]$DirectoryOnly)'
            '$row = & "$PSScriptRoot/OriginalCompare.ps1" -Snapshot $Snapshot -DirectoryOnly $DirectoryOnly'
            $Fault
            '$row'
        )
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
    }

    It 'rejects a lost directory-only identity even when the HR row count still matches' {
        Set-TestMemberships $f @{E1='Read'; Orphan='SG-Unlisted'}
        Add-Content -LiteralPath "$($f.Scripts)/Compare-IdentityAccess.ps1" -Value '$DirectoryOnly.Value = @()'
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
    }
}
