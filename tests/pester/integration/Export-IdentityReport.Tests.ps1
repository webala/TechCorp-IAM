#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
    $implementation = Join-Path $PSScriptRoot '../../../scripts/Export-IdentityReport.ps1'
}


Describe 'Publishing reports under TestDrive' -Tag Integration {
    BeforeEach { $f = New-IdentityTestFixture }

    It 'EXP-001 refuses a path-like run ID without publishing any directory' -Tag Negative {
        . $implementation
        $r = Invoke-TestReport $f
        $r.Metadata.RunId = '../unexpected'
        { Export-IdentityReport -Report $r -Format Both -ProjectRoot $f.Root } | Should-Throw '*Invalid report name*'
        @(Get-ChildItem -LiteralPath $f.Reports -Force).Count | Should-Be 0
        (Test-Path -LiteralPath "$($f.Root)/unexpected") | Should-BeFalse
    }
    It 'EXP-002 refuses an unsafe publication directory' -Tag Negative {
        if ($IsWindows) {
            # A regular file in place of the directory must not be overwritten.
            Remove-Item -LiteralPath $f.Reports
            Set-Content -LiteralPath $f.Reports -Value 'reserved'
            { Invoke-TestReport $f Both } | Should-Throw '*private report export*'
            (Get-Content -LiteralPath $f.Reports) | Should-Be 'reserved'
        }
        else {
            [IO.File]::SetUnixFileMode($f.Reports, [IO.UnixFileMode]'UserRead, UserWrite, UserExecute, GroupWrite')
            Assert-ReportRejected $f -Stage 'private report export'
        }
    }
    It 'EXP-003 validates the workspace independently of report generation' -Tag Negative {
        . $implementation
        $r = Invoke-TestReport $f
        $absent = Join-Path $f.Root 'absent'
        { Export-IdentityReport -Report $r -Format Both -ProjectRoot $absent } | Should-Throw '*absolute project*'
    }

    It 'RPT-019 round-trips JSON metadata, numbers, nulls, Booleans and collections' {
        Set-TestEmployees $f @((New-TestEmployee E1 Reader Terminated),(New-TestEmployee E2))
        Set-TestMemberships $f @{E2='Read'}
        Set-TestReportBaseline $f 2 1
        $r = Invoke-TestReport $f Json
        $dir = Join-Path $f.Reports $r.Metadata.RunId
        (Test-Path -LiteralPath "$dir/findings.csv") | Should-BeFalse
        $saved = Get-Content -LiteralPath "$dir/report.json" -Raw | ConvertFrom-Json -Depth 32
        $saved.Metadata.RunId | Should-Be $r.Metadata.RunId
        ($saved.Metadata.DurationMs -is [long]) | Should-BeTrue
        ($saved.Summary.ComplianceRate -is [double]) | Should-BeTrue
        $saved.Summary.TotalFindings | Should-Be 1
        $saved.IdentityRisk[0].HighestSeverity | Should-Be 'Informational'
        ($saved.Findings -is [array] -and $saved.Findings[0].AffectedGroups -is [array]) | Should-BeTrue
        $saved.Findings[0].AffectedGroups.Count | Should-Be 0
        $saved.Findings[0].RuleId | Should-BeNull
        ($saved.Findings[0].RequiresInvestigation -is [bool]) | Should-BeTrue
        $saved.Findings[0].RemediationPerformed | Should-BeFalse
    }
    It 'RPT-020 exports one CSV row per finding with the correct schema and readable groups' {
        $r = Invoke-TestReport $f Csv
        $dir = Join-Path $f.Reports $r.Metadata.RunId
        (Test-Path -LiteralPath "$dir/report.json") | Should-BeFalse
        $rows = @(Import-Csv -LiteralPath "$dir/findings.csv")
        $rows.Count | Should-Be 9
        $rows[0].PSObject.Properties.Name | Should-BeCollection @('RunId','FindingId','EmployeeId','Category','Finding','Severity','RuleId','AffectedGroups','RequiresInvestigation','RecommendedAction','RemediationPerformed')
        $rows.FindingId | Should-BeCollection $r.Findings.FindingId
        ($rows | Where-Object RuleId -eq SOD-002).AffectedGroups | Should-Be 'SG-Finance-Officers | SG-IT-Admins'
        foreach ($row in $rows) {
            $row.RunId | Should-Be $r.Metadata.RunId
            $row.AffectedGroups | Should-NotBe 'System.String[]'
        }
    }
    It 'RPT-021 neutralises formula cells without changing in-memory or JSON evidence' {
        Set-TestEmployees $f @((New-TestEmployee '=Test'))
        Set-TestMemberships $f @{'=Test'=@('Read','+Risk')}
        Write-FixtureData $f sod-requirements.json (New-TestSoDRequirementsJson -Scope 1,2,3,4,5,8,16 -Prohibited @{'8,16'='High'})
        Set-TestConflictRules $f @((New-TestConflictRule '@Rule' @('+Risk','Read')))
        Set-TestReportBaseline $f 1 2
        $r = Invoke-TestReport $f Both
        $dir = Join-Path $f.Reports $r.Metadata.RunId
        $csv = Import-Csv -LiteralPath "$dir/findings.csv" | Where-Object Finding -eq SOD_VIOLATION
        $csv.EmployeeId | Should-Be "'=Test"
        $csv.RuleId | Should-Be "'@Rule"
        $csv.AffectedGroups | Should-Be "'+Risk | Read"
        $json = Get-Content -LiteralPath "$dir/report.json" -Raw | ConvertFrom-Json
        foreach ($report in $r,$json) {
            $raw = $report.Findings | Where-Object Finding -eq SOD_VIOLATION
            $raw.EmployeeId | Should-Be '=Test'
            $raw.RuleId | Should-Be '@Rule'
            $raw.AffectedGroups | Should-BeCollection @('+Risk','Read')
        }
    }
    It 'RPT-022 writes a verifiable checksum for each exported file and exposes altered evidence' {
        $r = Invoke-TestReport $f Both
        $dir = Join-Path $f.Reports $r.Metadata.RunId
        $manifest = @(Get-Content -LiteralPath "$dir/SHA256SUMS.txt")
        $manifest.Count | Should-Be 2
        foreach ($name in 'findings.csv','report.json') {
            $hash = (Get-FileHash -LiteralPath "$dir/$name" -Algorithm SHA256).Hash
            ($manifest -ccontains "$hash  $name") | Should-BeTrue
        }
        Add-Content -LiteralPath "$dir/findings.csv" -Value 'synthetic change'
        $changed = (Get-FileHash -LiteralPath "$dir/findings.csv").Hash
        ($manifest -ccontains "$changed  findings.csv") | Should-BeFalse
    }
    It 'RPT-023 keeps separate runs and protects history on an identical run ID' -Tag Negative {
        . $implementation
        $first = Invoke-TestReport $f Both
        $path = Join-Path $f.Reports "$($first.Metadata.RunId)/findings.csv"
        $before = (Get-FileHash -LiteralPath $path).Hash
        $second = Invoke-TestReport $f Csv
        $second.Metadata.RunId | Should-NotBe $first.Metadata.RunId
        { Export-IdentityReport -Report $first -Format Both -ProjectRoot $f.Root } | Should-Throw
        (Get-FileHash -LiteralPath $path).Hash | Should-Be $before
        @(Get-ChildItem -LiteralPath $f.Reports -Force).Count | Should-Be 2
    }
    It 'RPT-024 cleans up staged JSON and CSV after publication fails' -Tag Negative {
        . $implementation
        $r = Invoke-TestReport $f
        $reserved = Join-Path $f.Reports $r.Metadata.RunId
        Set-Content -LiteralPath $reserved -Value 'reserved by another process'
        { Export-IdentityReport -Report $r -Format Both -ProjectRoot $f.Root } | Should-Throw
        (Get-Content -LiteralPath $reserved) | Should-Be 'reserved by another process'
        @(Get-ChildItem -LiteralPath $f.Reports -Force -Filter '.pending-*').Count | Should-Be 0
    }
    It 'RPT-025 preserves the header and empty JSON arrays for a clean report' {
        Set-TestEmployees $f @((New-TestEmployee))
        Set-TestMemberships $f @{E1='Read'}
        Set-TestReportBaseline $f 1 1
        $r = Invoke-TestReport $f Both
        $dir = Join-Path $f.Reports $r.Metadata.RunId
        $lines = @(Get-Content -LiteralPath "$dir/findings.csv")
        $lines.Count | Should-Be 1
        $lines[0] | Should-MatchString '^RunId,FindingId,'
        $json = Get-Content -LiteralPath "$dir/report.json" -Raw | ConvertFrom-Json
        ($json.Findings -is [array] -and !$json.Findings.Count) | Should-BeTrue
        ($json.IdentityRisk -is [array] -and !$json.IdentityRisk.Count) | Should-BeTrue
    }
    It 'RPT-026 restricts access to the new run directory and evidence files' {
        Remove-Item -LiteralPath $f.Reports
        $r = Invoke-TestReport $f Both
        $dir = Join-Path $f.Reports $r.Metadata.RunId
        foreach ($path in $dir,"$dir/report.json","$dir/findings.csv","$dir/SHA256SUMS.txt") {
            if ($IsWindows) {
                $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                $acl = Get-Acl -LiteralPath $path
                $rules = $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
                $rules.Count | Should-BeGreaterThan 0
                foreach ($rule in $rules) { $rule.IdentityReference.Value | Should-Be $owner }
            }
            else { ([int][IO.File]::GetUnixFileMode($path) -band 63) | Should-Be 0 }
        }
    }
}

Describe 'CSV projection' -Tag Unit {
    BeforeAll { . $implementation }
    It 'CSV-001 protects <Case> on the copy alone' -ForEach @(
        @{Case='minus';Text='-123'}
        @{Case='tab';Text="`tTest"}
        @{Case='leading whitespace';Text='  =Test'}
        @{Case='full-width plus';Text='＋Test'}
        @{Case='control before at sign';Text="`r@Rule"}
    ) {
        $r = [pscustomobject]@{Metadata=@{RunId='Lab'};Findings=@([pscustomobject]@{EmployeeId=$Text;AffectedGroups=@()})}
        $buffer = [IO.MemoryStream]::new()
        $writer = [IO.StreamWriter]::new($buffer)
        try {
            Write-FindingCsv $r $writer
            $writer.Flush()
            $row = [Text.Encoding]::UTF8.GetString($buffer.ToArray()) | ConvertFrom-Csv
            $row.EmployeeId.StartsWith("'") | Should-BeTrue
            $r.Findings[0].EmployeeId | Should-BeString $Text -CaseSensitive
        }
        finally { $writer.Dispose(); $buffer.Dispose() }
    }
}
