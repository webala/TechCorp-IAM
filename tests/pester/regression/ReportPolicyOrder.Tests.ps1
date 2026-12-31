#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
}

Describe 'Report validation order' -Tag SecurityRegression,Integration {
    BeforeEach {
        $f = New-IdentityTestFixture -CopyScripts
        $run = Join-Path $f.Scripts 'New-IdentitySecurityReport.ps1'
        $trace = Join-Path $f.Root 'calls.txt'
        # Record entry, even when a script throws or finds no matching identities.
        foreach ($name in 'Import-GroupCatalog','Test-SoDPolicyCompleteness','Compare-IdentityAccess','Find-IdentityExceptions','Find-AccessConflicts') {
            $path = Join-Path $f.Scripts "$name.ps1"
            $body = Get-Content -LiteralPath $path -Raw
            $start = '$ErrorActionPreference = ''Stop'''
            $body.Contains($start) | Should-BeTrue
            $mark = 'Add-Content -LiteralPath "$PSScriptRoot/../calls.txt" -Value $MyInvocation.MyCommand.Name'
            Set-Content -LiteralPath $path -Value $body.Replace($start, "$start`n$mark")
        }
    }

    It 'POL-T01 imports once before reconciliation, calls both detectors and leaves the baseline unchanged' {
        $baseline = Get-FixtureDataPath $f report-baseline.json
        $before = (Get-FileHash -LiteralPath $baseline).Hash
        $report = & $run
        (Get-FileHash -LiteralPath $baseline).Hash | Should-Be $before
        $report.Summary.TotalFindings | Should-Be 9
        @(Get-Content -LiteralPath $trace) | Should-BeCollection @(
            'Import-GroupCatalog.ps1','Test-SoDPolicyCompleteness.ps1','Compare-IdentityAccess.ps1','Find-IdentityExceptions.ps1','Find-AccessConflicts.ps1'
        )
    }

    It 'RPT-065 stops after completeness and before reconciliation when a required pair is absent' {
        $rules = (Get-TestSourceText $f)['sod-rules.json'] | ConvertFrom-Json
        Set-TestConflictRules $f @($rules | Where-Object RuleId -ne 'SOD-006')
        Set-TestReportBaseline $f 8 9
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
        @(Get-Content -LiteralPath $trace) | Should-BeCollection @('Import-GroupCatalog.ps1','Test-SoDPolicyCompleteness.ps1')
    }

    It 'RPT-070 uses captured requirements even when the on-disk copy becomes invalid during catalogue import' {
        Add-Content -LiteralPath "$($f.Scripts)/Import-GroupCatalog.ps1" -Value 'Set-Content -LiteralPath "$PSScriptRoot/../data/sod-requirements.json" -Value "{"'
        Assert-ReportRejected $f -Copied -Stage 'snapshot consistency checks'
        @(Get-Content -LiteralPath $trace) | Should-BeCollection @(
            'Import-GroupCatalog.ps1','Test-SoDPolicyCompleteness.ps1','Compare-IdentityAccess.ps1','Find-IdentityExceptions.ps1','Find-AccessConflicts.ps1'
        )
    }

    It '<TestId> rejects a <Case> catalogue before parsing and preserves the baseline' -ForEach @(
        @{TestId='RPT-044'; Case='changed'}
        @{TestId='RPT-048'; Case='missing'}
    ) {
        $baseline = Get-FixtureDataPath $f report-baseline.json
        $before = (Get-FileHash -LiteralPath $baseline).Hash
        $catalogue = Get-FixtureDataPath $f group-catalog.json
        if ($Case -eq 'missing') {
            Remove-Item -LiteralPath $catalogue -ErrorAction Stop
        }
        else {
            # The catalogue remains valid. Only its fingerprint should prevent assessment.
            Add-Content -LiteralPath $catalogue -Value ' '
        }
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
        (Test-Path -LiteralPath $trace) | Should-BeFalse
        (Get-FileHash -LiteralPath $baseline).Hash | Should-Be $before
    }

    It 'rejects <Case> before reading catalogue records' -ForEach @(
        @{Case='a missing catalogue pin'}
        @{Case='a wrong row count'}
    ) {
        switch ($Case) {
            'a missing catalogue pin' {
                $baseline = Get-Content -LiteralPath "$($f.Data)/report-baseline.json" -Raw | ConvertFrom-Json -AsHashtable
                $baseline.PolicySha256.Remove('group-catalog.json')
                Write-FixtureData $f report-baseline.json (ConvertTo-Json $baseline -Depth 4)
            }
            'a wrong row count' { Set-TestReportBaseline $f 8 10 }
        }
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
        (Test-Path -LiteralPath $trace) | Should-BeFalse
    }

    It '<TestId> rejects a misspelled group in <Policy> before it can hide <FindingId>' -ForEach @(
        @{TestId='RPT-041'; Policy='sod-rules.json'; FindingId='EMP006-SOD_VIOLATION-SOD-002'}
        @{TestId='RPT-042'; Policy='privileged-groups.json'; FindingId='EMP006-EXCESS_ACCESS'}
    ) {
        # EMP006 holds both finance and admin access. Establish the risk before changing one policy.
        $control = Invoke-TestReport $f
        $finding = @($control.Findings | Where-Object FindingId -eq $FindingId)
        $finding.Count | Should-Be 1
        $finding[0].Severity | Should-Be 'Critical'
        $policyText = (Get-TestSourceText $f)[$Policy]
        $typo = $policyText.Replace('SG-IT-Admins','SG-IT-Admis')
        $typo | Should-NotBe $policyText
        Write-FixtureData $f $Policy $typo
        Set-TestReportBaseline $f 8 9
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
        @(Get-Content -LiteralPath $trace) | Should-BeCollection @('Import-GroupCatalog.ps1')
    }

    It 'stops before comparison or detectors for <Case> even with matching fingerprints' -ForEach @(
        @{Case='RPT-045 ambiguous catalogue'}
        @{Case='invalid mapping'}
        @{Case='POL-T09 unused mapping to an unknown group'}
        @{Case='empty privilege list'}
        @{Case='retired privileged group'}
        @{Case='empty SoD policy'}
        @{Case='unsupported SoD field'}
        @{Case='unknown severity'}
        @{Case='blank description'}
        @{Case='reversed duplicate pair'}
        @{Case='POL-T10 unmatched rule with an unknown group'}
    ) {
        $a = New-TestConflictRule R1 @('SG-Procurement-Officers','SG-Finance-Officers')
        $b = New-TestConflictRule R2 @('Read','Write')
        switch ($Case) {
            'RPT-045 ambiguous catalogue' {
                Write-FixtureData $f group-catalog.json ((New-TestGroupCatalogJson).Replace('SG-Legacy-Finance',' READ '))
            }
            'invalid mapping' { Write-FixtureData $f role-mappings.json '{"Reader":"Read"}' }
            'POL-T09 unused mapping to an unknown group' {
                $roles = (Get-TestSourceText $f)['role-mappings.json'] | ConvertFrom-Json -AsHashtable
                $roles['Unused'] = @('UnknownGroup')
                Set-TestRoleMappings $f $roles
            }
            'empty privilege list' { Write-FixtureData $f privileged-groups.json '[]' }
            'retired privileged group' { Set-TestPrivilegedGroups $f @('SG-Legacy-Finance') }
            'empty SoD policy' { Write-FixtureData $f sod-rules.json '[]' }
            'unsupported SoD field' { $b.Enabled = $false }
            'unknown severity' { $b.Severity = 'Urgent' }
            'blank description' { $b.Description = ' ' }
            'reversed duplicate pair' { $b.ConflictingGroups = @($a.ConflictingGroups[1],$a.ConflictingGroups[0]) }
            'POL-T10 unmatched rule with an unknown group' { $b.ConflictingGroups = @('Read','UnknownGroup') }
        }
        if ($Case -ne 'empty SoD policy') { Set-TestConflictRules $f @($a,$b) }
        Set-TestReportBaseline $f 8 9
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
        @(Get-Content -LiteralPath $trace) | Should-BeCollection @('Import-GroupCatalog.ps1')
    }

    It 'validates all structures before resolving even the first role reference' {
        $source = Get-TestSourceText $f
        $source['role-mappings.json'] = '{"Reader":["UnknownGroup"]}'
        $validRules = $source['sod-rules.json']
        $source['sod-rules.json'] = '[]'
        $counts = @{EmployeeCount=8; MembershipCount=9}
        $import = Join-Path $f.Scripts 'Import-IdentityData.ps1'
        { & $import -SourceText $source -ReportCounts $counts } | Should-Throw '*sod-rules.json*non-empty*'
        $source['sod-rules.json'] = $validRules
        { & $import -SourceText $source -ReportCounts $counts } | Should-Throw '*role-mappings.json*unknown*'
    }

    It 'rejects malformed UTF-8 in <File> in standalone and report modes' -ForEach @(
        @{File='role-mappings.json'; Script='Compare-IdentityAccess.ps1'; Json='{"#":["Read"]}'}
        @{File='privileged-groups.json'; Script='Find-IdentityExceptions.ps1'; Json='["#"]'}
        @{File='sod-rules.json'; Script='Find-AccessConflicts.ps1'; Json='[{"RuleId":"R","Name":"#","Description":"Lab","Severity":"High","ConflictingGroups":["Read","Write"]}]'}
    ) {
        # Include a literal replacement character so lossy decoding could match a valid group.
        $catalog = (New-TestGroupCatalogJson).Replace('SG-Finance-Directors', [string][char]0xFFFD)
        Write-FixtureData $f group-catalog.json $catalog
        $bytes = [Text.Encoding]::UTF8.GetBytes($Json)
        $bytes[$Json.IndexOf('#')] = 0xFF
        [IO.File]::WriteAllBytes((Get-FixtureDataPath $f $File), $bytes)
        Set-TestReportBaseline $f 8 9
        Assert-ReportRejected $f -Copied -Stage 'source validation*'
        { & "$($f.Scripts)/$Script" } | Should-Throw "*$File*"
    }

    It 'blocks publication when <_> changes after capture' -ForEach @(
        'employees.csv','memberships.csv','report-baseline.json','role-mappings.json',
        'privileged-groups.json','sod-rules.json','group-catalog.json'
    ) {
        # Alter only a disposable fixture after the detector has used the snapshot.
        $change = 'Add-Content -LiteralPath "$PSScriptRoot/../data/{0}" -Value " "' -f $_
        Add-Content -LiteralPath "$($f.Scripts)/Find-AccessConflicts.ps1" -Value $change
        Assert-ReportRejected $f -Copied -Stage 'snapshot consistency checks'
    }
}
