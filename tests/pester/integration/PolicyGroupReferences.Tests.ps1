#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
    $scripts = Join-Path $PSScriptRoot '../../../scripts'

    function Set-TestPolicyReference($Fixture, $Policy, $Name) {
        switch ($Policy) {
            'role-mappings.json' {
                Set-TestRoleMappings $Fixture @{Reader=@('Read'); Unassigned=@('Write',$Name)}
            }
            'privileged-groups.json' { Set-TestPrivilegedGroups $Fixture @('Admin',$Name) }
            'sod-rules.json' {
                Set-TestConflictRules $Fixture @(
                    New-TestConflictRule R1 @('SG-Procurement-Officers','SG-Finance-Officers')
                    New-TestConflictRule R2 @('Admin',$Name)
                )
            }
        }
    }
}

Describe 'Policy group references' -Tag Integration,SecurityRegression {
    BeforeEach { $f = New-IdentityTestFixture -CopyScripts }

    Context '<Policy>' -ForEach @(
        @{Policy='role-mappings.json'; Script='Compare-IdentityAccess.ps1'; UnknownId='POL-T02'; RetiredId='POL-T05'}
        @{Policy='privileged-groups.json'; Script='Find-IdentityExceptions.ps1'; UnknownId='POL-T03'; RetiredId='POL-T06'}
        @{Policy='sod-rules.json'; Script='Find-AccessConflicts.ps1'; UnknownId='POL-T04'; RetiredId='POL-T07'}
    ) {
        It 'rejects a late <Kind> reference before standalone output' -ForEach @(
            @{Kind='unknown'; Name='PrivateMarker'}
            @{Kind='retired'; Name=' sg-LEGACY-finance '}
            @{Kind='unknown'; Name='GRP-005'}
            @{Kind='unknown'; Name="Re`u{00AD}ad"}
        ) {
            Set-TestPolicyReference $f $Policy $Name
            $received = [Collections.Generic.List[object]]::new()
            $message = ''
            try { & "$($f.Scripts)/$Script" | ForEach-Object { $received.Add($_) } }
            catch { $message = $_.Exception.Message }
            ($message -like "*$Policy*$Kind*") | Should-BeTrue
            $message.Contains($Name) | Should-BeFalse
            $received.Count | Should-Be 0
        }

        It 'rejects ambiguity even when the second record is retired' {
            $json = (New-TestGroupCatalogJson).Replace('SG-Legacy-Finance',' READ ')
            Write-FixtureData $f group-catalog.json $json
            { & "$($f.Scripts)/$Script" } | Should-Throw 'CAT-009*'
        }

        It '<TestId> RPT-046 rejects <Name> in <Policy> with a matching fingerprint' -ForEach @(
            @{TestId=$UnknownId; Name='UnknownGroup'}
            @{TestId=$RetiredId; Name='SG-Legacy-Finance'}
        ) {
            Set-TestPolicyReference $f $Policy $Name
            Set-TestReportBaseline $f 8 9
            Assert-ReportRejected $f -Stage 'source validation*'
        }

        It 'RPT-049 rejects a blank group in <Policy> without partial output (format <Format>)' -ForEach @(
            @{Format='Json'}, @{Format='Csv'}, @{Format='Both'}
        ) {
            Set-TestPolicyReference $f $Policy ' '
            Set-TestReportBaseline $f 8 9
            Assert-ReportRejected $f -Stage 'source validation*' -Format $Format
        }
    }

    It 'checks both sides of an SoD pair' {
        Set-TestConflictRules $f @((New-TestConflictRule R1 @('SG-Legacy-Finance','Read')))
        { & "$scripts/Find-AccessConflicts.ps1" -Snapshot (Get-TestSnapshot $f) } |
            Should-Throw '*sod-rules.json*retired*'
    }

    It 'validates each detector against its snapshot even without a matching identity' -ForEach @(
        @{Script='Find-AccessConflicts'; Policy='sod-rules.json'}
        @{Script='Find-IdentityExceptions'; Policy='privileged-groups.json'}
    ) {
        Set-TestPolicyReference $f $Policy 'UnknownGroup'
        $snap = Get-TestSnapshot $f
        $snap.Employees = $snap.DirectoryOnly = @()
        { & "$scripts/$Script.ps1" -Snapshot $snap } | Should-Throw "*$Policy*unknown*"
    }

    It 'never falls back to installation data for incomplete captured input' {
        $source = Get-TestSourceText $f
        $source.Remove('group-catalog.json')
        { & "$scripts/Import-IdentityData.ps1" -SourceText $source } | Should-Throw 'CAT-001*'
    }

    It 'POL-T12 accepts padded active names across policies and keeps unrecognised directory evidence' {
        Write-FixtureData $f sod-requirements.json (New-TestSoDRequirementsJson -Scope 8,12 -Prohibited @{'8,12'='High'})
        Set-TestRoleMappings $f @{FinanceOfficer=@(' rEAd ')}
        Set-TestPrivilegedGroups $f @(' aDMin ')
        Set-TestConflictRules $f @((New-TestConflictRule R1 @(' reAD ',' admin ')))
        Set-TestMemberships $f @{EMP001=@('READ','Admin','Unknown','SG-Legacy-Finance')}
        Set-TestReportBaseline $f 8 4
        $r = Invoke-TestReport $f
        $excess = $r.Findings | Where-Object Finding -eq EXCESS_ACCESS
        $excess.AffectedGroups | Should-BeCollection @('Admin','Unknown','SG-Legacy-Finance') -IgnoreOrder
        $excess.Severity | Should-Be Critical
        $r.Summary.FindingsByCategory.SeparationOfDuties | Should-Be 1
    }

    It 'rejects a substituted active status even with a matching catalogue fingerprint' {
        $json = (New-TestGroupCatalogJson).Replace('"Active"','"Retired"')
        Write-FixtureData $f group-catalog.json $json
        Set-TestReportBaseline $f 8 9
        Assert-ReportRejected $f -Stage 'source validation*'
    }

    It 'POL-T08 accepts a group without members and detects the first grant' {
        # Explicitly expand this fixture's business scope for the new pairing.
        Write-FixtureData $f sod-requirements.json (New-TestSoDRequirementsJson -Scope 1,2,3,4,5,6,8 -Prohibited @{'2,6'='High'})
        $directors = 'SG-Finance-Directors'
        Set-TestPrivilegedGroups $f @($directors)
        Set-TestConflictRules $f @((New-TestConflictRule R1 @('SG-Finance-Officers',$directors)))
        Set-TestMemberships $f @{EMP001='SG-Finance-Officers'}
        Set-TestReportBaseline $f 8 1
        (Invoke-TestReport $f).Summary.FindingsByCategory.SeparationOfDuties | Should-Be 0

        Set-TestMemberships $f @{EMP001=@('SG-Finance-Officers',$directors)}
        Set-TestReportBaseline $f 8 2
        $report = Invoke-TestReport $f
        $report.Summary.FindingsByCategory.SeparationOfDuties | Should-Be 1
        ($report.Findings | Where-Object Finding -eq EXCESS_ACCESS).Severity | Should-Be Critical
    }

    It 'RPT-047 loads the captured catalogue once and checks the source again before publishing' {
        $file = Join-Path $f.Scripts 'Import-GroupCatalog.ps1'
        Add-Content -LiteralPath $file -Value @'
if ($PSCmdlet.ParameterSetName -ne 'Text') { throw 'Expected the captured catalogue.' }
Add-Content -LiteralPath "$PSScriptRoot/../imports.txt" -Value 'import'
Add-Content -LiteralPath "$PSScriptRoot/../data/group-catalog.json" -Value ' '
'@
        Assert-ReportRejected $f -Copied -Stage 'snapshot consistency checks'
        @(Get-Content -LiteralPath "$($f.Root)/imports.txt").Count | Should-Be 1
    }

    It 'provides read-only statuses and rejects a missing detector index' {
        $snap = Get-TestSnapshot $f
        $snap.GroupIndex['read'] | Should-Be 'Active'
        { $snap.GroupIndex['read'] = 'Retired' } | Should-Throw
        $snap.GroupIndex = $null
        foreach ($detector in 'Find-AccessConflicts','Find-IdentityExceptions') {
            { & "$scripts/$detector.ps1" -Snapshot $snap } | Should-Throw '*validated group index*'
        }
    }
}
