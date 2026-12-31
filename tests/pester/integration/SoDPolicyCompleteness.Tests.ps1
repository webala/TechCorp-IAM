#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
    $validator = Join-Path $PSScriptRoot '../../../scripts/Test-SoDPolicyCompleteness.ps1'

    function Save-Requirements($Fixture, $Requirements) {
        Write-FixtureData $Fixture sod-requirements.json (ConvertTo-Json $Requirements -Depth 6)
    }
}

Describe 'Published lab policy' -Tag Integration,SecurityRegression {
    It 'matches all ten business decisions and produces no singleton hits' {
        # Read only the versioned policy files. Never read directory or HR exports.
        $scripts = Join-Path $PSScriptRoot '../../../scripts'
        . "$scripts/GroupPolicy.ps1"
        $summary = & $validator
        $summary.IsComplete | Should-BeTrue
        $summary.ScopeCount | Should-Be 5
        $summary.PairCount | Should-Be 10
        $summary.RuleCount | Should-Be 9
        $catalogue = $null
        $index = Get-PolicyGroupIndex -Catalogue ([ref]$catalogue)
        $names = foreach ($i in 1..5) { $catalogue.ById["GRP-00$i"].DisplayName }
        $subjects = @(
            for ($i=0; $i -lt $names.Count; $i++) {
                [pscustomobject]@{ EmployeeId="Single-$i"; ActualGroups=@($names[$i]) }
                for ($j=$i+1; $j -lt $names.Count; $j++) {
                    [pscustomobject]@{ EmployeeId="$($i+1),$($j+1)"; ActualGroups=$names[$i,$j] }
                }
            }
        )
        $snapshot = [pscustomobject]@{
            Employees=$subjects; DirectoryOnly=@(); GroupIndex=$index
            ConflictPolicy=Read-StandalonePolicy 'sod-rules.json'
        }
        $hits = @(& "$scripts/Find-AccessConflicts.ps1" -Snapshot $snapshot)
        # The synthetic subject ID encodes the two GRP numbers. No rule for 2,3.
        @($hits | ForEach-Object { "$($_.EmployeeId) $($_.RuleId) $($_.Severity)" }) |
            Should-BeCollection @(
                '1,2 SOD-001 High','1,3 SOD-004 Critical','1,4 SOD-008 High','1,5 SOD-009 Critical'
                '2,4 SOD-005 High','2,5 SOD-002 Critical','3,4 SOD-007 Critical','3,5 SOD-006 Critical'
                '4,5 SOD-003 Critical'
            ) -IgnoreOrder
    }
}

Describe 'Independent business requirements' -Tag Integration,SecurityRegression {
    BeforeEach {
        $f = New-IdentityTestFixture
        $source = Get-TestSourceText $f
        $json = $source['sod-requirements.json']
        $req = $json | ConvertFrom-Json -AsHashtable
        $rules = @($source['sod-rules.json'] | ConvertFrom-Json -AsHashtable)
    }

    It 'REQ-T01 COV-T01 accepts a complete policy including the synthetic Reader role' {
        $result = & $validator -ProjectRoot $f.Root
        $result.IsComplete | Should-BeTrue
        $result.ScopeCount | Should-Be 6
        $result.PairCount | Should-Be 15
        $result.DecisionCount | Should-Be 15
        $result.RequiredRuleCount | Should-Be 9
        $result.RuleCount | Should-Be 9
        $result.Findings.Count | Should-Be 0
    }

    It 'REQ-T02 fails without the requirements file' {
        Remove-Item -LiteralPath (Get-FixtureDataPath $f sod-requirements.json) -ErrorAction Stop
        { & $validator -ProjectRoot $f.Root } | Should-Throw '*sod-requirements.json*'
    }

    It '<Id> rejects <Fault>' -Tag Negative -ForEach @(
        @{Id='REQ-T03'; Fault='schema version'; ExpectedError='*version*'}
        @{Id='REQ-T04'; Fault='duplicate ID'; ExpectedError='*duplicate decision ID*'}
        @{Id='REQ-T05'; Fault='duplicate pair'; ExpectedError='*duplicate pair*'}
        @{Id='REQ-T06'; Fault='reversed duplicate'; ExpectedError='*duplicate pair*'}
        @{Id='REQ-T07'; Fault='unknown ID'; ExpectedError='*unknown*'}
        @{Id='REQ-T08'; Fault='retired ID'; ExpectedError='*retired*'}
        @{Id='REQ-T09'; Fault='unsupported decision'; ExpectedError='*unsupported decision*'}
        @{Id='REQ-T10'; Fault='missing rationale'; ExpectedError='*BusinessRationale*'}
        @{Id='REQ-T11'; Fault='missing owner'; ExpectedError='*DecisionOwner*'}
        @{Id='REQ-T12'; Fault='missing severity'; ExpectedError='*severity*'}
        @{Id='REQ-T13'; Fault='permitted severity'; ExpectedError='*severity*'}
        @{Id='REQ-T14'; Fault='extra field'; ExpectedError='*unsupported property*'}
        @{Id='REQ-T14'; Fault='extra root field'; ExpectedError='*unsupported property*'}
        @{Id='REQ-T16'; Fault='omitted operational role'; ExpectedError='*role*scope*'}
        @{Id='Scope'; Fault='repeated scope ID'; ExpectedError='*duplicate scope*'}
        @{Id='Scope'; Fault='outside scope'; ExpectedError='*outside*scope*'}
        @{Id='Scope'; Fault='self pair'; ExpectedError='*distinct*'}
        @{Id='Schema'; Fault='invalid level'; ExpectedError='*severity*'}
        @{Id='Schema'; Fault='blank owner'; ExpectedError='*DecisionOwner*'}
        @{Id='Schema'; Fault='non-string ID'; ExpectedError='*GroupAId*'}
    ) {
        $a,$b = $req.Decisions[0,1]
        switch ($Fault) {
            'schema version' { $req.SchemaVersion = '2.0' }
            'duplicate ID' { $b.DecisionId = ' d1 ' }
            'duplicate pair' { $b.GroupBId = $a.GroupBId }
            'reversed duplicate' { $b.GroupAId = ' grp-002 '; $b.GroupBId = $a.GroupAId }
            'unknown ID' { $a.GroupAId = 'GRP-999' }
            'retired ID' { $req.ScopeGroupIds += 'GRP-007' }
            'unsupported decision' { $a.Decision = 'Ignore' }
            'missing rationale' { $a.Remove('BusinessRationale') }
            'missing owner' { $a.Remove('DecisionOwner') }
            'missing severity' { $a.Remove('Severity') }
            'permitted severity' { $a.Decision = 'Permitted' }
            'extra field' { $a.Enabled = $false }
            'extra root field' { $req.Skip = $true }
            'omitted operational role' {
                # Remove all decisions for the unassigned Reader role as well.
                $req.ScopeGroupIds = $req.ScopeGroupIds[0..4]
                $req.Decisions = @($req.Decisions | Where-Object GroupBId -ne 'GRP-008')
            }
            'repeated scope ID' { $req.ScopeGroupIds += ' grp-001 ' }
            'outside scope' { $a.GroupAId = 'GRP-006' }
            'self pair' { $a.GroupBId = 'grp-001' }
            'invalid level' { $a.Severity = 'Urgent' }
            'blank owner' { $a.DecisionOwner = '  ' }
            'non-string ID' { $a.GroupAId = 1 }
        }
        Save-Requirements $f $req
        { & $validator -ProjectRoot $f.Root } | Should-Throw $ExpectedError
    }

    It 'REQ-T15 rejects duplicate decoded <Key> keys' -ForEach @(
        @{Key='SchemaVersion'; Escaped='Schema\u0056ersion'}
        @{Key='DecisionOwner'; Escaped='Decision\u004fwner'}
    ) {
        $bad = $json.Replace('"' + $Key + '":', '"' + $Escaped + '":"X","' + $Key + '":')
        Write-FixtureData $f sod-requirements.json $bad
        { & $validator -ProjectRoot $f.Root } | Should-Throw '*duplicate property*'
    }

    It '<Id> reports <Fault> without relying on membership' -ForEach @(
        @{Id='COV-T02'; Fault='missing prohibition'; Code='MISSING_REQUIRED_RULE'}
        @{Id='COV-T03'; Fault='permitted pair'; Code='UNAPPROVED_RULE'}
        @{Id='COV-T04'; Fault='downgrade'; Code='SEVERITY_MISMATCH'}
        @{Id='COV-T05'; Fault='upgrade'; Code='SEVERITY_MISMATCH'}
        @{Id='COV-T06'; Fault='missing decision'; Code='MISSING_POLICY_DECISION'}
        @{Id='COV-T07'; Fault='pending decision'; Code='PENDING_POLICY_DECISION'}
        @{Id='COV-T11'; Fault='outside scope'; Code='OUT_OF_SCOPE_RULE'}
    ) {
        switch ($Fault) {
            'missing prohibition' { $rules = $rules[1..8] }
            'permitted pair' { $rules += New-TestConflictRule Extra @('SG-Finance-Officers','SG-Finance-Managers') }
            'downgrade' { $rules[0].Severity = 'Medium' }
            'upgrade' { $rules[0].Severity = 'Critical' }
            'missing decision' { $req.Decisions = $req.Decisions[1..14] }
            'pending decision' {
                $req.Decisions[0].Decision = 'PendingReview'
                $req.Decisions[0].Remove('Severity')
            }
            'outside scope' { $rules += New-TestConflictRule Outside @('Read','SG-Finance-Directors') }
        }
        Save-Requirements $f $req
        Set-TestConflictRules $f $rules
        $result = & $validator -ProjectRoot $f.Root
        $result.IsComplete | Should-BeFalse
        $result.Findings.Count | Should-Be 1
        $result.Findings[0].Finding | Should-Be $Code
        if ($Code -eq 'SEVERITY_MISMATCH') {
            $result.Findings[0].RequiredSeverity | Should-Be High
            $result.Findings[0].ImplementedSeverity | Should-Be $rules[0].Severity
        }
    }

    It '<Id> accepts <Change>' -ForEach @(
        @{Id='COV-T08'; Change='reversed pair'}
        @{Id='COV-T09'; Change='reordered rules'}
        @{Id='COV-T10'; Change='zero assignments'}
    ) {
        switch ($Change) {
            'reversed pair' { [array]::Reverse($rules[0].ConflictingGroups) }
            'reordered rules' { [array]::Reverse($rules) }
            'zero assignments' { Set-TestMemberships $f @{} }
        }
        Set-TestConflictRules $f $rules
        $result = & $validator -ProjectRoot $f.Root
        $result.IsComplete | Should-BeTrue
        $result.PairCount | Should-Be 15
        $result.RequiredRuleCount | Should-Be 9
    }

    It 'COV-T12 returns every discrepancy with its own pair and rule evidence' {
        $rules = $rules[2..8]
        $rules[0].Severity = 'Low'
        $rules += New-TestConflictRule Extra @('SG-Finance-Officers','SG-Finance-Managers')
        Set-TestConflictRules $f $rules
        $result = & $validator -ProjectRoot $f.Root
        $result.IsComplete | Should-BeFalse
        $result.Findings.Finding | Should-BeCollection @(
            'MISSING_REQUIRED_RULE','MISSING_REQUIRED_RULE','SEVERITY_MISMATCH','UNAPPROVED_RULE'
        ) -IgnoreOrder
        $missing = @($result.Findings | Where-Object Finding -eq MISSING_REQUIRED_RULE)
        $missing.DecisionId | Should-BeCollection @('D1','D8') -IgnoreOrder
        ($result.Findings | Where-Object Finding -eq UNAPPROVED_RULE).RuleId | Should-Be Extra
    }
}
