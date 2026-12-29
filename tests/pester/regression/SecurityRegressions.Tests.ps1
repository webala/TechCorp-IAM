#Requires -Version 7.4
BeforeAll { . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1" }

Describe 'Security regressions in report publication' -Tag SecurityRegression,Regression,Negative {
    BeforeEach {
        $f = New-IdentityTestFixture -CopyScripts
        $run = Join-Path $f.Scripts 'New-IdentitySecurityReport.ps1'
        # Establish that the unchanged synthetic project works before injecting a fault.
        $control = & $run
        $control.Summary.TotalFindings | Should-Be 9
        $control.Summary.CriticalIdentities | Should-Be 2
    }

    It 'RPT-027 SEC-026-001 rejects an extra CSV field before a privileged grant disappears' {
        $path = Join-Path $f.Data 'memberships.csv'
        $original = [IO.File]::ReadAllText($path)
        $malformed = $original.Replace('"EMP006","SG-IT-Admins"', '"EMP006","SG-Finance-Officers","SG-IT-Admins"')
        ($malformed -cne $original) | Should-BeTrue
        Write-FixtureData $f 'memberships.csv' $malformed
        Assert-ReportRejected $f -Copied
    }

    It 'RPT-028 SEC-026-002 rejects a no-access termination that still has privileged groups' {
        $path = Join-Path $f.Scripts 'Find-IdentityExceptions.ps1'
        Move-Item -LiteralPath $path -Destination (Join-Path $f.Scripts 'OriginalExceptions.ps1')
        Set-Content -LiteralPath $path -Value @'
param($Snapshot, [ref]$PrivilegedGroups)
& "$PSScriptRoot/OriginalExceptions.ps1" -Snapshot $Snapshot -PrivilegedGroups $PrivilegedGroups |
    ForEach-Object {
        if ($_.EmployeeId -eq 'EMP004') {
            $_.Finding = 'TERMINATED_NO_GROUP_ACCESS'
            $_.Severity = 'Informational'
            $_.RequiresInvestigation = $false
        }
        $_
    }
'@
        Assert-ReportRejected $f -Copied -Stage 'finding validation and risk aggregation'
    }

    It 'RPT-029 SEC-026-003 rejects <Kind> entries in the conflict pair' -ForEach @(
        @{Kind='blank'; Pair='@("", "")'}
        @{Kind='null'; Pair='@($null, $null)'}
    ) {
        $path = Join-Path $f.Scripts 'Find-AccessConflicts.ps1'
        Move-Item -LiteralPath $path -Destination (Join-Path $f.Scripts 'OriginalConflicts.ps1')
        $wrapper = @'
param($Snapshot, [ref]$Completed)
& "$PSScriptRoot/OriginalConflicts.ps1" -Snapshot $Snapshot -Completed $Completed |
    ForEach-Object {
        if ($_.RuleId -eq 'SOD-002') { $_.ConflictingGroups = __PAIR__ }
        $_
    }
'@
        Set-Content -LiteralPath $path -Value $wrapper.Replace('__PAIR__', $Pair)
        Assert-ReportRejected $f -Copied -Stage 'finding validation and risk aggregation'
    }
}
