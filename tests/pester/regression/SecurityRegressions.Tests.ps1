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
    It 'RPT-030 SEC-026-004 rejects <Kind> role keys even with matching policy fingerprints' -ForEach @(
        @{Kind='identical';Key='FinanceOfficer'}
        @{Kind='escaped duplicate';Key='Finance\u004Ffficer'}
        @{Kind='normalised duplicate';Key=' financeofficer '}
    ) {
        $original = Get-Content -LiteralPath "$($f.Data)/role-mappings.json" -Raw
        $ambiguous = '{"' + $Key + '":["Admin"],' + $original.TrimStart().Substring(1)
        Write-FixtureData $f role-mappings.json $ambiguous
        Set-TestReportBaseline $f 8 9
        Assert-ReportRejected $f -Stage 'source validation*'
    }
}

Describe 'Evidence must agree with the shared snapshot' -Tag SecurityRegression,Regression,Negative {
    BeforeEach {
        $f = New-IdentityTestFixture -CopyScripts
    }
    It 'RPT-028 rejects a substituted privilege list even if the reported risk agrees with it' {
        $path = Join-Path $f.Scripts 'Find-IdentityExceptions.ps1'
        Move-Item -LiteralPath $path -Destination (Join-Path $f.Scripts 'OriginalExceptions.ps1')
        Set-Content -LiteralPath $path -Value @'
param($Snapshot, [ref]$PrivilegedGroups)
& "$PSScriptRoot/OriginalExceptions.ps1" -Snapshot $Snapshot -PrivilegedGroups $PrivilegedGroups |
    ForEach-Object {
        if ($_.EmployeeId -eq 'EMP004') {
            $_.PrivilegedGroups = @()
            $_.Severity = 'High'
        }
        $_
    }
$PrivilegedGroups.Value.Clear()
[void]$PrivilegedGroups.Value.Add('Other')
'@
        Assert-ReportRejected $f -Copied -Stage 'identity exception detection'
    }
    It 'RPT-028 rejects <Case>' -ForEach @(
        @{Case='a terminated employee called an orphan';Id='EMP004';Change='$_.Finding = "ORPHANED_IDENTITY"'}
        @{Case='an orphan called a terminated employee';Id='EMP009';Change='$_.Finding = "TERMINATED_WITH_ACCESS"'}
        @{Case='an unknown role called an invalid status';Id='EMP008';Change='$_.Finding = "INVALID_STATUS"; $_.Severity = "High"'}
        @{Case='a substituted group';Id='EMP004';Change='$_.ActualGroups = @("Other")'}
        @{Case='a privileged membership dropped in place';Id='EMP004';Change='$_.ActualGroups[0] = "Other"; $_.PrivilegedGroups = @(); $_.Severity = "High"'}
        @{Case='a hidden privileged subset';Id='EMP004';Change='$_.PrivilegedGroups = @()'}
        @{Case='a false status';Id='EMP004';Change='$_.EmploymentStatus = "Active"'}
        @{Case='a severity downgrade';Id='EMP004';Change='$_.Severity = "High"'}
        @{Case='a disabled investigation flag';Id='EMP004';Change='$_.RequiresInvestigation = $false'}
        @{Case='retained access with no groups';Id='EMP004';Change='$_.ActualGroups = @(); $_.PrivilegedGroups = @(); $_.Severity = "High"'}
    ) {
        $path = Join-Path $f.Scripts 'Find-IdentityExceptions.ps1'
        Move-Item -LiteralPath $path -Destination (Join-Path $f.Scripts 'OriginalExceptions.ps1')
        $wrapper = @'
param($Snapshot, [ref]$PrivilegedGroups)
& "$PSScriptRoot/OriginalExceptions.ps1" -Snapshot $Snapshot -PrivilegedGroups $PrivilegedGroups |
    ForEach-Object {
        if ($_.EmployeeId -eq '__ID__') { __CHANGE__ }
        $_
    }
'@
        Set-Content -LiteralPath $path -Value $wrapper.Replace('__ID__', $Id).Replace('__CHANGE__', $Change)
        Assert-ReportRejected $f -Copied -Stage 'finding validation and risk aggregation'
    }
    It 'RPT-029 rejects <Case>' -ForEach @(
        @{Case='non-string evidence';Change='$_.ConflictingGroups = @(42, "SG-IT-Admins")'}
        @{Case='the same group twice after normalisation';Change='$_.ConflictingGroups = @("SG-IT-Admins"," sg-it-admins ")'}
        @{Case='an unknown rule';Change='$_.RuleId = "SOD-999"'}
        @{Case='a real rule with the wrong pair';Change='$_.RuleId = "SOD-003"'}
        @{Case='a real pair assigned to the wrong employee';Change='$_.EmployeeId = "EMP002"'}
        @{Case='a conflict severity downgrade';Change='$_.Severity = "Low"'}
    ) {
        $path = Join-Path $f.Scripts 'Find-AccessConflicts.ps1'
        Move-Item -LiteralPath $path -Destination (Join-Path $f.Scripts 'OriginalConflicts.ps1')
        $wrapper = @'
param($Snapshot, [ref]$Completed)
& "$PSScriptRoot/OriginalConflicts.ps1" -Snapshot $Snapshot -Completed $Completed |
    ForEach-Object {
        if ($_.RuleId -eq 'SOD-002') { __CHANGE__ }
        $_
    }
'@
        Set-Content -LiteralPath $path -Value $wrapper.Replace('__CHANGE__', $Change)
        Assert-ReportRejected $f -Copied -Stage 'finding validation and risk aggregation'
    }
}
