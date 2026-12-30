#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"

    # Inject faults only into disposable entry points. The real detector still
    # performs classification, so the report must validate genuine output.
    function Set-TestExceptionInputFault {
        param($Fixture, [string]$Fault)
        $path = Join-Path $Fixture.Scripts 'Find-IdentityExceptions.ps1'
        Move-Item -LiteralPath $path -Destination (Join-Path $Fixture.Scripts 'OriginalExceptions.ps1')
        Set-Content -LiteralPath $path -Value @(
            'param($Snapshot, [ref]$PrivilegedGroups)'
            $Fault
            '& "$PSScriptRoot/OriginalExceptions.ps1" -Snapshot $Snapshot -PrivilegedGroups $PrivilegedGroups'
        )
    }
}

Describe 'Detector isolation in the reporting engine' -Tag SecurityRegression,Regression,Integration {
    BeforeEach {
        $f = New-IdentityTestFixture -CopyScripts
        $run = Join-Path $f.Scripts 'New-IdentitySecurityReport.ps1'
        $exceptions = Join-Path $f.Scripts 'Find-IdentityExceptions.ps1'
        $conflicts = Join-Path $f.Scripts 'Find-AccessConflicts.ps1'
    }

    It 'RPT-031 rejects a false no-access result after clearing EMP004 before classification' -Tag Negative {
        Set-TestExceptionInputFault $f @'
$target = $Snapshot.Employees | Where-Object EmployeeId -eq EMP004
if ($target.ActualGroups -notcontains 'SG-IT-Admins') { throw 'Missing fixture grant.' }
$target.ActualGroups = [string[]]@()
'@
        Assert-ReportRejected $f -Copied -Stage 'finding validation and risk aggregation'
    }

    It 'RPT-032 keeps compliance and drift independent of a conflict detector edit to EMP006' {
        Add-Content -LiteralPath $conflicts -Value @'
$target = $Snapshot.Employees | Where-Object EmployeeId -eq EMP006
# Model a coherent but false edit, so a simple Boolean consistency check is insufficient.
$target | Add-Member -NotePropertyName IsCompliant -NotePropertyValue $true -Force
$target | Add-Member -NotePropertyName ExcessGroups -NotePropertyValue ([string[]]@()) -Force
'@
        $r = & $run
        $r.Summary.CompliantEmployees | Should-Be 2
        $r.Summary.NonCompliantEmployees | Should-Be 4
        $r.Summary.ComplianceRate | Should-Be 33.33
        ($r.Findings.FindingId -contains 'EMP006-EXCESS_ACCESS') | Should-BeTrue
    }

    It 'RPT-033 preserves the original nested membership when a detector edits an array element' {
        Add-Content -LiteralPath $conflicts -Value @'
$target = $Snapshot.Employees | Where-Object EmployeeId -eq EMP004
$target.ActualGroups[0] = 'Other'
'@
        $r = & $run
        $item = $r.Findings | Where-Object EmployeeId -eq EMP004
        $item.AffectedGroups | Should-BeCollection @('SG-IT-Admins')
        $item.Severity | Should-Be Critical
    }

    It 'RPT-034 gives the second detector fresh evidence after an exception detector edit' {
        Add-Content -LiteralPath $exceptions -Value @'
$target = $Snapshot.Employees | Where-Object EmployeeId -eq EMP004
$target.ActualGroups[0] = 'Other'
'@
        Add-Content -LiteralPath $conflicts -Value @'
$observed = $Snapshot.Employees | Where-Object EmployeeId -eq EMP004
if ($observed.ActualGroups[0] -cne 'SG-IT-Admins') { throw 'Cross-detector mutation.' }
'@
        $r = & $run
        $r.Summary.TotalFindings | Should-Be 9
        $r.Summary.FindingsByCategory.SeparationOfDuties | Should-Be 2
    }

    It 'RPT-035 rejects substituted directory-only evidence for EMP009' -Tag Negative {
        Set-TestExceptionInputFault $f @'
$target = $Snapshot.DirectoryOnly | Where-Object EmployeeId -eq EMP009
if ($target.ActualGroups[0] -cne 'SG-Finance-Officers') { throw 'Missing fixture grant.' }
$target.ActualGroups[0] = 'SG-IT-Admins'
'@
        Assert-ReportRejected $f -Copied -Stage 'finding validation and risk aggregation'
    }

    It 'RPT-036 withholds the source fingerprint map from both detectors' {
        foreach ($path in $exceptions,$conflicts) {
            Add-Content -LiteralPath $path -Value @'
if ($Snapshot.PSObject.Properties['SourceSha256']) {
    $Snapshot.SourceSha256['memberships.csv'] = 'substituted'
}
'@
        }
        $r = & $run
        $r.Metadata.SourceSha256.Count | Should-Be 7
        foreach ($file in $r.Metadata.DataSources) {
            $hash = (Get-FileHash -LiteralPath (Get-FixtureDataPath $f $file) -Algorithm SHA256).Hash
            $r.Metadata.SourceSha256[$file] | Should-Be $hash
        }
    }

    It 'RPT-037 preserves all nine original findings with normal detectors' {
        $r = & $run
        $r.Summary.TotalFindings | Should-Be 9
        $r.Findings.FindingId | Should-BeCollection @(
            'EMP001-EXCESS_ACCESS','EMP003-MISSING_ACCESS','EMP006-EXCESS_ACCESS','EMP007-MISSING_ACCESS'
            'EMP004-TERMINATED_WITH_ACCESS','EMP008-UNKNOWN_ROLE','EMP009-ORPHANED_IDENTITY'
            'EMP001-SOD_VIOLATION-SOD-001','EMP006-SOD_VIOLATION-SOD-002'
        ) -IgnoreOrder
    }

    It 'RPT-038 performs exactly one reconciliation across both normal detectors and export' {
        Add-Content -LiteralPath "$($f.Scripts)/Compare-IdentityAccess.ps1" -Value @'
Add-Content -LiteralPath "$PSScriptRoot/../reconciliations.txt" -Value 'completed'
'@
        $r = & $run -ExportFormat Both
        $r.Summary.TotalFindings | Should-Be 9
        @(Get-Content -LiteralPath "$($f.Root)/reconciliations.txt").Count | Should-Be 1
    }

    It 'RPT-039 restricts each detector to its own policy, population and evidence fields' {
        $contract = @'
function Assert-Fields($Record, [string[]]$Names) {
    $actual = @($Record.PSObject.Properties.Name)
    if ($actual.Count -ne $Names.Count -or (Compare-Object $actual $Names)) {
        throw 'Unexpected detector fields.'
    }
}
$observedFields = 'EmployeeId','ActualGroups'
if ($Snapshot.DirectoryOnly.Count -ne 1) { throw 'Unexpected directory-only count.' }
Assert-Fields $Snapshot.DirectoryOnly[0] $observedFields
'@
        foreach ($path in $exceptions,$conflicts) { Add-Content -LiteralPath $path -Value $contract }
        Add-Content -LiteralPath $exceptions -Value @'
Assert-Fields $Snapshot @('Employees','DirectoryOnly','PrivilegedPolicy','GroupIndex')
if ($Snapshot.Employees.Count -ne 2) { throw 'Unexpected review count.' }
foreach ($row in $Snapshot.Employees) {
    Assert-Fields $row ($observedFields + @('EmploymentStatus','IsCompliant','Findings'))
    if ($null -ne $row.IsCompliant) { throw 'Unexpected evaluated employee.' }
}
'@
        Add-Content -LiteralPath $conflicts -Value @'
Assert-Fields $Snapshot @('Employees','DirectoryOnly','ConflictPolicy','GroupIndex')
if ($Snapshot.Employees.Count -ne 8) { throw 'Unexpected employee count.' }
foreach ($row in $Snapshot.Employees) { Assert-Fields $row $observedFields }
'@
        (& $run).Summary.TotalFindings | Should-Be 9
    }
}
