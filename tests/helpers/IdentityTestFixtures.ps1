#Requires -Version 7.4
. "$PSScriptRoot/TestGroupCatalog.ps1"
# All writes target a fresh, direct child of the Pester-owned filesystem drive.
function Get-FixtureDataPath {
    param($Fixture, [string]$Name)
    $driveRoot = (Get-PSDrive -Name TestDrive -PSProvider FileSystem -ErrorAction Stop).Root
    $leaf = Split-Path -Leaf $Fixture.Root
    if ($leaf -cnotmatch '\Afixture-[a-f0-9]{32}\z' -or
        $Fixture.Root -cne (Join-Path $driveRoot $leaf) -or
        $Fixture.Data -cne (Join-Path $Fixture.Root 'data') -or
        $Name -cnotin @('employees.csv','memberships.csv','role-mappings.json','sod-rules.json',
                        'privileged-groups.json','report-baseline.json','group-catalog.json','sod-requirements.json')) {
        throw 'Invalid test fixture path.'
    }
    foreach ($directory in $Fixture.Root,$Fixture.Data) {
        if ([IO.File]::GetAttributes($directory) -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Linked fixture directory.'
        }
    }
    Join-Path $Fixture.Data $Name
}

function Write-FixtureData {
    param($Fixture, [string]$Name, [AllowEmptyString()][string]$Text)
    $path = Get-FixtureDataPath $Fixture $Name
    # Replace the directory entry instead of following a link to another file.
    $temp = Join-Path $Fixture.Data ([guid]::NewGuid().ToString('N'))
    $stream = [IO.File]::Open($temp, 'CreateNew', 'Write', 'None')
    try { $stream.Write([Text.Encoding]::UTF8.GetBytes($Text)) }
    finally { $stream.Dispose() }
    [IO.File]::Move($temp, $path, $true)
}

function New-TestEmployee {
    param([string]$Id = 'E1', [string]$Role = 'Reader', [string]$Status = 'Active')
    [pscustomobject]@{
        EmployeeId = $Id; DisplayName = 'Sample, Employee'; Department = 'Lab'
        JobRole = $Role; Status = $Status
    }
}

function Set-TestEmployees {
    param($Fixture, [AllowEmptyCollection()][object[]]$Rows)
    $csv = if ($Rows.Count) { $Rows | ConvertTo-Csv -NoTypeInformation }
           else { 'EmployeeId,DisplayName,Department,JobRole,Status' }
    Write-FixtureData $Fixture 'employees.csv' ($csv -join [Environment]::NewLine)
}

function Set-TestMemberships {
    param($Fixture, [hashtable]$Groups)
    $rows = foreach ($id in $Groups.Keys) {
        foreach ($group in $Groups[$id]) { [pscustomobject]@{EmployeeId=$id; GroupName=$group} }
    }
    $csv = if ($rows) { $rows | ConvertTo-Csv -NoTypeInformation } else { 'EmployeeId,GroupName' }
    Write-FixtureData $Fixture 'memberships.csv' ($csv -join [Environment]::NewLine)
}

function Set-TestRoleMappings {
    param($Fixture, [hashtable]$Mappings)
    Write-FixtureData $Fixture 'role-mappings.json' (ConvertTo-Json -InputObject $Mappings -Depth 6)
}

function New-TestConflictRule {
    param([string]$Id, [string[]]$Pair, [string]$Severity = 'High')
    [ordered]@{RuleId=$Id; Name="Lab $Id"; Description='Synthetic duties'; Severity=$Severity; ConflictingGroups=$Pair}
}

function Set-TestConflictRules {
    param($Fixture, [object[]]$Rules)
    Write-FixtureData $Fixture 'sod-rules.json' (ConvertTo-Json -InputObject $Rules -Depth 6)
}

function Set-TestPrivilegedGroups {
    param($Fixture, [string[]]$Groups)
    Write-FixtureData $Fixture 'privileged-groups.json' (ConvertTo-Json -InputObject $Groups)
}

function Set-TestReportBaseline {
    # Counts are explicit so an import defect cannot silently bless its own output.
    param($Fixture, [int]$EmployeeCount, [int]$MembershipCount)
    $hashes = @{}
    foreach ($file in 'role-mappings.json','privileged-groups.json','sod-rules.json','group-catalog.json','sod-requirements.json') {
        $hashes[$file] = (Get-FileHash -LiteralPath (Get-FixtureDataPath $Fixture $file) -Algorithm SHA256).Hash
    }
    $expected = @{ EmployeeCount=$EmployeeCount; MembershipCount=$MembershipCount; PolicySha256=$hashes }
    Write-FixtureData $Fixture 'report-baseline.json' (ConvertTo-Json -InputObject $expected -Depth 4)
}

function New-IdentityTestFixture {
    param([switch]$CopyScripts)
    $driveRoot = (Get-PSDrive -Name TestDrive -PSProvider FileSystem -ErrorAction Stop).Root
    $root = Join-Path $driveRoot ('fixture-' + [guid]::NewGuid().ToString('N'))
    $fixture = [pscustomobject]@{
        Root=$root; Data=Join-Path $root 'data'; Reports=Join-Path $root 'reports'; Scripts=Join-Path $root 'scripts'
    }
    $null = New-Item -ItemType Directory -Path $root,$fixture.Data,$fixture.Reports,$fixture.Scripts -ErrorAction Stop
    if ($CopyScripts) {
        foreach ($name in 'GroupPolicy','SoDRequirements','Test-SoDPolicyCompleteness','Import-GroupCatalog','Import-IdentityData','Compare-IdentityAccess','Find-IdentityExceptions',
                 'Find-AccessConflicts','New-IdentitySecurityReport','Export-IdentityReport') {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot "../../scripts/$name.ps1") -Destination $fixture.Scripts -ErrorAction Stop
        }
    }
    # Hand-built reproduction of the lab conditions, independent of repository data.
    Write-FixtureData $fixture group-catalog.json (New-TestGroupCatalogJson)
    Set-TestEmployees $fixture @(
        New-TestEmployee EMP001 FinanceOfficer
        New-TestEmployee EMP002 ProcurementOfficer
        New-TestEmployee EMP003 FinanceManager
        New-TestEmployee EMP004 ITAdmin Terminated
        New-TestEmployee EMP005 Auditor
        New-TestEmployee EMP006 FinanceOfficer
        New-TestEmployee EMP007 ProcurementOfficer
        New-TestEmployee EMP008 FinanceIntern
    )
    $finance = 'SG-Finance-Officers'
    $procurement = 'SG-Procurement-Officers'
    $admin = 'SG-IT-Admins'
    $manager = 'SG-Finance-Managers'
    $audit = 'SG-Auditors'
    Set-TestMemberships $fixture @{
        EMP001=@($finance,$procurement); EMP002=$procurement; EMP003=$manager; EMP004=$admin
        EMP005=$audit; EMP006=@($finance,$admin); EMP009=$finance
    }
    Set-TestRoleMappings $fixture @{
        ProcurementOfficer=@($procurement); FinanceOfficer=@($finance); FinanceManager=@($manager,$finance)
        Auditor=@($audit); ITAdmin=@($admin); Reader=@('Read')
    }
    Set-TestPrivilegedGroups $fixture @($admin)
    Set-TestConflictRules $fixture @(
        New-TestConflictRule SOD-001 @($procurement,$finance)
        New-TestConflictRule SOD-002 @($finance,$admin) Critical
        New-TestConflictRule SOD-003 @($audit,$admin) Critical
        New-TestConflictRule SOD-004 @($procurement,$manager) Critical
        New-TestConflictRule SOD-005 @($audit,$finance)
        New-TestConflictRule SOD-006 @($manager,$admin) Critical
        New-TestConflictRule SOD-007 @($manager,$audit) Critical
        New-TestConflictRule SOD-008 @($procurement,$audit)
        New-TestConflictRule SOD-009 @($procurement,$admin) Critical
    )
    Write-FixtureData $fixture sod-requirements.json (New-TestSoDRequirementsJson)
    Set-TestReportBaseline $fixture 8 9
    $fixture
}

function Get-TestSourceText {
    param($Fixture)
    $source = @{}
    foreach ($file in 'employees.csv','memberships.csv','role-mappings.json','privileged-groups.json','sod-rules.json','group-catalog.json','sod-requirements.json') {
        $source[$file] = [IO.File]::ReadAllText((Get-FixtureDataPath $Fixture $file))
    }
    $source
}

function Get-TestSnapshot {
    param($Fixture)
    $source = Get-TestSourceText $Fixture
    $other = $null
    $index = $null
    $employees = @(& "$PSScriptRoot/../../scripts/Compare-IdentityAccess.ps1" -SourceText $source -DirectoryOnly ([ref]$other) -GroupIndex ([ref]$index))
    [pscustomobject]@{
        Employees=$employees; DirectoryOnly=$other
        GroupIndex=$index
        PrivilegedPolicy=$source['privileged-groups.json']; ConflictPolicy=$source['sod-rules.json']
    }
}

function Invoke-TestReport {
    param($Fixture, [string]$Format='None')
    $null = Get-FixtureDataPath $Fixture 'report-baseline.json'
    & "$PSScriptRoot/../../scripts/New-IdentitySecurityReport.ps1" -ProjectRoot $Fixture.Root -ExportFormat $Format
}

function Assert-ReportRejected {
    param(
        $Fixture, [switch]$Copied, [string]$Stage='*',
        [ValidateSet('Json','Csv','Both')][string]$Format='Both'
    )
    $null = Get-FixtureDataPath $Fixture 'report-baseline.json'
    if ($Fixture.Scripts -cne (Join-Path $Fixture.Root 'scripts') -or
        $Fixture.Reports -cne (Join-Path $Fixture.Root 'reports')) { throw 'Invalid fixture.' }
    $received = [Collections.Generic.List[object]]::new()
    $message = $null
    try {
        if ($Copied) {
            & "$($Fixture.Scripts)/New-IdentitySecurityReport.ps1" -ExportFormat $Format |
                ForEach-Object { $received.Add($_) }
        }
        else {
            Invoke-TestReport $Fixture $Format | ForEach-Object { $received.Add($_) }
        }
    }
    catch { $message = $_.Exception.Message }
    # A missing command or fixture setup error is not evidence of a safe rejection.
    $published = @(Get-ChildItem -LiteralPath $Fixture.Reports -Force)
    $published.Count | Should-Be 0 -Because 'invalid evidence must not publish a report'
    $received.Count | Should-Be 0
    ($message -like "Security report stopped during $Stage. No successful report was returned.") |
        Should-BeTrue -Because 'only a controlled failure at the expected stage counts as a rejection'
}
