#Requires -Version 7.4
BeforeAll {
    . "$PSScriptRoot/../../helpers/IdentityTestFixtures.ps1"
    $implementation = Join-Path $PSScriptRoot '../../../scripts/Import-IdentityData.ps1'
}


Describe 'Identity ingestion' -Tag Integration {
    BeforeEach { $f = New-IdentityTestFixture }

    It 'IMP-001 imports all three synthetic sources including quoted commas' {
        $d = & $implementation -SourceText (Get-TestSourceText $f)
        $d.Employees.Count | Should-Be 8
        $d.Employees[0].DisplayName | Should-Be 'Sample, Employee'
        $d.Memberships.Count | Should-Be 9
        $d.RoleMappings['FinanceManager'].Count | Should-Be 2
    }
    It 'IMP-002 refuses a missing employee file through the standalone reader' -Tag Negative {
        $local = New-IdentityTestFixture -CopyScripts
        Remove-Item -LiteralPath "$($local.Data)/employees.csv"
        { & "$($local.Scripts)/Import-IdentityData.ps1" } | Should-Throw '*employees.csv*'
    }
    It 'IMP-003 refuses header-only HR data' -Tag Negative {
        Set-TestEmployees $f @()
        { & $implementation -SourceText (Get-TestSourceText $f) } | Should-Throw '*no records*'
    }
    It '<Id> rejects <Reason>' -Tag Negative -ForEach @(
        @{Id='IMP-004';Reason='duplicate employee IDs';Other='E1'}
        @{Id='IMP-005';Reason='duplicate IDs differing by case and padding';Other=' e1 '}
    ) {
        Set-TestEmployees $f @((New-TestEmployee E1),(New-TestEmployee $Other))
        { & $implementation -SourceText (Get-TestSourceText $f) } | Should-Throw '*duplicate EmployeeId*'
    }
    It 'IMP-006 rejects a missing required column' -Tag Negative {
        Write-FixtureData $f employees.csv "EmployeeId,DisplayName,Department,JobRole`nE1,Test,Lab,Reader"
        { & $implementation -SourceText (Get-TestSourceText $f) } | Should-Throw '*Status*'
    }
    It 'IMP-007 rejects a blank employee ID' -Tag Negative {
        Set-TestEmployees $f @((New-TestEmployee ' '))
        { & $implementation -SourceText (Get-TestSourceText $f) } | Should-Throw '*EmployeeId*'
    }
    It 'IMP-008 rejects invalid role JSON' -Tag Negative {
        Write-FixtureData $f role-mappings.json '{'
        { & $implementation -SourceText (Get-TestSourceText $f) } | Should-Throw '*role-mappings.json*'
    }
    It 'IMP-009 rejects empty role groups by default' -Tag Negative {
        Set-TestRoleMappings $f @{Reader=@()}
        { & $implementation -SourceText (Get-TestSourceText $f) } | Should-Throw '*at least one group*'
    }
    It 'IMP-010 accepts an explicitly empty role with opt-in' {
        Set-TestRoleMappings $f @{Reader=@()}
        $d = & $implementation -SourceText (Get-TestSourceText $f) -AllowEmptyRoleGroups
        $d.RoleMappings['Reader'].Count | Should-Be 0
    }
    It 'IMP-011 preserves single-row arrays' {
        Set-TestEmployees $f @((New-TestEmployee))
        Set-TestMemberships $f @{E1='Read'}
        $d = & $implementation -SourceText (Get-TestSourceText $f)
        ($d.Employees -is [array] -and $d.Memberships -is [array]) | Should-BeTrue
        $d.Employees.Count | Should-Be 1
    }
    It 'IMP-012 preserves an unmapped business role' {
        $d = & $implementation -SourceText (Get-TestSourceText $f)
        $d.Employees[-1].JobRole | Should-Be 'FinanceIntern'
    }
    It 'IMP-013 rejects <Reason>' -Tag Negative -ForEach @(
        @{Reason='empty role map';Json='{}'}
        @{Reason='array root';Json='[{"Reader":["Read"]}]'}
        @{Reason='blank role name';Json='{" ":["A"]}'}
        @{Reason='scalar mapping';Json='{"Reader":"Read"}'}
        @{Reason='blank group';Json='{"Reader":[" "]}'}
        @{Reason='non-string group';Json='{"Reader":[123]}'}
    ) {
        Write-FixtureData $f role-mappings.json $Json
        { & $implementation -SourceText (Get-TestSourceText $f) } | Should-Throw
    }
    It 'IMP-014 rejects header-only memberships' -Tag Negative {
        Set-TestMemberships $f @{}
        { & $implementation -SourceText (Get-TestSourceText $f) } | Should-Throw '*no records*'
    }
    It 'IMP-015 rejects a blank group name' -Tag Negative {
        Set-TestMemberships $f @{E1=' '}
        { & $implementation -SourceText (Get-TestSourceText $f) } | Should-Throw '*GroupName*'
    }
    It 'IMP-016 rejects <Case> before returning data' -Tag Negative -ForEach @(
        @{Case='an extra HR field';File='employees.csv';Csv="EmployeeId,DisplayName,Department,JobRole,Status`nE1,Test,Lab,Reader,Active,Other"}
        @{Case='a short membership row';File='memberships.csv';Csv="EmployeeId,GroupName`nE1"}
        @{Case='an extra trailing field';File='memberships.csv';Csv="EmployeeId,GroupName`nE1,Read,"}
        @{Case='an unexpected header';File='memberships.csv';Csv="EmployeeId,GroupName,Extra`nE1,Read,Admin"}
        @{Case='a duplicate header';File='memberships.csv';Csv="EmployeeId,GroupName,groupname`nE1,Read,Admin"}
        @{Case='an open quote';File='memberships.csv';Csv="EmployeeId,GroupName`nE1,`"Read"}
    ) {
        Write-FixtureData $f $File $Csv
        $source = Get-TestSourceText $f
        { & $implementation -SourceText $source } | Should-Throw "*$File*"
    }
    It 'IMP-017 the standalone reader rejects extra membership fields too' -Tag Negative {
        $copy = New-IdentityTestFixture -CopyScripts
        Write-FixtureData $copy memberships.csv "EmployeeId,GroupName`nE1,Read,Admin"
        { & "$($copy.Scripts)/Import-IdentityData.ps1" } | Should-Throw '*memberships.csv*'
    }
    It 'IMP-018 accepts reordered headers and quoted commas, escaped quotes and embedded newlines' {
        Write-FixtureData $f employees.csv @'
Status,EmployeeId,DisplayName,JobRole,Department
Active,E1,"Last, ""Alias""
First",Reader,Lab
'@
        Write-FixtureData $f memberships.csv @'
GroupName,EmployeeId
"Read, Write",E1
'@
        $source = & $implementation -SourceText (Get-TestSourceText $f)
        $source.Employees.Count | Should-Be 1
        $source.Employees[0].DisplayName | Should-MatchString 'Last, "Alias"\r?\nFirst'
        $source.Memberships[0].EmployeeId | Should-Be 'E1'
        $source.Memberships[0].GroupName | Should-Be 'Read, Write'
    }
}
