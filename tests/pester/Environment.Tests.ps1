#Requires -Version 7.4

Describe 'TechCorp IAM testing environment' -Tag Unit {

    Context 'PowerShell runtime' {

        It 'Supports PowerShell 7.4 or later' {
            $PSVersionTable.PSVersion |
                Should-BeGreaterThanOrEqual ([version]'7.4')
        }
    }

    Context 'Testing dependencies' {

        It 'Uses the approved Pester version' {
            (Get-Module Pester).Version.ToString() |
                Should-Be '6.3.0'
        }
    }
}

Describe 'Test fixture boundaries' -Tag Unit {
    BeforeAll { . "$PSScriptRoot/../helpers/IdentityTestFixtures.ps1" }

    It 'ENV-001 creates fresh projects with independent state under TestDrive' {
        $one = New-IdentityTestFixture
        $two = New-IdentityTestFixture
        $one.Root | Should-NotBe $two.Root
        (Split-Path -Parent $one.Root) | Should-Be (Get-PSDrive TestDrive).Root
        Set-TestEmployees $one @()
        @(Import-Csv -LiteralPath "$($two.Data)/employees.csv").Count | Should-Be 8
    }

    It 'ENV-002 rejects a redirected data path' -Tag Negative {
        $one = New-IdentityTestFixture
        $two = New-IdentityTestFixture
        $one.Data = $two.Data
        { Set-TestMemberships $one @{X='Other'} } | Should-Throw
        @(Import-Csv -LiteralPath "$($two.Data)/memberships.csv").Count | Should-Be 9

    }
}

Describe 'Runner process contract' -Tag Integration {
    BeforeEach {
        $project = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $cases = Join-Path $project 'tests/pester'
        $null = New-Item -ItemType Directory -Path $cases -Force
        $runner = Join-Path $project 'tests/Invoke-IdentityTests.ps1'
        Copy-Item -LiteralPath "$PSScriptRoot/../Invoke-IdentityTests.ps1" -Destination $runner
        $exe = Join-Path $PSHOME ($IsWindows ? 'pwsh.exe' : 'pwsh')
        $sample = Join-Path $cases 'Example.Tests.ps1'
        $passing = 'Describe "Safe" { It "passes" { $true | Should-BeTrue } }'
    }
    It 'RUN-001 returns success after a passing run outside the fixture working directory' {
        Set-Content -LiteralPath $sample -Value $passing
        & $exe -NoProfile -NonInteractive -File $runner -ExportResults *> $null
        $LASTEXITCODE | Should-Be 0
        (Test-Path -LiteralPath "$project/test-results/results.xml") | Should-BeTrue
    }
    It 'RUN-002 scopes regression execution to selected tests' {
        Set-Content -LiteralPath $sample -Value @'
Describe 'Selected' -Tag SecurityRegression { It 'passes' { $true | Should-BeTrue } }
Describe 'Unselected' { It 'fails' { throw 'Unexpected invocation' } }
'@
        & $exe -NoProfile -NonInteractive -File $runner -RegressionOnly *> $null
        $LASTEXITCODE | Should-Be 0
    }
    It 'RUN-003 fails a process with <Case>' -Tag Negative -ForEach @(
        @{Case='no discovered tests';Body='# Empty test file'}
        @{Case='a discovery error';Body='throw "synthetic discovery failure"'}
        @{Case='a setup error';Body='Describe "Broken" { BeforeAll { throw "setup" }; It "never runs" { $true | Should-BeTrue } }'}
        @{Case='a failed assertion';Body='Describe "Failure" { It "fails" { $false | Should-BeTrue } }'}
    ) {
        Set-Content -LiteralPath $sample -Value $Body
        if ($Case -ne 'no discovered tests') { Set-Content -LiteralPath "$cases/Good.Tests.ps1" -Value $passing }
        & $exe -NoProfile -NonInteractive -File $runner *> $null
        $LASTEXITCODE | Should-NotBe 0
    }
    It 'RUN-004 refuses an empty regression selection' -Tag Negative {
        Set-Content -LiteralPath $sample -Value $passing
        & $exe -NoProfile -NonInteractive -File $runner -RegressionOnly *> $null
        $LASTEXITCODE | Should-NotBe 0
    }
}
