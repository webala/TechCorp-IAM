#Requires -Version 7.4
<#
.SYNOPSIS
    Run the isolated Pester suite. Known security regressions run by default.
.EXAMPLE
    pwsh -NoProfile -File ./tests/Invoke-IdentityTests.ps1 -Coverage -ExportResults
#>
[CmdletBinding()]
param([switch]$Coverage, [switch]$RegressionOnly, [switch]$ExportResults)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$testPath = Join-Path $PSScriptRoot 'pester'
$results = Join-Path $repo 'test-results'
$version = [version]'6.3.0'
try {
    if (Get-Module Pester | Where-Object Version -NE $version) {
        throw 'Start a fresh PowerShell session with the approved Pester version.'
    }
    Import-Module Pester -RequiredVersion $version -ErrorAction Stop
    $config = New-PesterConfiguration
    $config.Run.Path = @($testPath)
    $config.Run.RepoRoot = $repo
    $config.Run.PassThru = $true
    $config.Output.Verbosity = 'Detailed'
    if ($RegressionOnly) { $config.Filter.Tag = @('SecurityRegression') }

    if ($Coverage -or $ExportResults) {
        if (!(Test-Path -LiteralPath $results)) { $null = New-Item -ItemType Directory -Path $results }
        foreach ($name in '','coverage.xml','results.xml') {
            $path = if ($name) { Join-Path $results $name } else { $results }
            if ([IO.FileInfo]::new($path).LinkTarget) { throw 'Refusing linked output paths.' }
        }
    }
    if ($Coverage) {
        $config.CodeCoverage.Enabled = $true
        $config.CodeCoverage.Path = @(Join-Path $repo 'scripts/*.ps1')
        $config.CodeCoverage.CoveragePercentTarget = 80
        $config.CodeCoverage.OutputFormat = 'JaCoCo'
        $config.CodeCoverage.OutputPath = Join-Path $results 'coverage.xml'
    }
    if ($ExportResults) {
        $config.TestResult.Enabled = $true
        $config.TestResult.OutputFormat = 'NUnitXml'
        $config.TestResult.OutputPath = Join-Path $results 'results.xml'
    }
    $result = Invoke-Pester -Configuration $config
    # Pester counts tests excluded by a tag filter as NotRun. Check only
    # selected cases, and never accept a successful but empty selection.
    $selected = @($result.Tests | Where-Object ShouldRun)
    if ($null -eq $result -or $result.TotalCount -eq 0 -or !$result.Executed -or
        $result.FailedContainersCount -or $result.FailedBlocksCount -or
        $selected.Count -eq 0 -or $selected.Count -ne $result.PassedCount -or
        $result.Result -ne 'Passed' -or $result.FailedCount -or !$result.PassedCount) {
        exit 1
    }
}
catch {
    [Console]::Error.WriteLine('Test runner failed. Check Pester 6.3.0, discovery, setup and output paths.')
    exit 2
}
exit 0
