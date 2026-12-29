#Requires -Version 7.4
using namespace System.IO
using namespace System.Security.AccessControl

# Internal helpers for New-IdentitySecurityReport.ps1. Publish a complete directory
# in one rename so a failed export never appears as a finished run.
function New-PrivateReportDirectory {
    param([string]$Path)
    if ([Path]::Exists($Path)) { throw 'Export directory already exists.' }
    if ($IsWindows) {
        $owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl = [DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $acl.AddAccessRule([FileSystemAccessRule]::new($owner, 'FullControl',
            'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        [FileSystemAclExtensions]::Create([DirectoryInfo]::new($Path), $acl)
    }
    else {
        [void][Directory]::CreateDirectory($Path, [UnixFileMode]'UserRead, UserWrite, UserExecute')
        if (([int][File]::GetUnixFileMode($Path) -band 63) -ne 0) { throw 'Unsafe directory permissions.' }
    }
}

function Open-ReportWriter {
    param([string]$Path, [bool]$WithBom = $false)
    $options = [FileStreamOptions]::new()
    $options.Mode = [FileMode]::CreateNew
    $options.Access = [FileAccess]::Write
    $options.Share = [FileShare]::None
    if (!$IsWindows) { $options.UnixCreateMode = [UnixFileMode]'UserRead, UserWrite' }
    [StreamWriter]::new($Path, [Text.UTF8Encoding]::new($WithBom, $true), $options)
}

function Write-FindingCsv {
    param($Report, [StreamWriter]$Writer)
    $columns = 'RunId','FindingId','EmployeeId','Category','Finding','Severity','RuleId',
               'AffectedGroups','RequiresInvestigation','RecommendedAction','RemediationPerformed'
    $Writer.WriteLine($columns -join ',')
    # Quoting handles delimiters. An apostrophe forces formula-like text to stay
    # literal in common spreadsheets. Apply this only to the CSV projection.
    $unsafe = [regex]'^[\t\r\n]|^[\s\p{C}]*[=+@\-＝＋＠－]'
    foreach ($finding in $Report.Findings) {
        $cells = foreach ($column in $columns) {
            $value = switch ($column) {
                'RunId'          { $Report.Metadata.RunId }
                'AffectedGroups' { $finding.AffectedGroups -join ' | ' }
                default          { [string]$finding.$column }
            }
            $text = [string]$value
            if ($unsafe.IsMatch($text)) { $text = "'" + $text }
            $text = $text -replace '[\p{Cc}\p{Zl}\p{Zp}]', ' '
            '"' + $text.Replace('"','""') + '"'
        }
        $Writer.WriteLine($cells -join ',')
    }
}

function Export-IdentityReport {
    param(
        [Parameter(Mandatory)]$Report,
        [Parameter(Mandatory)][ValidateSet('Json','Csv','Both')][string]$Format,
        [ValidateNotNullOrEmpty()][string]$ProjectRoot = (Split-Path -Parent $PSScriptRoot)
    )
    if ($Report.Metadata.RunId -cnotmatch '\ARUN-[0-9a-f]{32}\z') { throw 'Invalid report name.' }
    if (![Path]::IsPathFullyQualified($ProjectRoot) -or ![Directory]::Exists($ProjectRoot) -or
        ([File]::GetAttributes($ProjectRoot) -band [FileAttributes]::ReparsePoint)) {
        throw 'Expected an absolute project directory without a link.'
    }
    $parent = Join-Path $ProjectRoot 'reports'
    if (![Directory]::Exists($parent)) { New-PrivateReportDirectory $parent }
    if ([File]::GetAttributes($parent) -band [FileAttributes]::ReparsePoint) { throw 'Linked report directory.' }
    if (!$IsWindows -and ([int][File]::GetUnixFileMode($parent) -band 18)) { throw 'Shared writable reports folder.' }
    $target = Join-Path $parent $Report.Metadata.RunId
    $stagePath = Join-Path $parent ('.pending-' + [guid]::NewGuid().ToString('N'))
    New-PrivateReportDirectory $stagePath
    try {
        $checksums = [System.Collections.Generic.List[string]]::new()
        foreach ($name in 'report.json','findings.csv') {
            $isCsv = $name -eq 'findings.csv'
            if (($isCsv -and $Format -eq 'Json') -or (!$isCsv -and $Format -eq 'Csv')) { continue }
            $path = Join-Path $stagePath $name
            $writer = Open-ReportWriter $path $isCsv
            try {
                if ($isCsv) { Write-FindingCsv $Report $writer }
                else {
                    $writer.WriteLine((ConvertTo-Json -InputObject $Report -Depth 12 -WarningAction Stop))
                }
            }
            finally { $writer.Dispose() }
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            $checksums.Add("$hash  $name")
        }
        $writer = Open-ReportWriter (Join-Path $stagePath 'SHA256SUMS.txt')
        try { foreach ($line in $checksums) { $writer.WriteLine($line) } }
        finally { $writer.Dispose() }
        [Directory]::Move($stagePath, $target)
    }
    finally {
        if ([Directory]::Exists($stagePath)) { [Directory]::Delete($stagePath, $true) }
    }
}
