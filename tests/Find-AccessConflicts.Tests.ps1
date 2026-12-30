#Requires -Version 7.4
# Run with pwsh -NoProfile -File ./tests/Find-AccessConflicts.Tests.ps1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts'
$root = Join-Path $PSScriptRoot ('fixture-' + [guid]::NewGuid().ToString('N'))
$scripts = Join-Path $root 'scripts'
$data = Join-Path $root 'data'
$find = Join-Path $scripts 'Find-AccessConflicts.ps1'
$policy = Join-Path $data 'sod-rules.json'
$null = New-Item -ItemType Directory -Path $root
try {
    $null = New-Item -ItemType Directory -Path $scripts, $data
    . "$PSScriptRoot/helpers/TestGroupCatalog.ps1"
    Set-Content -LiteralPath "$data/group-catalog.json" -Value (New-TestGroupCatalogJson)
    foreach ($name in 'Import-GroupCatalog.ps1','GroupPolicy.ps1','Import-IdentityData.ps1','Compare-IdentityAccess.ps1','Find-AccessConflicts.ps1') {
        Copy-Item -LiteralPath (Join-Path $source $name) -Destination $scripts
    }
    @'
EmployeeId,DisplayName,Department,JobRole,Status
E1,One,Lab,All,Active
E2,Two,Lab,Reader,Active
E3,Three,Lab,Unknown,Active
E4,Four,Lab,Reader,Unverified
E5,Five,Lab,Reader,Terminated
E6,Six,Lab,All,Active
E7,Seven,Lab,All,Active
'@ | Set-Content -LiteralPath (Join-Path $data 'employees.csv')
    Set-Content -LiteralPath (Join-Path $data 'role-mappings.json') -Value '{"All":["Buy","Pay","Admin"],"Reader":["Read"]}'
    # E8 is directory-only. E6 and E7 have expected conflicts but no actual pair.
    $ids = 'E1','E2','E3','E4','E5','E8'
    @(
        'EmployeeId,GroupName'
        foreach ($id in $ids) { "$id,Buy"; "$id,pay"; "$id,PAY"; "$id,Admin" }
        'E6,Pay'
    ) | Set-Content -LiteralPath (Join-Path $data 'memberships.csv')

    $first = '{"RuleId":"R1","Name":"Purchases","Description":"First","Severity":"High","ConflictingGroups":["Buy","Pay"]}'
    $second = '{"RuleId":"R2","Name":"Accounts","Description":"Second","Severity":"Critical","ConflictingGroups":["Pay","Admin"]}'
    $invalid = [ordered]@{
        MissingFile = $null
        InvalidJson = '[{bad'
        TrailingComma = "[$first,]"
        WrongRoot = $first
        EmptyList = '[]'
        InvalidEntry = "[$first,null]"
        DuplicateId = "[$first,$($second.Replace('R2',' r1 '))]"
        DuplicateProperty = '[' + $first.Replace('"R1"', '"R1","RuleId":"R3"') + ']'
        UnsupportedProperty = '[' + $first.Replace('{', '{"Enabled":false,') + ']'
        BlankName = '[' + $first.Replace('Purchases',' ') + ']'
        UnknownSeverity = "[$first,$($second.Replace('Critical','Urgent'))]"
        ScalarGroups = '[' + $first.Replace('["Buy","Pay"]','"Buy"') + ']'
        TooFew = '[' + $first.Replace(',"Pay"','') + ']'
        TooMany = '[' + $first.Replace('"Pay"', '"Pay","Admin"') + ']'
        BlankGroup = '[' + $first.Replace('"Pay"', '" "') + ']'
        NonStringGroup = '[' + $first.Replace('"Pay"', '42') + ']'
        SameGroup = '[' + $first.Replace('"Pay"', '" buy "') + ']'
        DuplicatePair = "[$first,$($first.Replace('R1','R3'))]"
        ReversedPair = "[$first,$($second.Replace('Admin',' BUY '))]"
    }
    foreach ($field in 'RuleId','Name','Description','Severity','ConflictingGroups') {
        $partial = ConvertFrom-Json -InputObject $second -AsHashtable
        $partial.Remove($field)
        $invalid["Missing$field"] = "[$first,$(ConvertTo-Json -InputObject $partial -Compress)]"
    }
    $failures = @()
    foreach ($case in $invalid.GetEnumerator()) {
        if ($null -ne $case.Value) { Set-Content -LiteralPath $policy -Value $case.Value }
        $rejected = $false
        $received = @()
        try { & $find | ForEach-Object { $received += $_ } } catch { $rejected = $true }
        if (!$rejected -or $received.Count) { $failures += $case.Key }
    }
    Assert-True (!$failures.Count) "Invalid policies accepted or partial output emitted for $($failures -join ', ')."

    Set-Content -LiteralPath $policy -Value "[$first,$second]"
    $rows = @(& $find)
    Assert-True ($rows.Count -eq 12) 'Expected two findings for each of six identity categories.'
    foreach ($id in $ids) {
        $hits = @($rows | Where-Object EmployeeId -eq $id)
        foreach ($rule in (ConvertFrom-Json -InputObject "[$first,$second]")) {
            $hit = @($hits | Where-Object RuleId -eq $rule.RuleId)
            Assert-True ($hit.Count -eq 1) 'Missing or duplicate identity and rule combination.'
            $row = $hit[0]
            Assert-True ($row.Finding -ceq 'SOD_VIOLATION' -and $row.Severity -ceq $rule.Severity) 'Incorrect classification.'
            Assert-True ($row.ConflictingGroups -is [array] -and
                ($row.ConflictingGroups -join ',') -ceq ($rule.ConflictingGroups -join ',')) 'Incorrect group evidence.'
            Assert-True ($row.RequiresInvestigation -is [bool] -and $row.RequiresInvestigation -and
                $row.RemediationPerformed -is [bool] -and !$row.RemediationPerformed) 'Incorrect investigation flags.'
        }
    }
    foreach ($level in 'Critical','High','Medium','Low','Informational') {
        Set-Content -LiteralPath $policy -Value "[$($first.Replace('High',$level))]"
        $rows = @(& $find)
        Assert-True ($rows.Count -eq 6 -and $rows[0].Severity -ceq $level) 'Valid severity or single rule rejected.'
    }
    Set-Content -LiteralPath $policy -Value "[$($first.Replace('Buy','Other'))]"
    Assert-True (@(& $find).Count -eq 0) 'No pair should produce no output.'

    # Compare against the original full scan with overlapping and unrelated rules.
    # Policy order deliberately differs from the order groups arrive in the CSV.
    $rules = @(
        ConvertFrom-Json -InputObject $second
        foreach ($i in 1..30) {
            [pscustomobject]@{
                RuleId = "Sparse-$i"; Name = "Rule $i"; Description = 'Synthetic pair'
                Severity = 'Low'; ConflictingGroups = @("Left-$i", "Right-$i")
            }
        }
        ConvertFrom-Json -InputObject $first
        ConvertFrom-Json -InputObject ($second.Replace('R2','R3').Replace('Pay','Buy'))
    )
    ConvertTo-Json -InputObject $rules -Depth 4 | Set-Content -LiteralPath $policy
    Add-Content -LiteralPath (Join-Path $data 'memberships.csv') -Value @(
        'E1,Unrelated','E2,Right-30','E2,left-30','E6,Right-1','E8,Left-1','E8,Right-1'
    )
    $directoryOnly = $null
    $employees = @(& (Join-Path $scripts 'Compare-IdentityAccess.ps1') -DirectoryOnly ([ref]$directoryOnly))
    $expected = @(
        foreach ($identity in ($employees + $directoryOnly)) {
            $actual = [System.Collections.Generic.HashSet[string]]::new(
                [string[]]$identity.ActualGroups, [StringComparer]::OrdinalIgnoreCase)
            foreach ($rule in $rules) {
                $a, $b = $rule.ConflictingGroups
                if ($actual.Contains($a) -and $actual.Contains($b)) {
                    "$($identity.EmployeeId)/$($rule.RuleId)"
                }
            }
        }
    )
    $observed = @(& $find | ForEach-Object { "$($_.EmployeeId)/$($_.RuleId)" })
    Assert-True ($expected.Count -eq 20) 'Unexpected reference scan result.'
    Assert-True (($observed -join ',') -ceq ($expected -join ',')) 'Findings differ from the ordered full scan.'
    "All access conflict checks passed, including $($invalid.Count) invalid policies."
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
