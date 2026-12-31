# Synthetic catalogue is independent of the policies being tested.
function New-TestGroupCatalogJson {
    $names = @(
        'SG-Procurement-Officers','SG-Finance-Officers','SG-Finance-Managers'
        'SG-Auditors','SG-IT-Admins','SG-Finance-Directors','SG-Legacy-Finance'
        'Read','Write','Buy','Pay','Admin','A','B','LabOwners','+Risk','Other'
        foreach ($i in 1..30) { "Left-$i"; "Right-$i" }
    )
    $id = 0
    $rows = foreach ($name in $names) {
        $id++
        [ordered]@{
            GroupId = 'GRP-{0:D3}' -f $id
            DisplayName = $name
            Owner = 'Lab'
            Status = if ($name -eq 'SG-Legacy-Finance') { 'Retired' } else { 'Active' }
        }
    }
    ConvertTo-Json -InputObject $rows -Compress
}

# Independent synthetic decisions. A test changing rules or hashes cannot change approval.
function New-TestSoDRequirementsJson {
    param(
        [int[]]$Scope = @(1,2,3,4,5,8),
        [hashtable]$Prohibited = @{
            '1,2'='High'; '1,3'='Critical'; '1,4'='High'; '1,5'='Critical'
            '2,4'='High'; '2,5'='Critical'; '3,4'='Critical'; '3,5'='Critical'; '4,5'='Critical'
        }
    )
    $ids = @($Scope | ForEach-Object { 'GRP-{0:D3}' -f $_ })
    $n = 0
    $decisions = @(
        for ($i = 0; $i -lt $Scope.Count; $i++) {
            for ($j = $i+1; $j -lt $Scope.Count; $j++) {
                $n++
                $d = [ordered]@{
                    DecisionId="D$n"; GroupAId=$ids[$i]; GroupBId=$ids[$j]
                    Decision='Permitted'; DecisionOwner='Lab'; BusinessRationale='Synthetic approval'
                }
                $severity = $Prohibited["$($Scope[$i]),$($Scope[$j])"]
                if ($severity) { $d.Decision = 'Prohibited'; $d.Severity = $severity }
                $d
            }
        }
    )
    ConvertTo-Json -InputObject @{SchemaVersion='1.0'; ScopeGroupIds=$ids; Decisions=$decisions} -Depth 5 -Compress
}
