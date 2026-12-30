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
