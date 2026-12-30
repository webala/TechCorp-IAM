#Requires -Version 7.4
using namespace System.Collections.Generic
using namespace System.Collections.ObjectModel

function Get-PolicyGroupIndex {
    param([hashtable]$SourceText)

    $import = Join-Path $PSScriptRoot 'Import-GroupCatalog.ps1'
    if ($null -eq $SourceText) {
        $catalog = & $import
    }
    else {
        if ($SourceText['group-catalog.json'] -isnot [string]) {
            throw 'CAT-001 Missing group-catalog.json in the captured sources.'
        }
        $catalog = & $import -Json $SourceText['group-catalog.json']
    }

    # Share only immutable names and states. Keep records and owners out of detector inputs.
    $states = [Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($group in $catalog.Groups) { $states.Add($group.DisplayName, $group.Status) }
    return [ReadOnlyDictionary[string,string]]::new($states)
}

function Assert-PolicyGroup {
    param($Index, $Name, [string]$Policy)

    if ($Index -isnot [ReadOnlyDictionary[string,string]]) { throw 'Missing validated group index.' }
    if ($Name -isnot [string] -or [string]::IsNullOrWhiteSpace($Name)) {
        throw "$Policy requires non-empty group names."
    }
    $status = $null
    if (!$Index.TryGetValue($Name.Trim(), [ref]$status)) {
        throw "$Policy references an unknown group."
    }
    if (![string]::Equals($status, 'Active', [StringComparison]::Ordinal)) {
        throw "$Policy references a retired group."
    }
}
