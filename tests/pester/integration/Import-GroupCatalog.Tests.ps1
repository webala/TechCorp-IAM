#Requires -Version 7.4
BeforeAll {
    $implementation = Join-Path $PSScriptRoot '../../../scripts/Import-GroupCatalog.ps1'
    $first = '{"GroupId":"G1","DisplayName":"Readers","Owner":"Lab","Status":"Active"}'
}

Describe 'Group catalogue import' -Tag Integration {
    BeforeEach {
        $path = Join-Path $TestDrive 'catalog.json'
    }

    It 'CAT-001 stops if the catalogue is missing' {
        { & $implementation -Path $path } | Should-Throw 'CAT-001*'
    }

    It 'CAT-002 rejects malformed UTF-8 instead of inserting replacement characters' -Tag Negative {
        $bytes = [Text.Encoding]::UTF8.GetBytes("[$first]")
        $bytes[[array]::IndexOf($bytes, [byte][char]'L')] = 0xFF
        [IO.File]::WriteAllBytes($path, $bytes)
        { & $implementation -Path $path } | Should-Throw 'CAT-002*'
    }

    It 'reads a UTF-8 BOM and uses the script-relative default file' {
        $scripts = New-Item -ItemType Directory -Path "$TestDrive/scripts"
        $data = New-Item -ItemType Directory -Path "$TestDrive/data"
        Copy-Item -LiteralPath $implementation -Destination $scripts.FullName
        Set-Content -LiteralPath "$data/group-catalog.json" -Value "[$first]" -Encoding utf8BOM
        $catalog = & "$scripts/Import-GroupCatalog.ps1"
        $catalog.ByName['Readers'].GroupId | Should-Be 'G1'
    }

    It '<Id> rejects <Case>' -Tag Negative -ForEach @(
        @{Id='CAT-002'; Case='empty input'; Json=''}
        @{Id='CAT-002'; Case='malformed JSON (CAT-T03)'; Json='[{'}
        @{Id='CAT-002'; Case='a trailing comma'; Json='[{},]'}
        @{Id='CAT-002'; Case='comments'; Json='[/*comment*/{}]'}
        @{Id='CAT-003'; Case='an object root'; Json='{}'}
        @{Id='CAT-003'; Case='a null root'; Json='null'}
        @{Id='CAT-004'; Case='an empty array (CAT-T02)'; Json='[]'}
        @{Id='CAT-005'; Case='a scalar entry'; Json='["G1"]'}
        @{Id='CAT-005'; Case='a nested array'; Json='[[]]'}
        @{Id='CAT-005'; Case='a null entry'; Json='[null]'}
    ) {
        Set-Content -LiteralPath $path -Value $Json -NoNewline
        { & $implementation -Path $path } | Should-Throw "$Id*"
    }

    It 'CAT-T04 CAT-006 requires <Field>' -Tag Negative -ForEach @(
        @{Field='GroupId'}, @{Field='DisplayName'}, @{Field='Owner'}, @{Field='Status'}
    ) {
        $row = $first | ConvertFrom-Json -AsHashtable
        $row.Remove($Field)
        Set-Content -LiteralPath $path -Value (ConvertTo-Json -InputObject @($row))
        { & $implementation -Path $path } | Should-Throw "CAT-006*$Field*"
    }

    It '<Id> rejects <Case>' -Tag Negative -ForEach @(
        @{Id='CAT-002'; Case='an unpaired surrogate in a value'; Old='"Lab"'; New='"\uD800"'}
        @{Id='CAT-002'; Case='an unpaired surrogate in a key'; Old='"Owner"'; New='"\uD800"'}
        @{Id='CAT-007'; Case='a blank ID (CAT-T05)'; Old='"G1"'; New='" \t "'}
        @{Id='CAT-007'; Case='an empty name'; Old='"Readers"'; New='""'}
        @{Id='CAT-007'; Case='a null owner'; Old='"Lab"'; New='null'}
        @{Id='CAT-007'; Case='a numeric ID (CAT-T13)'; Old='"G1"'; New='1'}
        @{Id='CAT-007'; Case='an array name'; Old='"Readers"'; New='["A"]'}
        @{Id='CAT-007'; Case='an object owner'; Old='"Lab"'; New='{}'}
        @{Id='CAT-007'; Case='a boolean status'; Old='"Active"'; New='true'}
        @{Id='CAT-010'; Case='an unknown status (CAT-T10)'; Old='"Active"'; New='"Disabled"'}
        @{Id='CAT-010'; Case='a mis-cased status'; Old='"Active"'; New='"active"'}
        @{Id='CAT-010'; Case='a padded status'; Old='"Active"'; New='" Active "'}
        @{Id='CAT-010'; Case='a hidden null in status'; Old='"Active"'; New='"Act\u0000ive"'}
        @{Id='CAT-011'; Case='an extra field (CAT-T11)'; Old='}'; New=',"Allow":true}'}
        @{Id='CAT-011'; Case='a mis-cased field'; Old='"Owner"'; New='"owner"'}
        @{Id='CAT-012'; Case='a repeated status (CAT-T12)'; Old='}'; New=',"Status":"Retired"}'}
        @{Id='CAT-012'; Case='a case variant'; Old='}'; New=',"OWNER":"Other"}'}
        @{Id='CAT-012'; Case='an escaped duplicate'; Old='}'; New=',"Gr\u006fupId":"G2"}'}
    ) {
        Set-Content -LiteralPath $path -Value ('[' + $first.Replace($Old, $New) + ']')
        { & $implementation -Path $path } | Should-Throw "$Id*"
    }

    It '<Id> blocks <Case>' -Tag Negative -ForEach @(
        @{Id='CAT-008'; Case='a repeated ID (CAT-T06)'; Key='G1'; Name='Other'; State='Active'; Reverse=$false}
        @{Id='CAT-009'; Case='a repeated name (CAT-T07)'; Key='G2'; Name='Readers'; State='Active'; Reverse=$false}
        @{Id='CAT-009'; Case='a case-only duplicate name (CAT-T08)'; Key='G2'; Name='READERS'; State='Active'; Reverse=$false}
        @{Id='CAT-009'; Case='a padded duplicate name (CAT-T09)'; Key='G2'; Name=' Readers '; State='Active'; Reverse=$false}
        @{Id='CAT-008'; Case='a padded mixed-case ID'; Key=' g1 '; Name='Other'; State='Active'; Reverse=$false}
        @{Id='CAT-009'; Case='a padded mixed-case name'; Key='G2'; Name=' READERS '; State='Active'; Reverse=$false}
        @{Id='CAT-014'; Case='reuse of a retired ID'; Key=' g1 '; Name='Other'; State='Retired'; Reverse=$true}
        @{Id='CAT-014'; Case='reuse of a retired name (CAT-T15)'; Key='G2'; Name=' readers '; State='Retired'; Reverse=$true}
        @{Id='CAT-014'; Case='an ID collision with retirement last'; Key='G1'; Name='Other'; State='Retired'; Reverse=$false}
        @{Id='CAT-014'; Case='a name collision with retirement last'; Key='G2'; Name='Readers'; State='Retired'; Reverse=$false}
    ) {
        $other = @{GroupId=$Key; DisplayName=$Name; Owner='Lab'; Status=$State} | ConvertTo-Json
        $json = if ($Reverse) { "[$other,$first]" } else { "[$first,$other]" }
        Set-Content -LiteralPath $path -Value $json
        $expected = if ($Key.Trim() -eq 'G1') { 'CAT-008*GroupId*' } else { 'CAT-009*DisplayName*' }
        { & $implementation -Path $path } | Should-Throw $expected
    }

    It 'CAT-T01 CAT-013 trims edges, preserves spelling and indexes a single group both ways' {
        Set-Content -LiteralPath $path -Value '[{"Owner":" Lab ","Status":"Active","DisplayName":" Team  A\t","GroupId":" g1 "}]'
        $catalog = & $implementation -Path $path
        ($catalog.Groups -is [array]) | Should-BeTrue
        $catalog.Groups.Count | Should-Be 1
        $group = $catalog.Groups[0]
        ($group.GroupId -ceq 'g1') | Should-BeTrue
        ($group.DisplayName -ceq 'Team  A') | Should-BeTrue
        $group.Owner | Should-Be 'Lab'
        [object]::ReferenceEquals($catalog.ById['G1'], $group) | Should-BeTrue
        [object]::ReferenceEquals($catalog.ByName['team  A'], $group) | Should-BeTrue
        $catalog.ByName.ContainsKey('Team A') | Should-BeFalse
    }

    It 'CAT-T14 CAT-014 retains retired records in file order and in both indexes' {
        $second = '{"GroupId":"G2","DisplayName":"Legacy","Owner":"Lab","Status":"Retired"}'
        Set-Content -LiteralPath $path -Value "[$first,$second]"
        $catalog = & $implementation -Path $path
        $catalog.Groups.Count | Should-Be 2
        $catalog.Groups[1].GroupId | Should-Be 'G2'
        $catalog.ByName['LEGACY'].Status | Should-Be 'Retired'
        $catalog.ById['g2'].DisplayName | Should-Be 'Legacy'
        $catalog.ById['G1'].Status | Should-Be 'Active'
    }

    It 'rejects a late error without publishing records or echoing input' -Tag SecurityRegression {
        Set-Content -LiteralPath $path -Value ('[' + $first + ',{"UntrustedMarker":true}]')
        $output = [Collections.Generic.List[object]]::new()
        $message = ''
        try { & $implementation -Path $path | ForEach-Object { $output.Add($_) } }
        catch { $message = $_.Exception.Message }
        $message | Should-MatchString '^CAT-011'
        $message.Contains('UntrustedMarker') | Should-BeFalse
        $output.Count | Should-Be 0
    }
}
