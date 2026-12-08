#Requires -Version 7.4
# The check runs for real here, Kusto.Language and all, on rules written into Pester's TestDrive,
# and on the repository's own.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares what BeforeAll sets with the It blocks, which the analyser cannot see.')]
param()

BeforeAll {
    $script = Join-Path $PSScriptRoot '..' 'Test-ContinuousRule.ps1'
    $repository = Join-Path $PSScriptRoot '..' '..'

    function New-Rule {
        # A folder holding one rule: its query is a literal block starting on the file's line 4.
        param([string]$Name, [string[]]$Query, [string]$Frequency = 'PT0S')
        $folder = New-Item -ItemType Directory -Path (Join-Path $TestDrive $Name) -Force
        $indented = $Query | ForEach-Object { "  $_" }
        $lines = @("display_name: $Name", "frequency: $Frequency", 'query: |') + $indented + @('alert:', '  severity: high')
        Set-Content -LiteralPath (Join-Path $folder "$Name.yaml") -Value ($lines -join "`n")
        $folder.FullName
    }

    function Get-Problem {
        # What the check finds under a folder, as line:column problem, without its log.
        param([string]$Folder)
        & $script -Path $Folder -PassThru 2> $null 6> $null | ForEach-Object { "$($_.Line):$($_.Column) $($_.Problem)" }
    }
}

Describe 'Test-ContinuousRule' {
    It 'passes the repository''s continuous rules' {
        Get-Problem -Folder (Join-Path $repository 'rules') | Should -BeNullOrEmpty
    }

    It 'leaves a rule that runs on a schedule alone' {
        $folder = New-Rule -Name 'hourly' -Frequency 'PT1H' -Query @(
            'DeviceProcessEvents'
            '| summarize Count = count() by DeviceId'
        )
        Get-Problem -Folder $folder | Should -BeNullOrEmpty
    }

    It 'names each thing outside the limits at its line and column in the rule' {
        $folder = New-Rule -Name 'everything' -Query @(
            'let names = dynamic(["a"]);'
            'DeviceProcessEvents // the source'
            '| where FileName in~ (names) and ProcessCommandLine has_any ("x", "y")'
            '| where ProcessCommandLine matches regex @"\d+"'
            '| summarize count() by DeviceId'
            '| extend Clean = trim(" ", DeviceId)'
        )
        $found = @(Get-Problem -Folder $folder)
        $found | Should -HaveCount 8
        $found[0] | Should -BeLike '4:3 let: a continuous rule starts with its one table*'
        $found[1] | Should -BeLike '5:23 a continuous rule may hold no comments*'
        $found[2] | Should -BeLike '6:20 in~ is not one of the operators*'
        $found[3] | Should -BeLike '6:55 has_any is not one of the operators*write has ... or has ... instead'
        $found[4] | Should -BeLike '7:44 write the regular expression quoted, each backslash doubled*'
        $found[5] | Should -BeLike '8:5 summarize is not one of the operators a continuous rule may use: where, extend, project*'
        $found[6] | Should -BeLike '8:15 count() is not one of the functions*'
        $found[7] | Should -BeLike '9:20 trim() is not one of the functions*'
    }

    It 'names a table that cannot be read continuously' {
        $folder = New-Rule -Name 'identity-info' -Query @(
            'IdentityInfo'
            '| where AccountUpn == "a@contoso.com"'
        )
        Get-Problem -Folder $folder | Should -BeLike '4:3 IdentityInfo is not one of the tables a continuous rule can read*'
    }

    It 'names the EmailEvents columns that cannot be read continuously' {
        $folder = New-Rule -Name 'latest-delivery' -Query @(
            'EmailEvents'
            '| where LatestDeliveryLocation == "Inbox"'
        )
        Get-Problem -Folder $folder | Should -Be "5:11 a continuous rule cannot read EmailEvents' LatestDeliveryLocation"
    }

    It 'names a regular expression that is not written in the query' {
        $folder = New-Rule -Name 'regex-column' -Query @(
            'DeviceProcessEvents'
            '| where ProcessCommandLine matches regex FileName'
        )
        Get-Problem -Folder $folder | Should -BeLike '5:44 a continuous rule''s regular expression is written in the query*'
    }

    It 'gives the place in the query for a query that is not a literal block' {
        $folder = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'quoted') -Force
        Set-Content -LiteralPath (Join-Path $folder 'quoted.yaml') -Value "frequency: PT0S`nquery: 'DeviceEvents | summarize count()'"
        $found = @(& $script -Path $folder.FullName -PassThru 2> $null 6> $null)
        $found | Should -HaveCount 2
        $found[0].Line | Should -BeNullOrEmpty
        $found[0].Problem | Should -BeLike 'summarize is not one of the operators*'
    }

    It 'stops a build on a problem' {
        $folder = New-Rule -Name 'stops' -Query @('DeviceEvents', '| take 1')
        { & $script -Path $folder *> $null } | Should -Throw '*1 problem(s) in 1 continuous rule(s)*'
    }
}
