#Requires -Version 7.4
# Nothing here reaches a tenant: the token and the hunting query are mocked, so these check what
# the script asks advanced hunting and what it makes of the answer.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares what BeforeAll sets with the It blocks, which the analyser cannot see.')]
param()

BeforeAll {
    $script = Join-Path $PSScriptRoot '..' 'Measure-DetectionRule.ps1'
    $rules = Join-Path $PSScriptRoot '..' '..' 'rules'
    & (Join-Path $PSScriptRoot '..' 'Import-LibreDevOpsHelpers.ps1')
}

Describe 'Measure-DetectionRule' {
    BeforeEach {
        Mock Get-LdoGraphToken { 'not-a-token' }
        Mock Invoke-LdoDefenderHuntingQuery {
            [pscustomobject]@{ Alerts = 3; First = '2026-11-09T10:00:00Z'; Last = '2026-12-07T09:00:00Z' }
        }
    }

    It 'counts a rule with its own query, summarised, over 30 days' {
        $counted = & $script (Join-Path $rules 'endpoint' 'event-log-cleared.yaml')

        $counted.Rule | Should -Be 'event-log-cleared'
        $counted.Category | Should -Be 'endpoint'
        $counted.Alerts | Should -Be 3
        $counted.Last | Should -Be '2026-12-07T09:00:00Z'
        $counted.Error | Should -BeNullOrEmpty
        Should -Invoke Invoke-LdoDefenderHuntingQuery -Times 1 -Exactly -ParameterFilter {
            $Timespan -eq 'P30D' -and
            $Query.StartsWith("DeviceProcessEvents`n") -and
            $Query.EndsWith("`n| summarize Alerts = count(), First = min(Timestamp), Last = max(Timestamp)")
        }
    }

    It 'counts a rule as it is deployed, with its exclusions, unless told not to' {
        $rule = Join-Path $rules 'endpoint' 'lolbin-remote-download.yaml'
        $null = & $script $rule
        Should -Invoke Invoke-LdoDefenderHuntingQuery -Times 1 -Exactly -ParameterFilter {
            $Query.Contains("`n| where tolower(tostring(DeviceName)) !in (@`"build-agent-01.contoso.com`", @`"build-agent-02.contoso.com`")`n| summarize ")
        }
        $null = & $script $rule -ExclusionPath @()
        Should -Invoke Invoke-LdoDefenderHuntingQuery -Times 1 -Exactly -ParameterFilter { -not $Query.Contains('build-agent') }
    }

    It 'counts every rule in a folder, and several paths given at once' {
        $counted = & $script (Join-Path $rules 'identity') (Join-Path $rules 'email' 'mailbox-full-access-granted.yaml') -Timespan P7D

        $expected = @(Get-ChildItem -Path (Join-Path $rules 'identity') -Filter '*.yaml').Count + 1
        @($counted).Count | Should -Be $expected
        $counted.Category | Select-Object -Unique | Sort-Object | Should -Be @('email', 'identity')
        Should -Invoke Invoke-LdoDefenderHuntingQuery -Times $expected -Exactly -ParameterFilter { $Timespan -eq 'P7D' }
    }

    It 'reports a query that fails, and still counts the others' {
        Mock Invoke-LdoDefenderHuntingQuery { throw 'Query exceeded the allowed resources' } -ParameterFilter {
            $Query.StartsWith('let sprayers = IdentityLogonEvents')
        }

        $counted = & $script (Join-Path $rules 'identity') -WarningVariable warned -WarningAction SilentlyContinue

        $failed = $counted | Where-Object Rule -EQ 'sign-in-after-password-spray'
        $failed.Alerts | Should -BeNullOrEmpty
        $failed.Error | Should -Be 'Query exceeded the allowed resources'
        $warned | Should -HaveCount 1
        ($counted | Where-Object { $null -ne $_.Alerts }).Count | Should -Be (@($counted).Count - 1)
    }

    It 'stops before any query when there is no token' {
        Mock Get-LdoGraphToken { throw 'Run Connect-AzAccount to login.' }

        { & $script (Join-Path $rules 'identity') } | Should -Throw '*Connect-AzAccount*'
        Should -Invoke Invoke-LdoDefenderHuntingQuery -Times 0 -Exactly
    }

    It 'refuses a time span that is not days or hours' {
        { & $script -Timespan '30 days' } | Should -Throw '*Timespan*'
    }
}
