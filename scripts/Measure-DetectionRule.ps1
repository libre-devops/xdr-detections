#Requires -Version 7.4
<#
.SYNOPSIS
    Counts the alerts each rule would have raised in the tenant over the last 30 days.

.DESCRIPTION
    The tests prove a rule tells the attack from its lookalikes; only the tenant's own data shows
    how often it would fire. This runs each rule's query in advanced hunting as it is deployed,
    with the exclusions in force appended (Get-LdoDetectionRuleQuery), through LibreDevOpsHelpers'
    Invoke-LdoDefenderHuntingQuery, with a summarize added to its end so only the count comes
    back: the number the pull request template asks for. It only reads.

    Sign in first with Connect-AzAccount, as an identity whose Microsoft Graph token carries
    ThreatHunting.Read.All: docs/powershell.md says how. A rule whose query fails, such as one too
    heavy for 30 days, is reported with a warning, and the others are still counted.

.PARAMETER Path
    Rule files, or folders of them. Defaults to every rule.

.PARAMETER ExclusionPath
    Exclusion files, or folders of them, applied as Terraform applies them. Defaults to the
    repository's exclusions folder; give an empty list (-ExclusionPath @()) to count a query as
    written.

.PARAMETER Timespan
    How far back to look, as an ISO 8601 duration of days or hours. Defaults to P30D, the 30
    days advanced hunting keeps.

.EXAMPLE
    ./scripts/Measure-DetectionRule.ps1 ./rules/endpoint/event-log-cleared.yaml

.EXAMPLE
    ./scripts/Measure-DetectionRule.ps1 ./rules/email -Timespan P7D | Sort-Object Alerts -Descending

.OUTPUTS
    One object per rule: Rule, Category, Alerts, First and Last (when the first and the last of
    those alerts would have been), and Error when its query failed.
#>
[CmdletBinding(PositionalBinding = $false)]
[OutputType([pscustomobject])]
param(
    [Parameter(ValueFromRemainingArguments)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Path = @(Join-Path $PSScriptRoot '..' 'rules'),

    [AllowEmptyCollection()]
    [string[]]$ExclusionPath = @(Join-Path $PSScriptRoot '..' 'exclusions'),

    [ValidatePattern('^P(\d+D|T\d+H)$')]
    [string]$Timespan = 'P30D'
)

$ErrorActionPreference = 'Stop'

& (Join-Path $PSScriptRoot 'Import-LibreDevOpsHelpers.ps1')

# Every rule returns Timestamp, which Defender needs, so the count can say when the alerts fell.
$summary = '| summarize Alerts = count(), First = min(Timestamp), Last = max(Timestamp)'

$files = foreach ($item in $Path) {
    if (Test-Path -LiteralPath $item -PathType Container) {
        Get-ChildItem -LiteralPath $item -Recurse -File -Include '*.yaml', '*.yml'
    }
    else {
        Get-Item -LiteralPath $item
    }
}

# Fail once, before the first query, when the session cannot get a token, rather than once a rule.
$null = Get-LdoGraphToken

# Each query as Defender runs it: an exclusion file with a problem stops here, at its line and column.
$excluded = @($ExclusionPath | Where-Object { Test-Path -LiteralPath $_ })
$deployed = @(Get-LdoDetectionRuleQuery -Path @($files | Sort-Object -Property FullName | ForEach-Object FullName) -ExclusionPath $excluded)

foreach ($rule in $deployed) {
    $file = Get-Item -LiteralPath $rule.File
    $query = $rule.Query
    $told = if ($rule.Excluded) { ', with its exclusions' } else { '' }
    Write-Information "Counting $($file.BaseName)'s alerts over $Timespan$told."
    $counted = [ordered]@{
        Rule = $file.BaseName
        Category = $file.Directory.Name
        Alerts = $null
        First = $null
        Last = $null
        Error = $null
    }
    try {
        $row = @(Invoke-LdoDefenderHuntingQuery -Query ($query.TrimEnd() + "`n" + $summary) -Timespan $Timespan)[0]
        $counted.Alerts = [long]$row.Alerts
        $counted.First = $row.First
        $counted.Last = $row.Last
    }
    catch {
        $counted.Error = $_.Exception.Message
        Write-Warning "$($file.BaseName): its query failed: $($counted.Error)"
    }
    [pscustomobject]$counted
}
