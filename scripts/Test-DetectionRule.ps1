#Requires -Version 7.4
<#
.SYNOPSIS
    Checks every rule through LibreDevOpsHelpers' detection gate: the YAML, the module's schema,
    and each query parsed as KQL, offline.

.DESCRIPTION
    Runs Invoke-LdoDetectionGate, the gate the Terraform module's own repository runs, over the
    rules. Each query is parsed by Kusto.Language, the library behind Defender's own query editor,
    which names a mistake the emulator would only call an invalid request. Kusto.Language is .NET
    code loaded into this process, so Import-KustoLanguage.ps1 pins it by version and SHA-256:
    what is loaded cannot change without a pull request.

    Then Test-LdoDetectionRule checks each ActionType a rule or hunt compares against Defender's
    list of each table's action types, which `just lint` fetches into .cache/ (without it, this is
    skipped with a warning), and each exclusion against the rules and the calendar, as ldo does
    in `just lint`.

    Nothing signs in unless -Remote is given. With it, each query also runs in the tenant's
    advanced hunting over the last hour, as the module does before it creates or changes a rule,
    which proves the tables and columns against the tenant's own schema.

.PARAMETER Path
    The folder of rules. Defaults to the repository's rules folder.

.PARAMETER HuntPath
    The folder of hunts, whose action types are checked too. Defaults to the repository's hunts
    folder when -Path is left to its default: with another -Path, only those rules are checked
    unless this is given.

.PARAMETER ActionTypePath
    Defender's list of each table's action types. Defaults to the copy `just lint` fetches, with
    schema/action-types-extra.yaml beside it when both exist, as `just lint` reads them.

.PARAMETER ExclusionPath
    The exclusions, checked against the rules. Defaults to the repository's exclusions folder
    when -Path is left to its default: an exclusion names rules from the whole repository, so
    with another -Path they are checked only when this is given.

.PARAMETER SchemaPath
    The module's rule schema, which `just init` fetches. Without it, the schema is not checked.

.PARAMETER Remote
    Also run each query in the tenant. Needs a Microsoft Graph token with ThreatHunting.Read.All:
    docs/powershell.md says how to sign in for one.

.EXAMPLE
    ./scripts/Test-DetectionRule.ps1 -SchemaPath ./terraform/.terraform/modules/detection_rules/schema/custom-detection.schema.json

.EXAMPLE
    ./scripts/Test-DetectionRule.ps1 -Path ./rules/email -Remote

.OUTPUTS
    None. Throws when a rule fails, so a build stops.
#>
[CmdletBinding()]
[OutputType([void])]
param(
    [ValidateNotNullOrEmpty()]
    [string]$Path = (Join-Path $PSScriptRoot '..' 'rules'),

    [string]$HuntPath = (Join-Path $PSScriptRoot '..' 'hunts'),

    [string[]]$ActionTypePath = @(Join-Path $PSScriptRoot '..' '.cache' 'action-types.json'),

    [string[]]$ExclusionPath = @(Join-Path $PSScriptRoot '..' 'exclusions'),

    [string]$SchemaPath,

    [switch]$Remote
)

$ErrorActionPreference = 'Stop'

& (Join-Path $PSScriptRoot 'Import-LibreDevOpsHelpers.ps1')
Set-LdoLogFormat -Format Text
& (Join-Path $PSScriptRoot 'Import-KustoLanguage.ps1')

Clear-LdoFinding
$gate = @{ Path = $Path; Remote = $Remote }
if ($SchemaPath) {
    $gate.SchemaPath = $SchemaPath
}
try {
    Invoke-LdoDetectionGate @gate
}
catch {
    # Each rule's verdict in one place, so the failures are not lost among the passes.
    Show-LdoFindingsSummary
    throw
}

# Some of the rules: the hunts and the exclusions only when asked for, as each names its own.
if ($PSBoundParameters.ContainsKey('Path')) {
    if (-not $PSBoundParameters.ContainsKey('HuntPath')) { $HuntPath = $null }
    if (-not $PSBoundParameters.ContainsKey('ExclusionPath')) { $ExclusionPath = @() }
}
$listed = @($ActionTypePath | Where-Object { Test-Path -LiteralPath $_ })
if (-not $listed) {
    Write-Warning 'Checking without the action types: run just lint, which fetches the list into .cache/.'
}
elseif (-not $PSBoundParameters.ContainsKey('ActionTypePath')) {
    # The values Defender's list lacks, as `just lint` adds them: only beside the list, since on
    # its own a table's few extra values would read as all it has.
    $extra = Join-Path $PSScriptRoot '..' 'schema' 'action-types-extra.yaml'
    if (Test-Path -LiteralPath $extra) {
        $listed += $extra
    }
}
$checked = @(@($Path, $HuntPath) | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
$excluded = @($ExclusionPath | Where-Object { Test-Path -LiteralPath $_ })
$errors = @(Test-LdoDetectionRule -Path $checked -ActionTypePath $listed -ExclusionPath $excluded | Where-Object Severity -EQ 'error')
if ($errors) {
    throw "$($errors.Count) problem(s) with the action types or the exclusions: see each above."
}
