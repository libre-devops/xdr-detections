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

    Nothing signs in unless -Remote is given. With it, each query also runs in the tenant's
    advanced hunting over the last hour, as the module does before it creates or changes a rule,
    which proves the tables and columns against the tenant's own schema.

.PARAMETER Path
    The folder of rules. Defaults to the repository's rules folder.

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
