#Requires -Version 7.4
<#
.SYNOPSIS
    Checks each continuous (NRT) rule's query against the limits Microsoft documents for running
    a custom detection continuously, offline.

.DESCRIPTION
    A rule whose frequency is PT0S runs continuously: Defender checks each event as it arrives, in
    near real time, rather than querying on a schedule. Only a query that can be run on one event
    at a time may run so, and Microsoft documents the limits in "Create and manage custom
    detection rules" (Queries you can run continuously):

    - one table, from the list of tables that support it;
    - only the operators and functions listed in "Supported KQL features" for Azure Monitor
      transformations, so no summarize, join, union, mv-expand or externaldata, and no has_any,
      has_all or in~;
    - no comments;
    - a regular expression written as a quoted string ("\\A" for \A).

    This script reads each continuous rule's query with Kusto.Language and names everything
    outside those limits at its line and column in the rule's file, so the rule is rewritten, or
    put on a schedule, before Defender refuses it. The Terraform module checks part of the same
    when it plans (the table, joins, unions, externaldata and comments); this checks every limit,
    before the pull request.

.PARAMETER Path
    The folder of rules, or one rule. Defaults to the repository's rules folder.

.PARAMETER PassThru
    Return each problem (Rule, Line, Column, Problem) instead of throwing when there is one.

.EXAMPLE
    ./scripts/Test-ContinuousRule.ps1

.EXAMPLE
    ./scripts/Test-ContinuousRule.ps1 -Path ./rules/endpoint -PassThru | Format-Table -AutoSize

.OUTPUTS
    None; with -PassThru, each problem. Without -PassThru it throws when there is a problem, so a
    build stops.
#>
[CmdletBinding()]
[OutputType([void], [pscustomobject])]
param(
    [ValidateNotNullOrEmpty()]
    [string]$Path = (Join-Path $PSScriptRoot '..' 'rules'),

    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

# Microsoft's lists, as https://learn.microsoft.com/defender-xdr/custom-detection-rules and
# https://learn.microsoft.com/azure/azure-monitor/essentials/data-collection-transformations-structure
# give them in December 2026. Defender's tables only: this repository reads none of Sentinel's.
$script:Tables = @(
    'AlertEvidence', 'CloudAppEvents', 'DeviceEvents', 'DeviceFileCertificateInfo', 'DeviceFileEvents',
    'DeviceImageLoadEvents', 'DeviceLogonEvents', 'DeviceNetworkEvents', 'DeviceNetworkInfo', 'DeviceInfo',
    'DeviceProcessEvents', 'DeviceRegistryEvents', 'EmailAttachmentInfo', 'EmailEvents',
    'EmailPostDeliveryEvents', 'EmailUrlInfo', 'IdentityDirectoryEvents', 'IdentityLogonEvents',
    'IdentityQueryEvents', 'UrlClickEvents'
)
$script:Operators = @('where', 'extend', 'project', 'parse', 'parse-kv', 'project-away', 'project-rename')
$script:Functions = @(
    # Bitwise and conversion.
    'binary_and', 'binary_or', 'binary_not', 'binary_shift_left', 'binary_shift_right', 'binary_xor',
    'tobool', 'todatetime', 'todouble', 'toreal', 'toguid', 'tohex', 'toint', 'tolong', 'tostring', 'totimespan',
    # Dates and times.
    'ago', 'datetime_add', 'datetime_diff', 'datetime_part', 'dayofmonth', 'dayofweek', 'dayofyear',
    'endofday', 'endofmonth', 'endofweek', 'endofyear', 'getmonth', 'monthofyear', 'getyear', 'hourofday',
    'make_datetime', 'make_timespan', 'now', 'startofday', 'startofmonth', 'startofweek', 'startofyear',
    'weekofyear',
    # Dynamic values and arrays, and addresses.
    'array_concat', 'array_length', 'bag_merge', 'bag_remove_keys', 'pack', 'pack_all', 'pack_array',
    'parse_json', 'parse_xml', 'zip', 'ipv4_is_in_range', 'ipv4_is_match', 'ipv4_is_private', 'parse_ipv4',
    'parse_ipv6',
    # Arithmetic and conditions.
    'abs', 'bin', 'floor', 'ceiling', 'exp', 'exp10', 'exp2', 'isfinite', 'isinf', 'isnan', 'log', 'log10',
    'log2', 'pow', 'round', 'sign', 'case', 'iif', 'max_of', 'min_of',
    # Strings and types.
    'base64_encodestring', 'base64_decodestring', 'countof', 'extract', 'extract_all', 'indexof', 'isempty',
    'isnotempty', 'replace', 'split', 'strcat', 'strcat_delim', 'strlen', 'substring', 'tolower', 'toupper',
    'hash_sha256', 'gettype', 'isnotnull', 'isnull', 'columnifexists'
)
# Kusto's operators that are not on the list, and what to write instead.
$script:Instead = @{
    'has_any' = 'has ... or has ...'
    'has_all' = 'has ... and has ...'
    'in~' = '=~ ... or =~ ..., or tolower(...) in (...)'
    '!in~' = '!~ ... and !~ ..., or tolower(...) !in (...)'
    'hasprefix' = 'startswith'
    '!hasprefix' = '!startswith'
    'hasprefix_cs' = 'startswith_cs'
    '!hasprefix_cs' = '!startswith_cs'
    'hassuffix' = 'endswith'
    '!hassuffix' = '!endswith'
    'hassuffix_cs' = 'endswith_cs'
    '!hassuffix_cs' = '!endswith_cs'
    'between' = '>= ... and <= ...'
    '!between' = '< ... or > ...'
}
# EmailEvents runs continuously without these two columns.
$script:EmailColumns = @('LatestDeliveryLocation', 'LatestDeliveryAction')

function Get-QueryBlock {
    # Where a rule's query is in its file when it is a literal block (query: |), as every rule
    # here is: the line of its query key and the block's indent. Nothing when it is written
    # another way.
    [OutputType([int[]])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)

    $lines = $Text -split '\r\n|\r|\n'
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -notmatch '^query:[ \t]*\|[-+0-9]*[ \t]*$') {
            continue
        }
        for ($j = $i + 1; $j -lt $lines.Count; $j++) {
            if ($lines[$j].Trim()) {
                return , [int[]]@(($i + 1), ($lines[$j].Length - $lines[$j].TrimStart(' ').Length))
            }
        }
    }
    return $null
}

function Get-QueryPlace {
    # The rule file's line and column of the character Offset into its query; for a query that is
    # not a literal block, its line and position in the query instead.
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Query,
        [Parameter(Mandatory)][int]$Offset,
        [int[]]$Block
    )

    $before = $Query.Substring(0, [Math]::Min($Offset, $Query.Length))
    $line = $before.Split("`n").Count
    $position = $before.Length - $before.LastIndexOf("`n")
    if ($Block) {
        return [pscustomobject]@{ Line = $Block[0] + $line; Column = $Block[1] + $position; InQuery = '' }
    }
    return [pscustomobject]@{ Line = $null; Column = $null; InQuery = " (line $line, position $position of the query)" }
}

function New-Problem {
    # A problem found Offset characters into the query.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'It builds an object and changes nothing.')]
    [OutputType([pscustomobject])]
    param([int]$Offset, [string]$Problem)

    [pscustomobject]@{ Offset = $Offset; Problem = $Problem }
}

function Find-SourceProblem {
    # The query must start with its one table, from the list, and read nothing else.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][object[]]$Nodes)

    foreach ($let in @($Nodes | Where-Object { $_ -is [Kusto.Language.Syntax.LetStatement] })) {
        New-Problem $let.TextStart 'let: a continuous rule starts with its one table, so write the value into the query instead'
    }
    $statement = @($Nodes | Where-Object { $_ -is [Kusto.Language.Syntax.ExpressionStatement] })[0]
    $first = if ($statement) { $statement.GetFirstToken() }
    if ($first -and $first.Text -notin $script:Tables) {
        New-Problem $first.TextStart "$($first.Text) is not one of the tables a continuous rule can read: put the rule on a schedule (frequency: PT1H) instead"
    }
}

function Find-OperatorProblem {
    # Only the tabular operators and functions on the list, and none of the scalar operators off it.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][object[]]$Nodes, [Parameter(Mandatory)][object[]]$Tokens)

    foreach ($node in $Nodes) {
        if ($node -is [Kusto.Language.Syntax.QueryOperator]) {
            $name = $node.GetFirstToken().Text
            if ($name -notin $script:Operators) {
                New-Problem $node.TextStart "$name is not one of the operators a continuous rule may use: $($script:Operators -join ', ')"
            }
        }
        elseif ($node -is [Kusto.Language.Syntax.FunctionCallExpression] -and $node.Name.SimpleName -notin $script:Functions) {
            New-Problem $node.TextStart "$($node.Name.SimpleName)() is not one of the functions a continuous rule may use"
        }
    }
    foreach ($token in $Tokens) {
        $instead = $script:Instead[$token.Text]
        if ($instead -and "$($token.Kind)".EndsWith('Keyword')) {
            New-Problem $token.TextStart "$($token.Text) is not one of the operators a continuous rule may use: write $instead instead"
        }
    }
}

function Find-TextProblem {
    # No comments, each regular expression a quoted string, and not EmailEvents' two latest columns.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][object[]]$Tokens, [string]$Table)

    for ($i = 0; $i -lt $Tokens.Count; $i++) {
        $token = $Tokens[$i]
        $comment = $token.Trivia.IndexOf('//')
        if ($comment -ge 0) {
            New-Problem ($token.TriviaStart + $comment) 'a continuous rule may hold no comments: say it in the rule''s description instead'
        }
        $next = if ($i + 1 -lt $Tokens.Count) { $Tokens[$i + 1] }
        if ("$($token.Kind)" -eq 'MatchesRegexKeyword' -and $next -and "$($next.Kind)" -ne 'StringLiteralToken') {
            New-Problem $next.TextStart 'a continuous rule''s regular expression is written in the query, as a quoted string'
        }
        elseif ("$($token.Kind)" -eq 'MatchesRegexKeyword' -and $next -and $next.Text -match '^[hH]?@') {
            New-Problem $next.TextStart 'write the regular expression quoted, each backslash doubled ("\\d" for \d), not verbatim (@"..."), as Microsoft asks of a continuous rule'
        }
        if ($Table -eq 'EmailEvents' -and "$($token.Kind)" -eq 'IdentifierToken' -and $token.Text -in $script:EmailColumns) {
            New-Problem $token.TextStart "a continuous rule cannot read EmailEvents' $($token.Text)"
        }
    }
}

function Find-ContinuousProblem {
    # Everything in a query that a continuous rule may not do, each with the character it starts at.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Query)

    $code = [Kusto.Language.KustoCode]::Parse($Query)
    $nodes = [System.Collections.Generic.List[object]]::new()
    $tokens = [System.Collections.Generic.List[object]]::new()
    $code.Syntax.WalkElements([System.Action[Kusto.Language.Syntax.SyntaxElement]] { param($element) $nodes.Add($element) })
    $code.Syntax.WalkTokens([System.Action[Kusto.Language.Syntax.SyntaxToken]] { param($token) $tokens.Add($token) })
    $table = @($tokens | Where-Object { "$($_.Kind)" -eq 'IdentifierToken' } | Select-Object -First 1).Text

    @(
        Find-SourceProblem -Nodes $nodes
        Find-OperatorProblem -Nodes $nodes -Tokens $tokens
        Find-TextProblem -Tokens $tokens -Table $table
    ) | Sort-Object Offset
}

function Test-RuleFile {
    # Each problem in one rule, if it runs continuously, placed in its file and logged.
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][System.IO.FileInfo]$File)

    $rule = [System.IO.Path]::GetRelativePath((Get-Location).ProviderPath, $File.FullName)
    try {
        $frequency = @(Get-LdoYamlValue -Path $File.FullName -Field frequency)[0]
        $query = @(Get-LdoYamlValue -Path $File.FullName -Field query)[0]
    }
    catch {
        Write-LdoLog -Level WARN -Message "Continuous rules: ${rule}: not checked, since it cannot be read: $($_.Exception.Message)"
        return
    }
    if ("$frequency".ToUpperInvariant() -ne 'PT0S') {
        return
    }
    $script:checked++
    $block = Get-QueryBlock -Text (Get-Content -LiteralPath $File.FullName -Raw)
    foreach ($found in @(Find-ContinuousProblem -Query $query)) {
        $place = Get-QueryPlace -Query $query -Offset $found.Offset -Block $block
        $where = if ($place.Line) { "${rule}:$($place.Line):$($place.Column)" } else { $rule }
        Write-LdoLog -Level ERROR -Message "Continuous rule: ${where}: $($found.Problem)$($place.InQuery)"
        [pscustomobject]@{ Rule = $rule; Line = $place.Line; Column = $place.Column; Problem = $found.Problem }
    }
}

& (Join-Path $PSScriptRoot 'Import-LibreDevOpsHelpers.ps1')
Set-LdoLogFormat -Format Text
& (Join-Path $PSScriptRoot 'Import-KustoLanguage.ps1')

$script:checked = 0
$files = Get-ChildItem -Path $Path -Recurse -File | Where-Object { $_.Extension -in '.yaml', '.yml' } | Sort-Object FullName
$problems = @(foreach ($file in $files) { Test-RuleFile -File $file })

if ($PassThru) {
    return $problems
}
if ($problems.Count -gt 0) {
    throw "Continuous rules: $($problems.Count) problem(s) in $script:checked continuous rule(s). Rewrite the query within the limits, or put the rule on a schedule (frequency: PT1H)."
}
Write-LdoLog -Level SUCCESS -Message "Continuous rules: all $script:checked within the limits for running continuously."
