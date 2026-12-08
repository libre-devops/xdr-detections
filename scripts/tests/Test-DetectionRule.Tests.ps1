#Requires -Version 7.4
# The gate runs for real here, Kusto.Language and all, on copies of a rule in Pester's TestDrive:
# one as written, and one with each kind of mistake the gate is there to stop.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares what BeforeAll sets with the It blocks, which the analyser cannot see.')]
param()

BeforeAll {
    $script = Join-Path $PSScriptRoot '..' 'Test-DetectionRule.ps1'
    $repository = Join-Path $PSScriptRoot '..' '..'
    $rule = Join-Path $repository 'rules' 'endpoint' 'event-log-cleared.yaml'
    $schema = Join-Path $repository 'terraform' '.terraform' 'modules' 'detection_rules' 'schema' 'custom-detection.schema.json'
    if (-not (Test-Path -LiteralPath $schema)) {
        throw "No schema at $($schema): run 'just init' first."
    }

    function New-RuleFolder {
        # A folder holding the rule, changed by one replacement: the category folder and all.
        param([string]$Name, [string]$Find, [string]$Replace)
        $folder = Join-Path $TestDrive $Name
        $category = New-Item -ItemType Directory -Path (Join-Path $folder 'endpoint') -Force
        $text = Get-Content -LiteralPath $rule -Raw
        if ($Find) {
            $text = $text.Replace($Find, $Replace)
        }
        Set-Content -LiteralPath (Join-Path $category 'event-log-cleared.yaml') -Value $text -NoNewline
        $folder
    }
}

Describe 'Test-DetectionRule' {
    It 'passes a rule as it is written' {
        $folder = New-RuleFolder -Name 'as-written'
        { & $script -Path $folder -SchemaPath $schema *> $null } | Should -Not -Throw
    }

    It 'stops on a query that does not parse as KQL' {
        $folder = New-RuleFolder -Name 'misspelt-operator' -Find '  | where (' -Replace '  | wher ('
        { & $script -Path $folder -SchemaPath $schema *> $null } | Should -Throw '*1 of 1 rule file(s) failed*'
    }

    It 'stops on a rule the module schema refuses' {
        $folder = New-RuleFolder -Name 'bad-status' -Find 'status: enabled' -Replace 'status: paused'
        { & $script -Path $folder -SchemaPath $schema *> $null } | Should -Throw '*1 of 1 rule file(s) failed*'
    }
}
