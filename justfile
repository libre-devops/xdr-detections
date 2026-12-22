# Detection engineering for Microsoft Defender XDR, as code. Run `just` to list the recipes.
#
# Needs uv (which runs ldo and the Python scripts), PowerShell 7.4 or later (which runs
# LibreDevOpsHelpers and the PowerShell scripts), Terraform, and Podman or Docker for the Kusto
# emulator. Each recipe is plain commands, so the same justfile runs in sh on Linux and macOS and
# in PowerShell on Windows.

set windows-shell := ["pwsh", "-NoLogo", "-NoProfile", "-Command"]

# The ldo that checks and tests the rules, a release from PyPI (Renovate moves it), run by uv without installing it.
ldo := "uvx --from libre-devops-helpers==0.19.0 ldo"

# Microsoft's Kusto emulator, pinned by digest (Renovate moves it), on this machine's port.
emulator_image := "mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest@sha256:d3ac2120f5c1bec7144dc585d4f586f28e4f1c46211303ac5d4f356868c714f0"
emulator_port := env("KUSTO_PORT", "8080")

# The rule and exclusion schemas of the module version terraform/main.tf pins, as `terraform init` fetched them.
schema := "terraform/.terraform/modules/detection_rules/schema/custom-detection.schema.json"
exclusion_schema := "terraform/.terraform/modules/detection_rules/schema/exclusions.schema.json"

# List the recipes.
default:
    @just --list --unsorted

# Everything CI checks: the YAML, the KQL, the rules' and hunts' tests in the emulator, the Terraform, and the PowerShell.
check: lint gate test test-hunts terraform pwsh-check

# Early validation with ldo, offline but for fetching Defender's list of action types: YAML that Terraform reads differently, each rule against the module's schema and this repository's metadata schema, each hunt and exclusion against its own, each continuous rule against the limits for running continuously, each ActionType a rule or hunt compares, each exclusion against the rules, the catalogue and coverage pages in step, and every pin of the module the same version.
lint: init
    uv run --script scripts/bump_module.py --check
    {{ ldo }} yaml check rules hunts tests templates exclusions coverage --strict
    {{ ldo }} yaml check rules templates/rule.yaml --strict --schema {{ schema }}
    {{ ldo }} yaml check rules templates/rule.yaml --strict --schema schema/rule-metadata.schema.json
    {{ ldo }} yaml check hunts templates/hunt.yaml --strict --schema schema/hunt.schema.json
    {{ ldo }} yaml check exclusions templates/exclusion.yaml --strict --schema {{ exclusion_schema }}
    {{ ldo }} yaml check coverage/plan.yaml --strict --schema schema/coverage.schema.json
    uv run --script scripts/detections_check.py --ldo "{{ ldo }}" -- rules hunts --exclusions exclusions
    uv run --script scripts/catalogue.py --ldo "{{ ldo }}" --check

# Early validation with LibreDevOpsHelpers, offline: its detection gate (the YAML, the schema, each query parsed as KQL, and each continuous rule against the limits for running continuously).
gate: init
    pwsh -NoLogo -NoProfile -File scripts/Test-DetectionRule.ps1 -SchemaPath {{ schema }}

# Test each rule against its cases in the emulator, as it is deployed, with the exclusions in force. Options pass to ldo: just test --case "NAME", just test -o json.
[positional-arguments]
[unix]
test *args: emulator
    {{ ldo }} xdr detections test rules --tests tests --exclusions exclusions --engine http://localhost:{{ emulator_port }} "$@"

# The same on Windows, where PowerShell passes the options on (a case's name has spaces).
[positional-arguments]
[script("pwsh", "-NoLogo", "-NoProfile")]
[windows]
test *args: emulator
    {{ ldo }} xdr detections test rules --tests tests --exclusions exclusions --engine http://localhost:{{ emulator_port }} @args

# Test each hunt against its cases in the emulator. Options pass to ldo: just test-hunts --case "NAME".
[positional-arguments]
[unix]
test-hunts *args: emulator
    {{ ldo }} xdr hunts test hunts --tests tests/hunts --engine http://localhost:{{ emulator_port }} "$@"

# The same on Windows.
[positional-arguments]
[script("pwsh", "-NoLogo", "-NoProfile")]
[windows]
test-hunts *args: emulator
    {{ ldo }} xdr hunts test hunts --tests tests/hunts --engine http://localhost:{{ emulator_port }} @args

# Run a hunt in the tenant's advanced hunting, signed in with a profile that has ThreatHunting.Read.All: just hunt hunts/endpoint/rare-parent-of-shell.yaml
hunt file *args:
    {{ ldo }} yaml get {{ file }} query | {{ ldo }} xdr hunt {{ args }}

# Count the alerts each rule would have raised in the tenant over 30 days, after Connect-AzAccount: just measure rules/email
measure *paths:
    pwsh -NoLogo -NoProfile -Command "& ./scripts/Measure-DetectionRule.ps1 {{ paths }} | Format-Table -AutoSize"

# Start a rule and its tests from the templates: just new endpoint my-rule-name
new category name:
    uv run --script scripts/new_rule.py {{ category }} {{ name }}

# Start a hunt and its tests from the templates: just new-hunt endpoint my-hunt-name
new-hunt category name:
    uv run --script scripts/new_rule.py {{ category }} {{ name }} --hunt

# Write docs/rules.md and docs/hunts.md, the catalogues of rules and hunts, and docs/coverage.md and docs/attack-navigator.json, their ATT&CK coverage beside coverage/plan.yaml.
catalogue:
    uv run --script scripts/catalogue.py --ldo "{{ ldo }}"

# Move every pin of the Terraform module (terraform/main.tf, the schema line at the top of each rule and exclusion, and the docs) to the Registry's newest version, or to the one given: just bump 4.1.2
bump version="":
    uv run --script scripts/bump_module.py {{ version }}

# Write coverage/attack-enterprise.json from an Enterprise ATT&CK version, for the coverage check: just attack 20.1
attack version:
    uv run --script scripts/attack.py {{ version }}

# Start the Kusto emulator unless it is answering, and wait for it.
emulator:
    uv run --script scripts/emulator.py start --image {{ emulator_image }} --port {{ emulator_port }}

# Stop the Kusto emulator.
emulator-stop:
    uv run --script scripts/emulator.py stop

# Show the licence of Microsoft's emulator, which starting it accepts.
emulator-licence:
    uv run --script scripts/emulator.py licence --image {{ emulator_image }}

# Check the Terraform: its format, that it is valid, and the house rules in terraform/tests.
terraform: init
    terraform -chdir=terraform fmt -check -recursive
    terraform -chdir=terraform validate
    terraform -chdir=terraform test

# Check the repository's own PowerShell: PSScriptAnalyzer with PSScriptAnalyzerSettings.psd1, then the Pester tests.
pwsh-check: init
    pwsh -NoLogo -NoProfile -File scripts/Test-PowerShell.ps1

# Format the Terraform.
fmt:
    terraform -chdir=terraform fmt -recursive

# Fetch the module and the provider, without the remote state (a plan needs that: see docs/deploying.md).
init:
    terraform -chdir=terraform init -backend=false -input=false
