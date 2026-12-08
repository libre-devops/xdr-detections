# Detection engineering for Microsoft Defender XDR, as code. Run `just` to list the recipes.
#
# Needs uv (which runs ldo and the scripts), Terraform, and Podman or Docker for the Kusto
# emulator. Each recipe is plain commands, so the same justfile runs in sh on Linux and macOS and
# in PowerShell on Windows.

set windows-shell := ["pwsh", "-NoLogo", "-NoProfile", "-Command"]

# The ldo that checks and tests the rules, run by uv without installing it.
ldo := "uvx --from git+https://github.com/libre-devops/ldo-cli@8224f7d9bf69a16cbbe676455d0e22c8fc6f801b ldo"

# Microsoft's Kusto emulator, pinned by digest (Renovate moves it), on this machine's port.
emulator_image := "mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest@sha256:d3ac2120f5c1bec7144dc585d4f586f28e4f1c46211303ac5d4f356868c714f0"
emulator_port := env("KUSTO_PORT", "8080")

# The rule schema of the module version terraform/main.tf pins, as `terraform init` fetched it.
schema := "terraform/.terraform/modules/detection_rules/schema/custom-detection.schema.json"

# List the recipes.
default:
    @just --list --unsorted

# Everything CI checks: the YAML, the rules' tests in the emulator, and the Terraform.
check: lint test terraform

# Check rules and tests for YAML that Terraform reads differently, and each rule against the module's schema.
lint: init
    {{ ldo }} yaml check rules tests templates --strict
    {{ ldo }} yaml check rules templates/rule.yaml --strict --schema {{ schema }}
    uv run --script scripts/catalogue.py --ldo "{{ ldo }}" --check

# Test each rule against its cases in the emulator. Options pass to ldo: just test --case "NAME", just test -o json.
[positional-arguments]
[unix]
test *args: emulator
    {{ ldo }} xdr detections test rules --tests tests --engine http://localhost:{{ emulator_port }} "$@"

# The same on Windows, where PowerShell passes the options on (a case's name has spaces).
[positional-arguments]
[script("pwsh", "-NoLogo", "-NoProfile")]
[windows]
test *args: emulator
    {{ ldo }} xdr detections test rules --tests tests --engine http://localhost:{{ emulator_port }} @args

# Start a rule and its tests from the templates: just new endpoint my-rule-name
new category name:
    uv run --script scripts/new_rule.py {{ category }} {{ name }}

# Write docs/rules.md, the catalogue of rules and their ATT&CK coverage.
catalogue:
    uv run --script scripts/catalogue.py --ldo "{{ ldo }}"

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

# Format the Terraform.
fmt:
    terraform -chdir=terraform fmt -recursive

# Fetch the module and the provider, without the remote state (a plan needs that: see docs/deploying.md).
init:
    terraform -chdir=terraform init -backend=false -input=false
