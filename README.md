<div align="center">

<a href="https://libredevops.org">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
    <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="320">
  </picture>
</a>

# XDR Detections

Microsoft Defender XDR custom detection rules as code: written in YAML by analysts, tested
offline, deployed with Terraform.

[![CI](https://github.com/libre-devops/xdr-detections/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/xdr-detections/actions/workflows/ci.yml)
[![Terraform module](https://img.shields.io/badge/module-xdr--custom--detection--rules-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/modules/libre-devops/xdr-custom-detection-rules/msgraph/latest)
[![Tested with ldo](https://img.shields.io/badge/tested%20with-ldo-1793D1)](https://github.com/libre-devops/ldo-cli)
[![LibreDevOpsHelpers](https://img.shields.io/powershellgallery/v/LibreDevOpsHelpers?label=LibreDevOpsHelpers&logo=powershell&logoColor=white&color=5391FE)](https://www.powershellgallery.com/packages/LibreDevOpsHelpers)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

</div>

---

A worked example of detection engineering as code, for a security operations team whose
analysts write the detections. Each rule is one YAML file, with the rows it must alert on and the
lookalikes it must stay quiet on beside it, and every pull request runs them in Microsoft's Kusto
emulator. No tenant is needed to know a rule works, and nothing reaches the tenant without its
tests passing and a reviewer's approval.

The rules are deployed by the
[xdr-custom-detection-rules](https://github.com/libre-devops/terraform-msgraph-xdr-custom-detection-rules)
Terraform module, and checked by the Libre DevOps tools: [ldo](https://github.com/libre-devops/ldo-cli),
the command line, and [LibreDevOpsHelpers](https://github.com/libre-devops/powershell-helpers),
the PowerShell module.

---

## How it works

We use the helpers for early validation, the Docker container as a Kusto engine, and Terraform as a
state engine:

```mermaid
flowchart LR
    rule["A rule and its tests,<br/>in YAML"] --> early["Early validation<br/>LibreDevOpsHelpers and ldo:<br/>YAML, schema, KQL,<br/>continuous limits"]
    early --> kusto["Kusto engine<br/>Microsoft's emulator,<br/>in a Docker container:<br/>each case run"]
    kusto --> state["State engine<br/>Terraform: plan, review,<br/>approve, apply"]
    state --> defender(["Defender XDR"])
```

Each stops a change before the next: a query that does not parse never reaches the emulator, and a
rule that misses its attack never reaches the tenant.
[How it works, end to end](docs/how-it-works.md) walks through the whole process, with the CLI, the
helpers and Terraform, continuous (NRT) rules, and what the repository does for enterprise
readiness.

```text
rules/<category>/<rule>.yaml    the rule: its query, its alert, ATT&CK and the entities   deployed
tests/<category>/<rule>.yaml    its cases: rows in, alert or no alert out                 tested
hunts/<category>/<hunt>.yaml    a hunt: a question for the whole estate, run by hand        tested
tests/hunts/<category>/...      its cases: rows in, rows or none out                        tested
schema/hunt.schema.json         what a hunt file holds
terraform/                      turns each rule file into a Defender rule, through
                                libre-devops/xdr-custom-detection-rules/msgraph 4.0.0
scripts/                        the emulator, the catalogue, and the PowerShell that runs
                                LibreDevOpsHelpers
```

## What is checked

| Check | What it catches | Run it with |
| ----- | --------------- | ----------- |
| YAML | broken YAML, and values Terraform reads differently from what was meant (`on`, `yes`, dates), with line and column | `just lint` (ldo) |
| Schema | a misspelt key in a rule, a value the module does not allow, a missing field, with line, column and the key meant; and the same for each hunt against `schema/hunt.schema.json` | `just lint` (ldo) and `just gate` (LibreDevOpsHelpers) |
| KQL | a query that does not parse, named before it reaches the emulator or the tenant | `just gate` (LibreDevOpsHelpers) |
| Continuous rules | a continuous (NRT) rule Defender would refuse to run continuously: a second table, an operator or function outside Microsoft's list, a comment, with line and column | `just lint` (ldo) and `just gate` (LibreDevOpsHelpers) |
| Tests | a rule that misses its attack, fires on a lookalike, or drops a column Defender needs or the rule maps | `just test` (ldo) |
| Hunt tests | a hunt that misses what it is for, returns rows on a lookalike, or drops a column its cases need | `just test-hunts` (ldo) |
| House rules | a rule outside a known category, without ATT&CK, or informational | `just terraform` |
| Catalogue | [docs/rules.md](docs/rules.md), [docs/hunts.md](docs/hunts.md) or the summaries below out of step, or a hunt's `tables` not those its query reads | `just lint` |
| PowerShell | a PSScriptAnalyzer finding or a failing Pester test in `scripts/` | `just pwsh-check` |
| Secrets | a key, token or password in any commit, even one removed since | CI (gitleaks) |
| The tenant | each query run against the tenant's own schema before the rule is created or changed | the deploy workflow |

Every pull request runs them all, on Linux and on Windows, apart from the rules' and hunts' tests,
which run on Linux beside the emulator.

## Quick start

You need [uv](https://docs.astral.sh/uv/), [just](https://just.systems),
[PowerShell](https://learn.microsoft.com/powershell/scripting/install/installing-powershell) 7.4
or later, Terraform 1.9 or later, and Podman or Docker.

```sh
just check                      # everything CI runs, apart from the secret scan
just test                       # only the rules' tests (starts the emulator if need be)
just test --case "Real-time monitoring turned off"
just gate                       # parse every rule's query as KQL, and check continuous rules, offline
just new endpoint my-new-rule   # a new rule and its tests, from the templates
just test-hunts                 # every hunt's tests
just new-hunt identity my-hunt  # a new hunt and its tests
just hunt hunts/endpoint/beaconing-at-regular-intervals.yaml -p hunting   # run one in the tenant
```

The first `just test` pulls Microsoft's emulator, about 3.6 GB. Starting it accepts Microsoft's
licence: `just emulator-licence` shows it.

## With PowerShell

The scripts in `scripts/` import LibreDevOpsHelpers at the version this repository pins,
installing it first if need be, so they run as they are:

```powershell
# Every rule through the detection gate: the YAML, the module's schema and the KQL, offline.
./scripts/Test-DetectionRule.ps1 -SchemaPath ./terraform/.terraform/modules/detection_rules/schema/custom-detection.schema.json

# The alerts each rule would have raised over the last 30 days: the number a pull request asks for.
Connect-AzAccount -Tenant 00000000-0000-0000-0000-000000000000
./scripts/Measure-DetectionRule.ps1 ./rules/email | Sort-Object Alerts -Descending
```

The module's own commands work on any rule:

```powershell
# The high severity rules, and the tactic Defender will file each under.
Get-ChildItem ./rules -Recurse -Filter *.yaml | ForEach-Object {
    [pscustomobject]@{
        Rule = $_.BaseName
        Severity = Get-LdoYamlValue -Path $_.FullName -Field alert.severity
        Tactic = @(Get-LdoYamlValue -Path $_.FullName -Field 'alert.mitre[].tactic')[0]
    }
} | Where-Object Severity -EQ high | Sort-Object Tactic, Rule

# The request Terraform will send Microsoft Graph for a rule, offline.
ConvertTo-LdoDetectionRuleBody -Path ./rules/endpoint/event-log-cleared.yaml | ConvertTo-Json -Depth 20
```

[Working in PowerShell](docs/powershell.md) has more, and the ldo command for each.

## The rules

<!-- BEGIN_RULES -->
42 rules, tested by 125 cases, covering 12 of the 14 ATT&CK tactics:

| Category | Rules | Continuous (NRT) | High | Medium | Low | Tests |
| -------- | ----- | ---------------- | ---- | ------ | --- | ----- |
| [cloud-apps](docs/rules.md#cloud-apps) | 6 | 1 | 4 | 2 | 0 | 15 |
| [email](docs/rules.md#email) | 7 | 1 | 3 | 4 | 0 | 19 |
| [endpoint](docs/rules.md#endpoint) | 24 | 7 | 13 | 11 | 0 | 77 |
| [identity](docs/rules.md#identity) | 5 | 1 | 3 | 2 | 0 | 14 |
<!-- END_RULES -->

Each reads only tables that every Defender XDR tenant has. [The catalogue](docs/rules.md) lists
each rule with its schedule, its ATT&CK techniques and its tests.

## The hunts

A rule alerts on one event; a hunt asks a question of the whole estate: which parents start shells
on only one device, which process calls home on a timer, which account reached five devices it had
never used. Each hunt is a YAML file in `hunts/`, never deployed, tested in the emulator like a
rule (rows in, rows or none out), and run in the tenant with `just hunt`:

<!-- BEGIN_HUNTS -->
12 hunts, tested by 54 cases, covering 10 of the 14 ATT&CK tactics:

| Category | Hunts | Tests |
| -------- | ----- | ----- |
| [cloud-apps](docs/hunts.md#cloud-apps) | 3 | 12 |
| [email](docs/hunts.md#email) | 2 | 10 |
| [endpoint](docs/hunts.md#endpoint) | 4 | 17 |
| [identity](docs/hunts.md#identity) | 3 | 15 |
<!-- END_HUNTS -->

[The hunts](docs/hunts.md) lists each with the question it answers, and [Hunting](docs/hunting.md)
says how to write one, read its rows, and when one should become a rule.

## Documentation

- [How it works, end to end](docs/how-it-works.md): the three engines, the whole process, where
  Terraform comes in, continuous (NRT) rules, using the repository as your own, and enterprise
  readiness.
- [Writing a rule](docs/writing-a-rule.md): your first rule, from nothing to a pull request.
- [Testing rules](docs/testing.md): the test file, what passes, and what the tests cannot tell you.
- [Hunting](docs/hunting.md): writing and testing a hunt, the patterns the hunts use, running one
  in the tenant, and when a hunt should become a rule.
- [Working in PowerShell](docs/powershell.md): LibreDevOpsHelpers on the rules, offline and in a
  tenant.
- [A rule's life](docs/lifecycle.md): review, deployment, tuning and retiring.
- [Deploying](docs/deploying.md): setting up the identities, the state and the deploy workflow.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Each pull request fills in the template, passes CI, and is
reviewed by the people in [CODEOWNERS](.github/CODEOWNERS).

## Licence

[MIT](LICENSE). The Kusto emulator is Microsoft's, under its own licence, and is not part of this
repository: it is pulled from Microsoft's registry when you run it.
