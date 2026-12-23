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

## Deploy about 20 rules at a time

Microsoft Graph limits how often one application can call the detection rules API: 1,500 reads and
300 lists an hour. Past that it refuses more until the hour is up, and an apply stops part way. Do not deploy all the rules here in one go:

1. Start your copy with about 20 rules and their tests. Keep `lolbin-remote-download` among them:
   the example exclusion names it.
2. Run `just catalogue`, merge, and let the apply finish.
3. Bring in the next 20 in a pull request of their own, and so on: 20 + 20 + 20.

The plan warns when there are more than 30 rules. Once they are all deployed, set
`rule_count_warning` to `null` in `terraform/variables.tf` to turn that off.

Every plan reads every rule in the state, so once you have a few hundred, split them into
[chunks with a state each](https://github.com/libre-devops/terraform-msgraph-xdr-custom-detection-rules#deploy-large-sets-in-chunks-of-about-20-rules).

## How it works

We use the helpers for early validation, the Docker container as a Kusto engine, and Terraform as a
state engine:

```mermaid
flowchart LR
    rule["A rule and its tests,<br/>in YAML"] --> early["Early validation<br/>LibreDevOpsHelpers and ldo:<br/>YAML, schema, KQL,<br/>continuous limits,<br/>action types, exclusions"]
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
exclusions/<name>.yaml          what a rule should not alert on, with a reason and an end   deployed
coverage/plan.yaml              the detections planned, slice by slice, with their ATT&CK
schema/                         what a hunt holds, what each rule's metadata says, the plan
terraform/                      turns each rule file into a Defender rule, through
                                libre-devops/xdr-custom-detection-rules/msgraph 4.2.0
scripts/                        the emulator, the catalogue and coverage, and the PowerShell
                                that runs LibreDevOpsHelpers
```

## What is checked

| Check | What it catches | Run it with |
| ----- | --------------- | ----------- |
| YAML | broken YAML, and values Terraform reads differently from what was meant (`on`, `yes`, dates), with line and column | `just lint` (ldo) |
| Schema | a misspelt key in a rule, a value the module does not allow, a missing field, with line, column and the key meant; the same for each hunt against `schema/hunt.schema.json` and each exclusion against the module's; and a rule whose `metadata` lacks its owner, review date, licences, false positives or references (`schema/rule-metadata.schema.json`) | `just lint` (ldo) and `just gate` (LibreDevOpsHelpers) |
| KQL | a query that does not parse, named before it reaches the emulator or the tenant | `just gate` (LibreDevOpsHelpers) |
| Continuous rules | a continuous (NRT) rule Defender would refuse to run continuously: a second table, an operator or function outside Microsoft's list, a comment, with line and column | `just lint` (ldo) and `just gate` (LibreDevOpsHelpers) |
| Action types | a rule or hunt comparing `ActionType` with a value Defender never writes, so it can never fire, with the value meant; checked against the list [XDRInternals](https://xdrinternals.com) publishes, fetched once a day | `just lint` (ldo) |
| Exclusions | an exclusion past its date (a warning 30 days before), naming a rule that does not exist, or a kind of entity the rule does not map | `just lint` (ldo) |
| Tests | a rule that misses its attack, fires on a lookalike, or drops a column Defender needs or the rule maps, run with the exclusions in force, as it is deployed | `just test` (ldo) |
| Hunt tests | a hunt that misses what it is for, returns rows on a lookalike, or drops a column its cases need | `just test-hunts` (ldo) |
| House rules | a rule outside a known category, without ATT&CK or its metadata, or informational; an exclusion tuning a rule it should not | `just terraform` |
| Catalogue and coverage | [docs/rules.md](docs/rules.md), [docs/hunts.md](docs/hunts.md), [docs/coverage.md](docs/coverage.md) or the summaries below out of step; a hunt's `tables` not those its query reads; a technique ATT&CK does not have; a planned detection already written; and a warning for each rule past its review date | `just lint` |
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
just bump                       # move the module, and every schema line, to its newest version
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
73 rules, tested by 258 cases, covering 12 of the 14 ATT&CK tactics:

| Category | Rules | Continuous (NRT) | High | Medium | Low | Tests |
| -------- | ----- | ---------------- | ---- | ------ | --- | ----- |
| [cloud-apps](docs/rules.md#cloud-apps) | 6 | 1 | 4 | 2 | 0 | 15 |
| [email](docs/rules.md#email) | 7 | 1 | 3 | 4 | 0 | 19 |
| [endpoint](docs/rules.md#endpoint) | 30 | 13 | 19 | 11 | 0 | 98 |
| [identity](docs/rules.md#identity) | 30 | 4 | 12 | 16 | 2 | 126 |
<!-- END_RULES -->

Each reads only tables that every Defender XDR tenant has. [The catalogue](docs/rules.md) lists
each rule with its schedule, its ATT&CK techniques and its tests. Each rule's `metadata` says who
owns it, when to review it, the licences its tables need, the benign activity it can fire on and
where its logic comes from; Terraform keeps it out of Defender.

[ATT&CK coverage](docs/coverage.md) shows what the rules and hunts detect of each tactic, beside
the detections [coverage/plan.yaml](coverage/plan.yaml) plans, slice by slice: Entra ID sign-ins,
Active Directory and Kerberos, the Windows endpoint in depth, Linux, macOS, business email
compromise, and cloud administration. Open
[docs/attack-navigator.json](docs/attack-navigator.json) in the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) to see it on the matrix.

An exclusion in `exclusions/` leaves an entity out of a rule (a build agent that downloads with
certutil, a service account that moves files at night) with a reason, a ticket, and the last day
it applies: Terraform stops applying it after that day, and `just lint` fails until it is renewed
or deleted. [A rule's life](docs/lifecycle.md#tuned) says when to write one.

## The hunts

A rule alerts on one event; a hunt asks a question of the whole estate: which parents start shells
on only one device, which process calls home on a timer, which account reached five devices it had
never used. Each hunt is a YAML file in `hunts/`, never deployed, tested in the emulator like a
rule (rows in, rows or none out), and run in the tenant with `just hunt`:

<!-- BEGIN_HUNTS -->
18 hunts, tested by 85 cases, covering 11 of the 14 ATT&CK tactics:

| Category | Hunts | Tests |
| -------- | ----- | ----- |
| [cloud-apps](docs/hunts.md#cloud-apps) | 3 | 13 |
| [email](docs/hunts.md#email) | 2 | 11 |
| [endpoint](docs/hunts.md#endpoint) | 5 | 20 |
| [identity](docs/hunts.md#identity) | 8 | 41 |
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
- [A rule's life](docs/lifecycle.md): review, deployment, tuning with exclusions, review dates and
  retiring.
- [ATT&CK coverage](docs/coverage.md): what is covered of each tactic, and what each slice plans.
- [Deploying](docs/deploying.md): setting up the identities, the state and the deploy workflow.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Each pull request fills in the template, passes CI, and is
reviewed by the people in [CODEOWNERS](.github/CODEOWNERS).

## Licence

[MIT](LICENSE). The Kusto emulator is Microsoft's, under its own licence, and is not part of this
repository: it is pulled from Microsoft's registry when you run it.
