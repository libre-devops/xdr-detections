# xdr-detections

Custom detection rules for Microsoft Defender XDR: written in YAML, tested on your own machine,
deployed with Terraform.

This is a worked example of detection engineering as code. Each rule comes with the rows it must
alert on and the lookalikes it must stay quiet on, and every pull request runs them in Microsoft's
Kusto emulator. No tenant is needed to know a rule works, and nothing reaches the tenant without
its tests passing and a reviewer's approval.

```text
rules/<category>/<rule>.yaml    the rule: its query, its alert, ATT&CK and the entities   deployed
tests/<category>/<rule>.yaml    its cases: rows in, alert or no alert out                 tested
terraform/                      turns each rule file into a Defender rule, through
                                libre-devops/xdr-custom-detection-rules/msgraph 4.0.0
```

## What is checked

| Check | What it catches | Run it with |
| ----- | --------------- | ----------- |
| YAML | broken YAML, and values Terraform reads differently from what was meant (`on`, `yes`, dates), with line and column | `just lint` |
| Schema | a misspelt key in a rule, a value the module does not allow, a missing field, with line, column and the key meant | `just lint` |
| Tests | a rule that misses its attack, fires on a lookalike, or drops a column Defender needs or the rule maps | `just test` |
| House rules | a rule outside a known category, without ATT&CK, or informational | `just terraform` |
| Catalogue | [docs/rules.md](docs/rules.md) out of step with the rules | `just lint` |
| The tenant | each query run against the tenant's own schema before the rule is created or changed | the deploy workflow |

The YAML, schema and test checks are [ldo](https://github.com/libre-devops/ldo-cli)'s
(`ldo yaml check` and `ldo xdr detections test`); the house rules are Terraform's own
`terraform test`, with Graph mocked.

## Quick start

You need [uv](https://docs.astral.sh/uv/), [just](https://just.systems), Terraform 1.9 or later,
and Podman or Docker.

```sh
just check                      # everything CI runs
just test                       # only the rules' tests (starts the emulator if need be)
just test --case "Real-time monitoring turned off"
just new endpoint my-new-rule   # a new rule and its tests, from the templates
```

The first `just test` pulls Microsoft's emulator, about 3.6 GB. Starting it accepts Microsoft's
licence: `just emulator-licence` shows it.

## The rules

Rules for endpoints, identity, email and cloud apps, each with its cases: the catalogue,
[docs/rules.md](docs/rules.md), lists them with their ATT&CK coverage. Each reads only tables that
every Defender XDR tenant has.

## Documentation

- [Writing a rule](docs/writing-a-rule.md): your first rule, from nothing to a pull request.
- [Testing rules](docs/testing.md): the test file, what passes, and what the tests cannot tell you.
- [A rule's life](docs/lifecycle.md): review, deployment, tuning and retiring.
- [Deploying](docs/deploying.md): setting up the identities, the state and the deploy workflow.

## Licence

MIT. The Kusto emulator is Microsoft's, under its own licence, and is not part of this
repository: it is pulled from Microsoft's registry when you run it.
