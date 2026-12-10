# Working in PowerShell

[LibreDevOpsHelpers](https://www.powershellgallery.com/packages/LibreDevOpsHelpers) is the Libre
DevOps PowerShell module, and its detection commands are the ones the Terraform module's own
repository gates its rules with. This page shows each on this repository's rules, offline first,
then in a tenant, with the [ldo](https://github.com/libre-devops/ldo-cli) command that does the
same where there is one.

## Getting the module

The scripts in `scripts/` import the version this repository pins, and install it first when it is
missing, so `just gate` and `just measure` need nothing more. To use the module's commands
yourself, import the same version:

```powershell
./scripts/Import-LibreDevOpsHelpers.ps1
```

or install it as you would any module:

```powershell
Install-PSResource -Name LibreDevOpsHelpers -Version 3.4.0 -Scope CurrentUser
Import-Module LibreDevOpsHelpers
```

## Offline

Nothing here signs in anywhere.

### The detection gate

`just gate` runs [scripts/Test-DetectionRule.ps1](../scripts/Test-DetectionRule.ps1) over every
rule: it reads the YAML, checks it against the module's schema, and parses the query with
Kusto.Language, the library behind Defender's own query editor. A misspelt operator, which the
emulator would only call an invalid request, is named at its line and column in the rule's file
(here `wher` for `where`; times left out):

```text
[ERROR] [Test-LdoKqlSyntax] KQL syntax: rules/endpoint/event-log-cleared.yaml:14:5: Query operator expected. (KS176)
[ERROR] [Test-LdoKqlSyntax] KQL syntax: rules/endpoint/event-log-cleared.yaml:14:10: Expected: ; (KS005)
detection-gate FAIL   rules/endpoint/event-log-cleared.yaml
Exception: Detection gate: 1 of 42 rule file(s) failed validation.
```

Kusto.Language is .NET code loaded into PowerShell, so
[scripts/Import-KustoLanguage.ps1](../scripts/Import-KustoLanguage.ps1) pins its version and the
SHA-256 of its DLL, and anything else is refused.

### Continuous rules within Defender's limits

The gate also fails a continuous (`PT0S`) rule that Defender would not run continuously, naming
each problem at its line and column. `Test-LdoDetectionRule` gives the same problems as objects,
the twin of ldo's `ldo xdr detections check`, which `just lint` runs; here on event-log-cleared as
it was first written:

```powershell
Test-LdoDetectionRule -Path ./rules/endpoint | Format-Table -AutoSize
```

```text
File                                    Line Column Severity Rule                Message
----                                    ---- ------ -------- ----                -------
./rules/endpoint/event-log-cleared.yaml   14     62 error    continuous-operator has_any is not one of the operators a continuous rule may use: write has ... or has ... instead
./rules/endpoint/event-log-cleared.yaml   15     20 error    continuous-operator in~ is not one of the operators a continuous rule may use: write =~ ... or =~ ..., or tolower(...) in (...) instead
./rules/endpoint/event-log-cleared.yaml   16     34 error    continuous-operator has_any is not one of the operators a continuous rule may use: write has ... or has ... instead
```

[Continuous rules](how-it-works.md#continuous-nrt-rules) lists the limits.

### Action types and exclusions

The gate then checks each `ActionType` a rule or a hunt compares against Defender's list of each
table's action types, the copy `just lint` keeps in `.cache/` (without it, the check is skipped
with a warning), and each exclusion in [exclusions/](../exclusions) against the rules and the
calendar, as `just lint` does with ldo. A value Defender never writes is named with the one meant:

```text
[ERROR] [Test-LdoDetectionRule] Detection rule: rules/identity/sid-history-changed.yaml:17:25: "SID History changed" is not an action type of IdentityDirectoryEvents, as Defender's schema lists them: did you mean "SID-History changed"? (action-type)
```

Given a folder of some of the rules, the gate checks only those, as an exclusion names rules from
the whole repository: add `-HuntPath ./hunts` or `-ExclusionPath ./exclusions` to check those as
well. `Get-LdoDetectionRuleQuery` gives each rule's query as it is deployed, with its exclusions
appended as the module appends them:

```powershell
(Get-LdoDetectionRuleQuery -Path ./rules/endpoint/lolbin-remote-download.yaml -ExclusionPath ./exclusions).Query
```

### YAML and the schema, with line and column

For a mistake in the YAML or against the schema, `Test-LdoYaml` names the line, the column and the
key meant:

```powershell
Test-LdoYaml -Path ./rules -SchemaPath ./terraform/.terraform/modules/detection_rules/schema/custom-detection.schema.json -Strict
```

```text
File                                   Line Column Severity Rule               Message
----                                   ---- ------ -------- ----               -------
rules/endpoint/event-log-cleared.yaml    21      3 error    schema-unknown-key alert.recomended_actions: not a key here: did you mean recommended_actions?
```

The gate checks the schema too, through PowerShell's `Test-Json`, which reports the same mistake
as `All values fail against the false schema at '/alert/recomended_actions'`, and alongside it
lists the alternatives of an `anyOf` that the rule did satisfy (`Required properties ["ips"] are
not present`). Read `Test-LdoYaml`'s message, or `just lint`'s, which is the same check in ldo.

### Reading rules

`Get-LdoYamlValue` reads a value out of a rule by its path, so a question about every rule is a
pipeline:

```powershell
# The high severity rules, and the tactic Defender will file each under.
Get-ChildItem ./rules -Recurse -Filter *.yaml | ForEach-Object {
    [pscustomobject]@{
        Rule = $_.BaseName
        Severity = Get-LdoYamlValue -Path $_.FullName -Field alert.severity
        Tactic = @(Get-LdoYamlValue -Path $_.FullName -Field 'alert.mitre[].tactic')[0]
    }
} | Where-Object Severity -EQ high | Sort-Object Tactic, Rule
```

```text
Rule                                 Severity Tactic
----                                 -------- ------
mail-forwarded-outside               high     Collection
admin-activity-from-anonymous-proxy  high     CommandAndControl
kerberos-ticket-tooling              high     CredentialAccess
...
```

### What Terraform will send

`ConvertTo-LdoDetectionRuleBody` is the module's conversion in PowerShell: it gives the request
Terraform will send Microsoft Graph for a rule, without a tenant.

```powershell
ConvertTo-LdoDetectionRuleBody -Path ./rules/identity/sign-in-after-password-spray.yaml | ConvertTo-Json -Depth 20
```

The rule maps two tactics, CredentialAccess and InitialAccess, and the body carries only the
first, because Defender takes one: put the one an analyst should see first.

```json
      "tactics": [
        {
          "tactic": "CredentialAccess",
          "techniques": [
            {
              "technique": "T1110",
              "subTechniques": [
                "T1110.003"
              ]
            }
          ]
        }
      ],
```

## In a tenant

Sign in with `Connect-AzAccount` first. The token the module asks for is Microsoft Graph's, and it
must carry the permission each command needs: a service principal with the application permission
(as the [deploy workflow's identities](deploying.md) have), or your own account once an
administrator has consented the delegated permission for the application you sign in through.

| Command | Needs | Changes anything |
| ------- | ----- | ---------------- |
| `just measure`, `Test-DetectionRule.ps1 -Remote`, `Invoke-LdoDefenderHuntingQuery` | `ThreatHunting.Read.All` | no |
| `Get-LdoCustomDetectionRule`, `Export-LdoCustomDetectionRule` | `CustomDetection.Read.All` | no |
| `Test-LdoDetectionRuleDeployment` | `CustomDetection.ReadWrite.All` | yes: a disabled copy, deleted straight away |

### How often a rule would fire

The tests prove a rule tells the attack from its lookalikes; only the tenant's data shows how
noisy it is. The pull request template asks how many alerts each new rule would have raised over
the last 30 days, and [scripts/Measure-DetectionRule.ps1](../scripts/Measure-DetectionRule.ps1)
counts them, running each rule's query in advanced hunting as it is deployed, with its
exclusions, and a `summarize` on its end (`-ExclusionPath @()` counts a query as written):

```powershell
Connect-AzAccount -Tenant 00000000-0000-0000-0000-000000000000
just measure rules/email/inbox-rule-hides-mail.yaml rules/identity
```

Each rule gets a row: `Rule`, `Category`, `Alerts`, `First` and `Last` (when the first and the last
of them would have been), and `Error` if its query failed, which it says without stopping the
others. A query too heavy for 30 days can be tried over fewer:
`./scripts/Measure-DetectionRule.ps1 ./rules/endpoint -Timespan P7D`.

The count is of the rows the query returns over the whole time span. A rule that asks what is new,
such as [remote-access-tool-new-to-device](../rules/endpoint/remote-access-tool-new-to-device.yaml),
limits itself to its last day inside the query, so its count is one day's.

In ldo, `ldo xdr hunt` runs a query and returns its rows, over 30 days unless told otherwise, with
a [profile](https://github.com/libre-devops/ldo-cli/blob/main/docs/defender.md) whose token has
`ThreatHunting.Read.All`:

```sh
ldo yaml get rules/email/inbox-rule-hides-mail.yaml query | ldo xdr hunt - -p hunting
```

### The queries against the tenant's schema

```powershell
./scripts/Test-DetectionRule.ps1 -Remote
```

runs each query in the tenant over the last hour, which proves its tables and columns against the
tenant's own schema: the check the module makes before it creates or changes a rule, made before
the pull request instead.

### A new or unusual rule against the API itself

Some mistakes only Microsoft Graph's create call rejects, such as an entity mapping it does not
accept together, or a device group the tenant does not have. `Test-LdoDetectionRuleDeployment`
creates the rule, disabled, under a random id and a marked name, and deletes it straight away:

```powershell
Test-LdoDetectionRuleDeployment -Path ./rules/email/inbox-rule-hides-mail.yaml
```

It changes the tenant, if only for a moment, and the detection rules API allows a tenant about 300
calls an hour: use it on a rule that is new or unusual, not on every rule.

### What is deployed, and rules from before this repository

```powershell
# Every custom detection rule in the tenant.
Get-LdoCustomDetectionRule

# Each one as a YAML file in this repository's layout, under ./exported/<first tactic>/.
Export-LdoCustomDetectionRule -OutDir ./exported
```

An exported rule keeps its id, so Terraform can take over the rule already in the tenant rather
than create a second. Move each into `rules/<category>/`, write its tests, and open a pull request
as for any rule. In ldo: `ldo xdr detections list` and `ldo xdr detections export ./exported`.

## ldo and LibreDevOpsHelpers, side by side

| To | ldo | LibreDevOpsHelpers |
| -- | --- | ------------------ |
| Check YAML and the schema, with line and column | `ldo yaml check rules --strict --schema FILE` | `Test-LdoYaml -Path ./rules -SchemaPath FILE -Strict` |
| Parse queries as KQL, offline | | `Invoke-LdoDetectionGate`, `Test-LdoKqlSyntax` |
| Keep continuous rules within Defender's limits | `ldo xdr detections check` | `Test-LdoDetectionRule`, and `Invoke-LdoDetectionGate` |
| Read a value from a rule | `ldo yaml get FILE alert.severity` | `Get-LdoYamlValue -Path FILE -Field alert.severity` |
| Test rules against their cases in the emulator | `ldo xdr detections test` | |
| See the request Terraform will send | | `ConvertTo-LdoDetectionRuleBody` |
| Run a query in the tenant | `ldo xdr hunt` | `Invoke-LdoDefenderHuntingQuery` |
| List the deployed rules | `ldo xdr detections list` | `Get-LdoCustomDetectionRule` |
| Export the deployed rules as YAML | `ldo xdr detections export` | `Export-LdoCustomDetectionRule` |
| Try a rule against the API | | `Test-LdoDetectionRuleDeployment` (ldo only reads) |
