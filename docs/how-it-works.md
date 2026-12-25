# How it works, end to end

This repository is a worked example of detection engineering as code for Microsoft Defender XDR.
The analysts who know an attack write the rule for it as YAML. The rule is proved against recorded
events, both the attack and its innocent lookalikes, before anyone deploys it. It reaches the
tenant only through a reviewed and approved change, which leaves a record. Use the repository as it
is, or as the starting point for your own: [using it as your own](#using-this-repository-as-your-own)
says what to change.

## Three engines

**We use the helpers for early validation, the Docker container as a Kusto engine, and Terraform
as a state engine.**

| | Early validation | Kusto engine | State engine |
| --- | --- | --- | --- |
| **What** | [LibreDevOpsHelpers](https://www.powershellgallery.com/packages/LibreDevOpsHelpers), beside [ldo](https://github.com/libre-devops/ldo-cli)'s YAML checks | Microsoft's [Kusto emulator](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-overview), in a Docker (or Podman) container | Terraform, with the [xdr-custom-detection-rules](https://registry.terraform.io/modules/libre-devops/xdr-custom-detection-rules/msgraph) module |
| **Answers** | Is this a rule the module takes, a query that parses, and one Defender can run as it is scheduled? | Does the query alert on the attack, and stay quiet on its lookalikes? | What is in the tenant, what will a change do to it, and who approved it? |
| **Needs** | Nothing: no tenant and, once installed, no network | Docker or Podman on the machine; no tenant | The tenant, through two OIDC identities, and a storage account for the state |
| **Run with** | `just lint`, `just gate` | `just test` | `just terraform` offline; the deploy workflow for real |
| **Takes** | Seconds | A minute or two | As long as Microsoft Graph takes |

Each engine stops a change before the next is reached: a query that does not parse never reaches
the emulator, and a rule that misses its attack never reaches the tenant.

```mermaid
flowchart LR
    analyst(["Analyst"]) --> files["A rule and its tests<br/>rules/ and tests/"]
    files --> early
    subgraph early ["1. Early validation: the helpers"]
        direction TB
        yamlcheck["YAML as Terraform reads it,<br/>and the module's schema"]
        kqlparse["Each query parsed as KQL<br/>by Kusto.Language"]
        nrtcheck["Continuous rules within<br/>Defender's limits"]
    end
    early --> kusto
    subgraph kusto ["2. Kusto engine: the Docker container"]
        direction TB
        emulator["Microsoft's Kusto emulator<br/>on localhost"]
        cases["Each case's rows loaded<br/>and the rule's query run"]
    end
    kusto --> terraform
    subgraph terraform ["3. State engine: Terraform"]
        direction TB
        plan["Plan: what will change<br/>(read-only identity)"]
        apply["Apply, once approved<br/>(writing identity)"]
        tfstate[("State in<br/>Azure Storage")]
    end
    terraform --> msgraph["Microsoft Graph<br/>detection rules API"] --> defender(["Defender XDR"])
```

### Early validation: the helpers

[LibreDevOpsHelpers](https://www.powershellgallery.com/packages/LibreDevOpsHelpers) is the Libre
DevOps PowerShell module. Its detection gate (`just gate`) reads each rule and checks it against
the module's schema. It also parses each query with Kusto.Language, the library behind Defender's
own query editor, which names a mistake the emulator would only call an invalid request, and
names anything in a continuous rule that Defender would not run continuously (see
[continuous rules](#continuous-nrt-rules)). [ldo](https://github.com/libre-devops/ldo-cli), the
Libre DevOps command line, runs its own checks in `just lint`: values Terraform reads differently
from what was meant (`on`, `yes`, dates), a misspelt key, with the key meant, and the same
continuous rule limits (`ldo xdr detections check`), which the two tools agree on finding for
finding. `ldo xdr detections check` also checks each `ActionType` a rule or hunt compares against
the list of each table's action types (fetched by `scripts/detections_check.py` into `.cache/`
once a day, and used from there when it cannot be fetched), and each exclusion against the rules
and the calendar. Each places a problem at its line and column in the file. None of this needs a
tenant, so it runs on every save if you like, and first in CI.

### Kusto engine: the Docker container

The emulator is the Kusto engine itself, the one behind Azure Data Explorer and advanced hunting,
which Microsoft publishes as a container image. `just emulator` starts it on this machine, pinned
by digest. `just test` then runs `ldo xdr detections test`, which, for each case in a rule's test
file, makes a scratch database, creates Defender's tables as advanced hunting has them, loads the
case's rows, and runs the rule's query. A case passes when the rule alerts, or stays quiet, as the
case expects, and its result has the columns Defender needs and the rule maps. ldo uses only an
emulator on this machine, never a cluster or a tenant. [Testing rules](testing.md) has the detail.

### State engine: Terraform

Terraform is the only thing here that changes the tenant. It turns each file under `rules/` into a
custom detection rule through Microsoft Graph, keeps what it deployed in its state, and works out
what a change will do before it does it. [Where Terraform comes in](#where-terraform-comes-in) has
the detail.

## The whole process

```mermaid
sequenceDiagram
    autonumber
    actor analyst as Analyst
    participant repo as Repository
    participant helpers as Helpers
    participant emulator as Kusto emulator
    participant ci as CI
    participant tf as Terraform
    actor owner as Code owner
    participant defender as Defender XDR
    analyst->>repo: just new endpoint my-rule
    analyst->>repo: write the cases first, then the query
    analyst->>helpers: just lint, just gate
    helpers-->>analyst: each mistake, with its line and column
    analyst->>emulator: just test
    emulator-->>analyst: each case passed or failed
    analyst->>repo: push a branch, open a pull request
    repo->>ci: every check, on Linux and Windows
    repo->>tf: plan, with the read-only identity
    tf-->>owner: the rules it will create, change or delete
    owner->>repo: review and approve
    analyst->>repo: merge to main
    repo->>tf: plan and apply, once the production environment's reviewers approve
    tf->>defender: create or update each rule through Microsoft Graph
    defender-->>analyst: alerts, counted and tuned (just measure)
```

| Step | `just` | With ldo | With LibreDevOpsHelpers | Terraform |
| ---- | ------ | -------- | ----------------------- | --------- |
| Start a rule and its tests from the templates | `just new <category> <name>` | | | |
| Check the YAML and the schema | `just lint` | `ldo yaml check rules --strict --schema FILE` | `Test-LdoYaml -Path ./rules -SchemaPath FILE -Strict` | The module checks the schema when it plans |
| Parse each query as KQL | `just gate` | | `Invoke-LdoDetectionGate` | |
| Keep continuous rules within Defender's limits | `just lint`, `just gate` | `ldo xdr detections check` | `Test-LdoDetectionRule`, and `Invoke-LdoDetectionGate` | The module checks the table, joins, unions, `externaldata` and comments when it plans |
| Prove each rule against its cases | `just test` | `ldo xdr detections test` | | |
| Check the house rules | `just terraform` | | | `terraform test`, with Graph mocked |
| See what Graph will be sent | | | `ConvertTo-LdoDetectionRuleBody` | `terraform plan` |
| Count the alerts a rule would raise | `just measure` | `ldo xdr hunt` | `Invoke-LdoDefenderHuntingQuery` | |
| Prove the query against the tenant's schema | | | `scripts/Test-DetectionRule.ps1 -Remote` | `remote_query_validation`, before each create or change |
| Deploy | | | | The deploy workflow |

[Writing a rule](writing-a-rule.md) walks through the first steps, [testing](testing.md) the cases,
[deploying](deploying.md) the workflow, and [a rule's life](lifecycle.md) what happens after.

## The CLI, the helpers, or both

- **`just`, which runs both, as CI does.** This is the way to work here: one command per step, the
  same on Linux, macOS and Windows.
- **ldo alone**, for a team that works in Python or the shell. It checks the YAML and the schema,
  keeps continuous rules within Defender's limits, runs the rules against their cases in the
  emulator, and reads the tenant (`ldo xdr hunt`,
  `ldo xdr detections list` and `export`). It never changes the tenant.
- **LibreDevOpsHelpers alone**, for a team that works in PowerShell. It runs the detection gate
  and the continuous rules check, shows what Terraform will send, counts alerts, and can try a rule
  against the API itself (`Test-LdoDetectionRuleDeployment`, which creates a disabled copy and
  deletes it). It does not yet run the rules against their cases: that is ldo's.
  [Working in PowerShell](powershell.md) shows each command on this repository's rules.
- **Terraform**, whichever you use, for every change to the tenant.

## Where Terraform comes in

The module, [libre-devops/xdr-custom-detection-rules/msgraph](https://registry.terraform.io/modules/libre-devops/xdr-custom-detection-rules/msgraph)
4.3.0, reads every YAML file under `rules/`. Each rule's file name is its id, and its first folder
its category. The module checks each rule and turns it into a request to Microsoft Graph's
`security/rules/detectionRules`. Its own baseline rules are off (`baseline_enabled = false`), so
nothing reaches the tenant without its tests in this repository. It also reads `exclusions/`,
ending each tuned rule's query with a line that leaves the excluded entities out, until the day
each exclusion ends, and keeps each rule's `metadata` out of what it sends.

```mermaid
flowchart TB
    rules["rules/category/rule.yaml"] --> module["The module reads each rule"]
    module --> checks{"When it plans: the schema,<br/>continuous limits,<br/>automated actions gated"}
    checks -->|"a problem"| fails(["The plan fails, naming the file"])
    checks -->|"clean"| provider["msgraph provider"]
    tfstate[("State: Azure Storage,<br/>locked while in use")] <--> provider
    provider -->|"plan"| review(["The rules created, changed or deleted,<br/>read in the pull request"])
    provider -->|"apply, once approved"| graphapi["Microsoft Graph:<br/>security/rules/detectionRules"]
```

- **The plan is the change record.** It names each rule it will create, change or delete: a new
  file is a new rule, a deleted file a deleted rule, and a renamed file one of each, so
  [a rule's life](lifecycle.md) says how to rename one safely.
- **The state is what is deployed.** It lives in an Azure storage account, locked by a blob lease
  while a plan or apply runs, and the workflow runs one deployment at a time and never cancels one
  halfway. Turn on blob versioning and soft delete for the container, so a damaged state can be
  restored.
- **Two identities, no secrets.** Plans run with an identity that can only read, because anyone who
  can push a branch controls a pull request. Applies run with one that can write, which only the
  `production` environment can use, after its reviewers approve. Both sign in with OIDC, so no
  secret is stored, and a fork's pull request gets no token at all. [Deploying](deploying.md) sets
  them up.
- **Checked against the tenant before each change.** With `remote_query_validation` on, the module
  runs each new or changed query in the tenant's advanced hunting first, which proves its tables and
  columns against the tenant's own schema.
- **Automated response is a deliberate decision.** A rule may isolate a device or disable a user
  when it fires, but the module refuses any rule that does until the calling stack sets
  `allow_automated_actions`, which here it does not.
- **Rolling back is a revert.** Revert the commit, merge it, and the next apply puts the rules
  back as they were.
- **A change made in the portal does not last.** The next plan shows it as a change back to what
  this repository says, and the apply undoes it: the repository is the record. Tune a rule here,
  not in the portal.
- **Rules from before this repository** come in with `ldo xdr detections export` or
  `Export-LdoCustomDetectionRule`, which keep each rule's id, so Terraform takes over the rule
  already in the tenant rather than creating a second.

## Continuous (NRT) rules

A rule whose `frequency` is `PT0S` runs continuously: Defender checks each event as it arrives, in
near real time, rather than querying on a schedule. Use it where an alert is worth minutes, not
hours: something an attacker does just before the damage, or credentials being stolen as it
happens. This repository has nineteen:

| Category | Rule | Why it cannot wait |
| -------- | ---- | ------------------ |
| cloud-apps | [audit-logging-turned-off](../rules/cloud-apps/audit-logging-turned-off.yaml) | What is done next may leave no record |
| email | [phishing-link-clicked-through](../rules/email/phishing-link-clicked-through.yaml) | The password may be typed into the page within minutes |
| endpoint | [accessibility-program-replaced](../rules/endpoint/accessibility-program-replaced.yaml) | A SYSTEM shell is a key press away at the sign-in screen |
| endpoint | [amsi-bypass-attempt](../rules/endpoint/amsi-bypass-attempt.yaml) | Malicious script runs unscanned straight after |
| endpoint | [defender-settings-changed-in-the-registry](../rules/endpoint/defender-settings-changed-in-the-registry.yaml) | What Defender would have caught runs next |
| endpoint | [event-log-cleared](../rules/endpoint/event-log-cleared.yaml) | The evidence is being destroyed |
| endpoint | [image-file-execution-options-debugger](../rules/endpoint/image-file-execution-options-debugger.yaml) | The command runs the next time the program starts |
| endpoint | [lsass-dumped-with-comsvcs](../rules/endpoint/lsass-dumped-with-comsvcs.yaml) | Credentials are being taken |
| endpoint | [mimikatz-command-line](../rules/endpoint/mimikatz-command-line.yaml) | Credentials are being taken |
| endpoint | [ntds-database-copied](../rules/endpoint/ntds-database-copied.yaml) | Every domain password hash is being taken |
| endpoint | [rdp-session-hijacked](../rules/endpoint/rdp-session-hijacked.yaml) | Someone is inside another user's session now |
| endpoint | [registry-hives-saved](../rules/endpoint/registry-hives-saved.yaml) | Local password hashes are being taken |
| endpoint | [remote-command-output-to-admin-share](../rules/endpoint/remote-command-output-to-admin-share.yaml) | An attacker is running commands remotely |
| endpoint | [shadow-copies-deleted](../rules/endpoint/shadow-copies-deleted.yaml) | Ransomware deletes the backups just before it encrypts |
| endpoint | [uac-bypass-through-registry](../rules/endpoint/uac-bypass-through-registry.yaml) | The elevated program is started seconds later |
| identity | [password-not-required-set](../rules/identity/password-not-required-set.yaml) | The account can be given an empty password |
| identity | [preauthentication-turned-off](../rules/identity/preauthentication-turned-off.yaml) | The account's password can be taken away to guess at, and the flag set back |
| identity | [sensitive-dacl-changed](../rules/identity/sensitive-dacl-changed.yaml) | The rights the new permissions grant are usable straight away |
| identity | [sid-history-changed](../rules/identity/sid-history-changed.yaml) | An account has quietly gained another's rights |

Defender runs a query continuously only within the limits Microsoft documents in
[Create and manage custom detection rules](https://learn.microsoft.com/defender-xdr/custom-detection-rules):

- **One table**, from the list of tables that support it: `IdentityInfo`, for one, is not on it.
- **Only the operators and functions** in the list of
  [supported KQL features](https://learn.microsoft.com/azure/azure-monitor/essentials/data-collection-transformations-structure#supported-kql-features):
  `where`, `extend`, `project`, `parse` and the like, which act on one event at a time. No
  `summarize`, `join`, `union` or `mv-expand`. Nor `has_any`, `has_all` or `in~`: for
  `FileName in~ ("a", "b")` write `FileName =~ "a" or FileName =~ "b"`, which means the same, and
  the same for the others. Functions such as `tostring`, `iff`, `extract` and `isnotempty` are on
  the list; `not()`, `trim()` and `coalesce()` are not, so write `X !has "a"` rather than
  `not(X has "a")`.
- **No comments**: say it in the rule's description.
- **A regular expression written as a quoted string**, each backslash doubled (`"\\d"` for `\d`),
  not verbatim (`@"\d"`).
- **Not `LatestDeliveryLocation` or `LatestDeliveryAction`** from `EmailEvents`.

`just lint` checks every one, offline, with `ldo xdr detections check`, and `just gate` again
with LibreDevOpsHelpers' detection gate. Each names what breaks a limit at its line and column.
This is event-log-cleared as it was first written, from `just lint`:

```text
FILE                                   LINE  COLUMN  SEVERITY  RULE                 MESSAGE
-------------------------------------  ----  ------  --------  -------------------  -------------------------------------------------------------------------------------------------------------------
rules/endpoint/event-log-cleared.yaml  14    62      error     continuous-operator  has_any is not one of the operators a continuous rule may use: write has ... or has ... instead
rules/endpoint/event-log-cleared.yaml  15    20      error     continuous-operator  in~ is not one of the operators a continuous rule may use: write =~ ... or =~ ..., or tolower(...) in (...) instead
rules/endpoint/event-log-cleared.yaml  16    34      error     continuous-operator  has_any is not one of the operators a continuous rule may use: write has ... or has ... instead
1 rule file(s), 1 continuous: 3 error(s), 0 warning(s)
```

The module checks part of the same when it plans (the table, joins, unions, `externaldata` and
comments), and the emulator checks none of it, so `just lint` and `just gate` are where these
are caught.
LibreDevOpsHelpers' `Test-LdoDetectionRule` checks the same with Kusto.Language, and a shared set
of cases keeps the two agreeing finding for finding. Where Microsoft's pages disagree (the custom
detections page calls a `summarize` fit to run continuously), both follow the list it links to.

```mermaid
flowchart TD
    start(["A new rule"]) --> urgent{"Is an alert worth<br/>minutes, not hours?"}
    urgent -->|"no"| scheduled["frequency: PT1H<br/>or PT3H, PT12H, PT24H"]
    urgent -->|"yes"| single{"Does one event, in one table<br/>on the list, show the attack?"}
    single -->|"no: it counts, joins<br/>or compares events"| scheduled
    single -->|"yes"| limits{"Can it be written with only<br/>the listed operators and functions?"}
    limits -->|"no"| scheduled
    limits -->|"yes"| continuous["frequency: PT0S<br/>just lint and just gate<br/>check the limits"]
```

## CI and deployment

```mermaid
flowchart LR
    pr(["Pull request"]) --> secrets["Secret scan of every commit<br/>(gitleaks)"]
    pr --> lint["YAML, KQL, Terraform and PowerShell<br/>on Linux and Windows"]
    pr --> tests["Rules and hunts against their tests<br/>(Kusto emulator)"]
    pr --> plan["Plan<br/>(read-only identity)"]
    secrets & lint & tests --> protection{"main is protected:<br/>every check passes and<br/>a code owner approves"}
    plan -.->|"read in review"| protection
    protection --> main(["Merge to main"])
    main --> approval{"production environment:<br/>its reviewers approve"}
    approval --> apply["Plan and apply<br/>(writing identity)"]
    apply --> defender(["Defender XDR"])
```

The CI workflow runs on every pull request and every push to `main`; the deploy workflow does
nothing until the repository variable `DEPLOY_ENABLED` is `true`.

## Using this repository as your own

1. **Copy it** into your organisation, and keep the licence.
2. **Name your reviewers** in [.github/CODEOWNERS](../.github/CODEOWNERS): a detection engineering
   team, not one person.
3. **Choose your categories.** The house rules in
   [terraform/tests/rules.tftest.hcl](../terraform/tests/rules.tftest.hcl) list them; add a folder
   there and in [writing a rule](writing-a-rule.md) first.
4. **Keep the rules you want**, about 20 to begin with, and
   [add the others 20 at a time](../README.md#deploy-about-20-rules-at-a-time). Leave out the ones
   you do not want, rules and tests together, and write your own with `just new`. A rule's first
   deployment can be `status: disabled`, so it is in the tenant, and reviewed there, before it
   raises an alert.
5. **Set up the identities, the state and the `production` environment**, as
   [deploying](deploying.md) says.
6. **Protect `main`**: require the checks *Secret scan (gitleaks)*, *YAML, KQL, Terraform and
   PowerShell* on both systems, and *Rules and hunts against their tests*, a code owner's review,
   and resolved conversations. Turn on secret scanning and push protection.
7. **Install Renovate**, which [renovate.json](../renovate.json) configures to propose each new
   version of the module, the provider, the actions, Terraform, just and the emulator, held for
   three days after release and merged only after review.
8. **Turn on `DEPLOY_ENABLED` last**, after a plan from your own machine against a test tenant,
   or with `id_prefix = "test-"` beside production.

## Enterprise readiness

What this repository does about each of the practices a security team, an auditor or a platform
team will ask after:

| Practice | Here |
| -------- | ---- |
| **Detections as code**: each rule in version control, reviewed, tested and deployed by automation | Rules and tests in git; the pull request template asks how each was tested and how often it would fire; the deploy workflow is the only path to the tenant |
| **Every rule proved before it ships**, against the attack and its lookalikes | 125 cases for 42 rules, run in the Kusto engine on every pull request; each case checked to fail when the rule is broken |
| **Each rule documented** for the analyst who gets its alert: what it means, why it exists, what to do | The rule's opening comment, its `description` and `recommended_actions`; compare Palantir's [Alerting and Detection Strategy framework](https://github.com/palantir/alerting-detection-strategy-framework) |
| **Coverage measured** against [MITRE ATT&CK](https://attack.mitre.org/) | A house rule requires a tactic and a technique; [docs/rules.md](rules.md) reports the coverage |
| **Least privilege and separation of duties** | Plans with a read-only identity; applies only from the `production` environment, after its reviewers approve; code owners review every change |
| **No stored secrets** | OIDC sign-in; gitleaks on every commit; GitHub's push protection |
| **State kept safe** | Remote state in Azure Storage, locked while in use; one deployment at a time; the storage firewall opened to the runner only for the run |
| **The supply chain pinned** | Actions by commit SHA, the emulator by digest, Kusto.Language by SHA-256, and the module, the provider, Terraform, ldo and LibreDevOpsHelpers by version; Renovate proposes each update for review |
| **Changes recorded and reversible** | The plan in each pull request; git history; a revert to roll back |
| **Destructive automation gated** | The module refuses automated response actions unless they are explicitly allowed |
| **Alert volume known before deployment** | `just measure` counts the alerts a rule would have raised over 30 days; Defender raises at most 150 alerts a run for a rule, so a noisy rule also hides alerts |
| **Validated against the real schema** | The module runs each new or changed query in the tenant before it creates or changes the rule |
| **Fast where it matters** | Nineteen continuous rules, kept within Defender's limits by `just lint` and `just gate` |

What an organisation adds, which this repository leaves to you:

- **Drift detection**: a scheduled plan that fails when the tenant no longer matches `main`, so a
  change made in the portal is found the same day, not at the next deployment.
- **A stage before production**: a test tenant, or a second stack with an `id_prefix`, applied
  first.
- **Feedback from triage**: each rule's true and false positives, from the incidents it raised,
  to decide what to tune and what to retire ([a rule's life](lifecycle.md)).
- **An owner and a review date for each rule**, so none outlives the reason it was written.

## Hunts beside the rules

Rules are not the only queries worth keeping as code. `hunts/` holds hunting queries: questions
for the whole estate (what is rare, what is new, what is regular in time), which an analyst runs
rather than Defender. They go through the first two engines, early validation (`just lint`: the
YAML, and each hunt against `schema/hunt.schema.json`) and the Kusto engine (`just test-hunts`:
each case's rows in, rows or none out), but never the third: Terraform deploys only `rules/`.
[Hunting](hunting.md) covers writing them, and when one should become a rule.

## Read more

- Microsoft: [Create and manage custom detection rules](https://learn.microsoft.com/defender-xdr/custom-detection-rules),
  and the [detectionRule resource](https://learn.microsoft.com/graph/api/resources/security-detectionrule)
  in Microsoft Graph.
- Microsoft: [the Kusto emulator](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-overview).
- HashiCorp: [the azurerm backend](https://developer.hashicorp.com/terraform/language/backend/azurerm),
  where the state is kept and how it is locked.
- GitHub: [OpenID Connect in Azure](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-azure).
- OpenSSF Scorecard: [pinned dependencies](https://github.com/ossf/scorecard/blob/main/docs/checks.md#pinned-dependencies).
