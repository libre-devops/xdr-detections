# Writing a rule

This takes a new rule from nothing to a pull request. It assumes you can write a query in advanced
hunting; it does not assume you have written YAML tests, Terraform or a pull request before.

## 1. Start from the templates

```sh
just new endpoint certutil-encodes-a-file
```

That writes `rules/endpoint/certutil-encodes-a-file.yaml` and
`tests/endpoint/certutil-encodes-a-file.yaml`, which pass as they are. The file name becomes the
rule's id in Defender, so it is lower case words and hyphens, and no other rule may have it. The
folder is the rule's category: `cloud-apps`, `email`, `endpoint` or `identity`. If the rule is
one `coverage/plan.yaml` plans, use the name it gives, and delete its entry there.

## 2. Describe the attack before you write the query

Open the test file. Change the first case's rows to the events the attack leaves behind, with the
columns Defender records them in: the tests know Defender's tables, and say so if a column is
misspelt. Then add the lookalikes, the legitimate activity closest to the attack, each as a case
that expects no alert. Every rule here has at least one of each.

Run the case and watch it fail:

```sh
just test --case "certutil encodes a payload"
```

A test that has never failed has not shown it can tell the difference. [Testing rules](testing.md)
describes the test file in full.

## 3. Write the query

- **Return the columns Defender needs**: `Timestamp` and `ReportId`, and `DeviceId` too when the
  query reads a `Device` table. Without them Defender cannot raise the alert, and `just test`
  fails every case.
- **Return every column the rule maps**, in `entity_mappings` and `custom_details`.
- **Leave time out of the query**, unless the rule asks whether something is new (see the
  patterns below). Each run reads a look-back Defender sets from the schedule:

  | frequency | Runs | Reads the last |
  | --------- | ---- | -------------- |
  | `PT0S` | continuously, as events arrive | (each event once) |
  | `PT1H` | every hour | 4 hours |
  | `PT3H` | every 3 hours | 12 hours |
  | `PT12H` | every 12 hours | 48 hours |
  | `PT24H` | every day | 30 days |

- **Run a rule continuously (`PT0S`) when an alert is worth minutes**, and keep it within the
  limits Microsoft lists in
  [Create and manage custom detection rules](https://learn.microsoft.com/defender-xdr/custom-detection-rules):
  one table, only `where`, `extend`, `project` and the other operators that act on one event (no
  `has_any`, `has_all` or `in~`: write `X has "a" or X has "b"`), no comments, and each regular
  expression a quoted string (`"\\d"`, not `@"\d"`). The emulator does not check them;
  `just lint` and `just gate` do, and [continuous rules](how-it-works.md#continuous-nrt-rules)
  has the whole list.
- **Match what the attack has to do, not what it happens to be called.** The local
  Administrators rule matches the group's SID, which is the same in every language of Windows; the
  Run key rule matches what the value starts, not which folder it was written from.
- **Leave out Defender's own functions** (`FileProfile`, `DeviceFromIP`, `AssignedIPAddresses`,
  `SeenBy`): the emulator does not have them, so a rule using one cannot be tested here.
- **Write each `ActionType` as Defender writes it** (`"SID-History changed"`, `"LdapSearch"`): a
  value Defender never writes matches nothing, in the tenant and in your tests alike, which pass
  with the rows you wrote. `just lint` checks every value a rule or hunt compares against the
  list of each table's action types, and suggests the one meant. That list is the portal's schema
  reference, and tenants' own data sometimes spells a value differently (`"Directory Services
  replication"` where it lists `"Directory Service replication"`): add such a value to
  `schema/action-types-extra.yaml` with a source that shows it in real data, and compare both
  spellings, as [directory-replication-by-a-non-domain-controller](../rules/identity/directory-replication-by-a-non-domain-controller.yaml)
  does.

Change the query until every case passes.

### Patterns worth copying

- **A list to tune with, at the top.** `let trusted = dynamic([...])` in
  [powershell-download-cradle](../rules/endpoint/powershell-download-cradle.yaml), `approved` in
  [remote-access-tool-new-to-device](../rules/endpoint/remote-access-tool-new-to-device.yaml):
  whoever tunes the rule changes the list, not the logic, and adds a case for what they let
  through.
- **A burst, counted from its first event.** `row_window_session` in
  [discovery-command-burst](../rules/endpoint/discovery-command-burst.yaml) groups events that
  follow one another closely. `bin(Timestamp, 10m)` cuts at the clock's ten-minute marks instead,
  and splits a burst that crosses one; that rule has a case pinned to the clock to prove it.
- **New to this device.** A daily rule reads 30 days, so it can compare the last day with the
  rest: [remote-access-tool-new-to-device](../rules/endpoint/remote-access-tool-new-to-device.yaml)
  takes each tool's first sighting and keeps those from the last day (the one place `ago()`
  belongs).
- **Two steps, joined.** [sign-in-after-password-spray](../rules/identity/sign-in-after-password-spray.yaml)
  finds the spraying addresses with `let`, then joins the successful sign-ins to them.
- **Audit records' parameters as a bag.** Exchange's cmdlets arrive as a list of name and value
  pairs; `mv-apply ... make_bag(bag_pack(...))` in
  [inbox-rule-hides-mail](../rules/email/inbox-rule-hides-mail.yaml) turns them into fields.
- **What it is, not what it is called.** Group SIDs over group names, Mimikatz's `module::command`
  syntax over its file name, a renamed tool by its version information.

## 4. Describe the alert

- `severity`: `high` is acted on now, `medium` within the shift, `low` when there is time. An
  informational rule raises alerts nobody acts on, so the house rules refuse it: make it a hunting
  query instead.
- `recommended_actions`: what the analyst who gets the alert should do first.
- `mitre`: the tactic and techniques. Defender takes only the first tactic today, so put the main
  one first; list the others too, as the catalogue counts them. Each technique goes under a tactic
  ATT&CK gives it: Defender refuses the rule otherwise, and only when it is created. `just
  catalogue` checks it.
- `entity_mappings`: Defender needs at least one of `accounts`, `hosts`, `mailboxes` or `ips`.
- `custom_details`: a label for each extra column the analyst should see on the alert.

The comment at the top of the rule says why it exists and what keeps the lookalikes out: the next
person to tune it reads that first.

Then the `metadata` block at the foot of the template, which Terraform keeps out of Defender and
`schema/rule-metadata.schema.json` requires:

- `owner`: the team who answers for its alerts and its tuning.
- `review_by`: the day to look at it again, quoted (`"2027-06-30"`). `just lint` warns once it
  has passed.
- `licences`: the products whose data its tables come from, as Microsoft Learn names each table's
  source: `Microsoft Defender for Endpoint` for the `Device` tables, `Microsoft Defender for
  Identity` for the `Identity` ones, `Microsoft Defender for Office 365` for `Email` and
  `UrlClickEvents`, `Microsoft Defender for Cloud Apps` for `CloudAppEvents`, `Microsoft Entra ID
  P2` for the `EntraId` sign-in tables.
- `false_positives`: the benign activity it can fire on, and how to tell it apart.
- `references`: each table's page on Learn, each ATT&CK technique, and any write-up it follows.

## 5. Check everything, as CI will

```sh
just check
just catalogue   # then commit docs/rules.md, docs/coverage.md, docs/attack-navigator.json and README.md with the rule
```

`just check` runs `just gate` too, which parses every query with Kusto.Language: a query that
does not parse is named there, with the mistake, rather than failing every case in the emulator.

## 6. Open a pull request

The template asks what the rule is for, and how many alerts the query would have raised over the
last 30 days in advanced hunting: the tests prove the rule is right, but only the tenant's own data
shows how noisy it is. If you can sign in to the tenant, `just measure rules/endpoint/my-rule.yaml`
counts them ([Working in PowerShell](powershell.md#how-often-a-rule-would-fire)).
[A rule's life](lifecycle.md) covers what happens next.

## What the checks say

Each of these was made on purpose, to show what you would see.

A column misspelt in a test file, and a rule that dropped `DeviceId` from its `project`:

```text
RULE               CASE                                   EXPECT     ROWS  RESULT  DETAIL
event-log-cleared  -                                      -          -     fail    tests/endpoint/event-log-cleared.yaml:15:11: DeviceProcessEvents has no column ProcessCmdLine; did you mean ProcessCommandLine?
event-log-cleared  PowerShell clears every log in a loop  alert (2)  2     fail    the result has no DeviceId, which Defender needs to raise the alert
```

A query too broad for its lookalikes:

```text
RULE                     CASE                                     EXPECT    ROWS  RESULT  DETAIL
event-log-cleared-broad  An administrator reads and exports logs  no alert  1     fail    it alerted: the query returned 1 row
```

A misspelt operator in a query, from `just gate` (times left out):

```text
[ERROR] [Test-LdoKqlSyntax] KQL syntax: rules/endpoint/event-log-cleared.yaml:14:5: Query operator expected. (KS176)
[ERROR] [Test-LdoKqlSyntax] KQL syntax: rules/endpoint/event-log-cleared.yaml:14:10: Expected: ; (KS005)
```

An action type Defender never writes, from `just lint`:

```text
FILE                                     LINE  COLUMN  SEVERITY  RULE         MESSAGE
rules/identity/sid-history-changed.yaml  17    25      error     action-type  "SID History changed" is not an action type of IdentityDirectoryEvents, as Defender's schema lists them: did you mean "SID-History changed"?
```

An exclusion past its date, from `just lint`:

```text
FILE                          LINE  COLUMN  SEVERITY  RULE       MESSAGE
exclusions/build-agents.yaml  15    14      error     exclusion  expired on 2026-11-30, so it is not applied: renew it with a new date and reason, or delete it
```

A misspelt key in a rule, from `just lint`:

```text
FILE                                   LINE  COLUMN  SEVERITY  RULE                MESSAGE
rules/endpoint/event-log-cleared.yaml  21    3       error     schema-unknown-key  alert.recomended_actions: not a key here: did you mean recommended_actions?
```

A value Terraform reads differently from YAML 1.2:

```text
FILE     LINE  COLUMN  SEVERITY  RULE          MESSAGE
on.yaml  2     9       warning   boolean-word  on is text, as YAML 1.2 and yq read it, but true to Terraform's yamldecode and YAML 1.1: quote it to keep it text, or write true
```
