# Hunting

A rule alerts on an event as it happens. A hunt asks a question of the whole estate over days or
weeks: which programs start a shell on only one device, which process calls home on a timer,
which account reached five devices it had never used. The answer is a short list of leads for an
analyst to read, not an alert.

|  | A rule | A hunt |
| --- | --- | --- |
| Lives in | `rules/<category>/` | `hunts/<category>/` |
| Runs | on Defender's schedule, deployed by Terraform | when an analyst runs it: `just hunt` |
| Reads | the look-back Defender gives the schedule | the time its own query asks for, up to the 30 days advanced hunting keeps |
| Returns | one row per alert, with `Timestamp`, `ReportId` and the entities | any columns, summarised however the question needs |
| Tested with | `just test`: alert or no alert | `just test-hunts`: rows or no rows |

The hunts here find what no single event shows: something rare across the estate, something new
against a baseline, something regular in time, or two tables that together say more than either.
[The hunts](hunts.md) lists each one with the question it answers.

## 1. Start from the templates

```sh
just new-hunt endpoint my-hunt-name
```

That writes `hunts/endpoint/my-hunt-name.yaml` and `tests/hunts/endpoint/my-hunt-name.yaml`, which
pass as they are. The name must be new among the rules and the hunts alike, since ldo finds a
hunt's tests by its file name. A hunt file holds:

```yaml
title: Shells started by rare parents
question: >-
  Which processes start a command shell or script host on only one or two devices?
mitre:
  - tactic: Execution
    techniques: [T1059]
tables: [DeviceProcessEvents] # the tables the query reads; just lint checks they match
query: |
  DeviceProcessEvents
  | where Timestamp > ago(7d)
  ...
triage: >-
  What to do with each row: what makes one benign, and what makes one worth escalating.
promote: >-
  Whether this could become a rule, and how, or why it stays a hunt.
```

`schema/hunt.schema.json` describes it, and `just lint` checks every hunt against it.

## 2. Describe what it must find, and what it must not

Open the test file. As for a rule, write the rows the behaviour leaves behind first, then the
lookalikes: the legitimate activity closest to it. A hunt's case expects `rows` or `no_rows`, and
may name the `columns` its result must have, so a change that drops a column an analyst needs
fails:

```yaml
cases:
  - name: An unknown updater starts cmd on one device
    expect: rows
    count: 1 # optional: exactly this many rows
    columns: [Parent, Devices, Launches, LastSeen, ProcessCommandLine]
    rows:
      DeviceProcessEvents:
        - {Timestamp: -2h, DeviceId: 9e4f1a2b3c, InitiatingProcessFileName: updater.exe, FileName: cmd.exe}
  - name: The same parent on three devices, in any case, is common
    expect: no_rows
    rows:
      DeviceProcessEvents:
        - {Timestamp: -3h, DeviceId: 9e4f1a2b3c, InitiatingProcessFileName: excel.exe, FileName: cmd.exe}
        - {Timestamp: -2h, DeviceId: 7a6b5c4d3e, InitiatingProcessFileName: excel.exe, FileName: cmd.exe}
        - {Timestamp: -1h, DeviceId: 1c2d3e4f5a, InitiatingProcessFileName: EXCEL.EXE, FileName: CMD.EXE}
```

Rows, times and types work as they do for a rule ([Testing rules](testing.md)). Unlike a rule, a
hunt says in its query how far back it reads, so a case can prove an old event is left out: give
it a row from before the window (`-8d` for a hunt over seven days) and expect no rows. Where many
rows are alike, a YAML anchor writes one and aliases repeat it, as
`tests/hunts/cloud-apps/downloads-above-own-baseline.yaml` does for its twenty downloads.

Run the case, and watch it fail before the query is written:

```sh
just test-hunts --case "An unknown updater starts cmd on one device"
```

Each lookalike should guard one line of the query: take that line out, and that case, and only
that case, should fail. If removing a line fails nothing, either the line is not needed or a case
is missing.

## 3. Write the query

A hunt may use all of KQL: `summarize`, `join`, `let`, comments. The hunts here use five patterns,
each with a trap the emulator has caught:

- **Stacking**: count each value across the estate and keep the rare ones
  (`rare-parent-of-shell`, `lsass-opened-by-rare-process`). `summarize ... by` is case sensitive:
  group by `tolower(...)`, or `EXCEL.EXE` and `excel.exe` each look rare. Group by a full path,
  not a file name, when a renamed or misplaced copy is the point, and by an id, not a name,
  wherever a name can be copied (`rare-oauth-app-consents` counts applications by
  `OAuthAppId`, since an imitation takes the name of one everyone uses).
- **First seen**: compare the last day with the month before (`first-seen-untrusted-binary`,
  `new-sender-domain-link-clicked`, `rare-oauth-app-consents`). After a `join kind=leftouter`,
  the right side's columns are empty for rows it did not match, and `IsTrusted == false` is not
  true of an empty value: say `isnull(IsTrusted) or IsTrusted == false`.
- **A baseline per account**: judge each account against its own past
  (`account-on-many-new-devices`, `downloads-above-own-baseline`). An account with no past has
  empty baseline columns: `coalesce(...)` them to zero, or the comparison drops the newest
  accounts, which are often the interesting ones.
- **Timing**: sort, then compare each row with the one before it using `prev()`
  (`beaconing-at-regular-intervals`, `two-countries-within-an-hour`, and
  `privileged-group-held-briefly`, which pairs each removal with the addition before it). After a
  sort by account and time, the row before an account's first event is another account's last:
  check that `prev()` is the same account before comparing anything else. Pair neighbouring
  rows rather than the first and last of a group (`min()` of one, `max()` of the other): those
  join two separate episodes into one long one, and miss both. To group by hour, use
  `bin_at(Timestamp, 1h, now())`, hours counted back from now, as
  `distributed-password-spray` does: clock hours (`bin(Timestamp, 1h)`) split a burst that
  crosses the hour, and make a test fail when it runs near one.
- **Correlation**: join two tables on what they share (`new-sender-domain-link-clicked` joins
  mail and clicks on `NetworkMessageId`). Know how many rows each side has for one thing:
  `EmailEvents` has one for each recipient, so a message to fifty people joined to one click is
  fifty rows. Summarise to one row per message first.

To keep one row's details together, use `arg_max(Timestamp, DeviceName, ProcessCommandLine)`:
two `take_any()` calls can each pick a different row.

## 4. Say what to do with its rows

`triage` is for the analyst who runs the hunt next month and has never seen it: what makes a row
benign, what makes one worth escalating, and the first thing to do. `promote` says whether the
hunt could become a rule (below), and how, or why it stays a hunt.

## 5. Check and test, as CI will

```sh
just lint         # the YAML, the hunt schema, and that each hunt's tables are those its query reads
just test-hunts   # every hunt's cases in the emulator
```

## Running a hunt in the tenant

```sh
just hunt hunts/endpoint/rare-parent-of-shell.yaml -p hunting   # a profile with ThreatHunting.Read.All
just hunt hunts/endpoint/rare-parent-of-shell.yaml --endpoint   # Device tables only, as the Azure CLI's sign-in
just hunt hunts/email/rare-attachment-types.yaml -p hunting -o csv > rare-attachments.csv
```

`just hunt` reads the hunt's query with `ldo yaml get` and runs it with `ldo xdr hunt`, through
Microsoft Graph. Graph needs `ThreatHunting.Read.All`, which the Azure CLI's sign-in never has, so
name an ldo profile whose app has it, or pass `--endpoint` for a hunt over the Device tables
alone. In PowerShell, after `Connect-AzAccount`:

```powershell
$query = Get-LdoYamlValue -Path ./hunts/endpoint/rare-parent-of-shell.yaml -Field query
Invoke-LdoDefenderHuntingQuery -Query $query | Format-Table
```

Or paste the query into advanced hunting in the Defender portal.

## From a hunt to a rule

A hunt becomes a rule when its rows are reliably worth an alert, and each row can say which event
it came from. That needs:

- **A row per event**, with `Timestamp` and `ReportId` (and `DeviceId` for a Device table): a
  result summarised across devices has no single event to raise an alert on. Keep them with
  `arg_max(Timestamp, ReportId, ...)`, as `password-spray-from-one-address` does.
- **A window the schedule reads.** A daily rule reads 30 days, an hourly one 4 hours. A hunt that
  needs a month's baseline can only become a daily rule.
- **Few enough rows**, nearly all of them worth an analyst's time, over 30 days in the tenant:
  `just measure` counts them for a rule.

Most of the hunts here stay hunts: their value is the shape across the estate, which an analyst
reads better than an alert does. When a hunt keeps finding the same thing, write a rule for that
thing by name (as `remote-access-tool-new-to-device` does for remote access tools), and keep the
hunt for what comes next.

## What the tests cannot tell you

- **What a column means.** A case's rows are its author's idea of what Defender writes, and the
  emulator checks the query against those rows, not against Defender. If both are wrong, both
  agree. In `IdentityDirectoryEvents`, for a group change, the `Account` columns are whoever made
  the change and `TargetAccountUpn` is the member: a hunt and its tests that took `AccountName`
  for the member would pass, and find the wrong person. Check each column in the schema
  reference in advanced hunting, or in [Microsoft's
  documentation](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables), before
  writing the rows ([Testing rules](testing.md#what-the-tests-cannot-tell-you) has a rule that
  never fired for want of a hyphen).
- **What Defender records.** Defender does not record every event: it limits repeated network
  connections, for one, which matters to a hunt that counts them. A hunt with no rows has found
  nothing in what was recorded.
- **How many rows the tenant gives.** The thresholds here (two devices, twelve connections, five
  new devices) suit a mid-sized estate; a large one may want them higher. Run the hunt over the
  tenant's data and tune them, then change the cases to match.
- **The tenant's data.** Whether the tenant records a table at all: the `Identity` tables need
  Defender for Identity, `CloudAppEvents` Defender for Cloud Apps, and each hunt's `tables` says
  which it reads.
- **Defender's own functions**, which the emulator does not have (see
  [Writing a rule](writing-a-rule.md)).
