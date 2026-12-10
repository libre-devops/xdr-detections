# Testing rules

`just test` runs `ldo xdr detections test` from [ldo](https://github.com/libre-devops/ldo-cli)
against every rule under `rules/`, with the cases in the file of the same name under `tests/`.
Hunts are tested the same way by `just test-hunts`, with rows or none in place of an alert:
[Hunting](hunting.md) describes the differences.

## How a case runs

For each run, ldo makes a scratch database in the emulator with Defender's advanced hunting
tables, and drops it at the end. For each case it empties the tables, loads the case's rows, and
runs the rule's query as it is deployed: `just test` passes `--exclusions exclusions`, so each
exclusion in force ends the query of each rule it names, as Terraform writes it. A case passes
when:

- with `expect: alert`, the query returns at least one row (exactly `count` rows, if the case
  gives a count); with `expect: no_alert`, it returns none;
- and the result has the columns Defender needs to raise an alert: `Timestamp`, `ReportId` unless
  the query reads only `Alert` tables, and `DeviceId` when it reads a `Device` table;
- and the result has every column the rule maps in `entity_mappings` and `custom_details`.

The columns are checked in every case, alerting or not, because Defender checks the query's
columns, not its rows. A rule with no test file fails, and so does a test file with a mistake in
it, at the line and column of the mistake.

## The test file

```yaml
cases:
  - name: wevtutil clears the Security log # unique in the file; --case picks it
    description: Optional. Why this case matters, for a lookalike especially.
    expect: alert # or no_alert
    count: 1 # optional, with alert only: exactly this many rows
    rows:
      DeviceProcessEvents: # a table, and its rows
        - Timestamp: -1m
          ReportId: 3001
          DeviceId: 9e4f1a2b3c
          FileName: wevtutil.exe
          ProcessCommandLine: wevtutil.exe cl Security
      DeviceEvents: [] # a table can be given empty
```

A column not given is empty (null). Each value is checked against the column's type:

| Type | Write | For example |
| ---- | ----- | ----------- |
| `string` | text; quote anything YAML would read as something else | `"True"`, `"{default}"`, `"a: b"` |
| `datetime` | an offset from now, `now`, or an ISO time | `-10m`, `-2h`, `-1d`, `2026-12-07T09:00:00Z` |
| `long`, `int` | a whole number | `3001` |
| `real` | a number | `0.75` |
| `bool` | `true` or `false` | `true` |
| `dynamic` | any mapping or list | `{GroupSid: S-1-5-32-544}` |
| `guid` | a GUID | `5f1c2a7e-0b44-4c1e-9d0a-1f2e3d4c5b6a` |
| `timespan` | a duration | `00:05:00` |

## Choosing what to run

```sh
just test                                   # every rule
just test --case "Real-time monitoring turned off" --case "Protection turned back on and preferences read"
just test -o json                           # for a script: one record per case
```

## The tables

ldo ships Defender's 41 advanced hunting tables, made from the schemas Microsoft publishes for
testing Sentinel's KQL. A rule reading a table of your own (a Sentinel table, say) can be tested
with `--tables FILE`, a JSON file of `{"tables": {"Name": {"Column": "type"}}}`:

```sh
just test --tables tables/our-tables.json
```

## The emulator

Microsoft's Kusto emulator runs in a container on your machine, pinned by digest in the
`justfile`; Renovate opens a pull request when Microsoft publishes a new one. `just emulator`
starts it with Podman or Docker, published on `127.0.0.1` only, and ldo refuses to send rows to any
engine that is not on this machine. Microsoft builds it for x86-64 only: on an Arm Mac it runs
under emulation, slowly. Starting it accepts Microsoft's licence, which `just emulator-licence`
shows.

## What the tests cannot tell you

- **The look-back.** The emulator queries every row a case gives it, where Defender reads only the
  rule's look-back. Give rows recent timestamps; a case cannot show that an old event is ignored.
- **The tenant's data.** Whether the tenant has a table's data at all, and how often the rule would
  fire. Run the query in advanced hunting over the last 30 days before the pull request:
  `just measure` does it for every rule you name
  ([Working in PowerShell](powershell.md#how-often-a-rule-would-fire)).
- **Defender's own functions** (see [Writing a rule](writing-a-rule.md)), **or continuous rules'
  limits**, which `just lint` and `just gate` check instead ([continuous rules](how-it-works.md#continuous-nrt-rules)).
- **A column Defender has since renamed.** The tables come with ldo. The deploy workflow runs each
  query in the tenant before the rule is created or changed, which catches it there.
- **What a value or a column means.** A case's rows are its author's idea of what Defender writes,
  and the emulator checks the query against those rows, not against Defender: if both are wrong,
  both agree. `sid-history-changed` once looked for `SID History changed`, its rows said the same,
  and it passed; Defender writes `SID-History changed`, so in a tenant it never fired. And in
  `IdentityDirectoryEvents` the `Account` columns are whoever made a change, and the `Target`
  columns the account changed. Copy `ActionType` values from the schema reference in advanced
  hunting, and check what each column holds there or in [Microsoft's
  documentation](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables), before
  writing the rows. Filter on values the schema confirms; a field it does not document is safer
  shown in the result than filtered on.
