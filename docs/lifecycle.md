# A rule's life

## An idea

A threat report, an incident, a red team's finding, or a gap in [ATT&CK coverage](coverage.md).
The ideas already agreed are in `coverage/plan.yaml`, slice by slice, each with the tables it
reads and its techniques. When one is written, delete its entry: `just lint` fails while a planned
name is also a rule or hunt.

## Written and tested

On a branch: `just new`, the cases first, then the query, then its `metadata`: who owns it, a
date to review it by, the licences its tables need, the benign activity it can fire on, and its
references. Until `just check` passes ([Writing a rule](writing-a-rule.md)).

## Reviewed

The pull request runs CI: the YAML, schema and KQL checks, the house rules and every rule's
tests. When
deployment is on, it also plans against the tenant, which shows exactly which rules would be
created, changed or deleted. The people in `.github/CODEOWNERS` review it, with the template's
30-day count of alerts (`just measure`) in front of them.

## Deployed

When it merges, the deploy workflow plans again and waits for the `production` environment's
reviewers to approve the apply. Before a rule is created or changed, the module runs its query in
the tenant, which proves its tables and columns against the tenant's own schema
([Deploying](deploying.md)).

## Tuned

- **How noisy it is now.** `just measure` counts what each rule would have raised over the last
  30 days, against today's data.
- **A false positive.** Add the event as a case that expects no alert, watch it fail, then change
  the query until it passes. The case is what keeps the noise from coming back.
- **A missed detection.** Add the missed event as a case that expects an alert, watch it fail,
  then fix the query.
- **One host, account or address that is noisy for a known reason.** When the query cannot tell it
  apart by what it does (a build agent fetching revocation lists with certutil does just what an
  attacker would), write an exclusion in `exclusions/` instead:

  ```yaml
  exclusions:
    - kind: hosts
      values: [build-agent-01.contoso.com]
      rules: [lolbin-remote-download]
      reason: The build agents fetch the internal CA's revocation lists with certutil.
      expires: "2027-06-30"
      ticket: CHG0040123
      columns: [DeviceName]
  ```

  `kind` is one of the rule's entity mappings (`hosts`, `accounts`, `ips` and the rest), and
  `columns` narrows it to the columns named: without it, every column the rule maps as that kind
  is matched. Values are matched whole and in any case. Quote the date, and keep it close: on the
  first plan after it, Terraform stops applying the exclusion, and `just lint` fails (and warns
  30 days before) until it is renewed with a new date and reason, or deleted. Add a case that
  shows what it leaves out and one that shows what it does not, as
  `tests/endpoint/lolbin-remote-download.yaml` does: `just test` runs the rules as they are
  deployed, with the exclusions in force.
- **Too noisy to leave on while it is tuned.** Set `status: disabled` in the rule's file. The rule
  stays in the tenant, switched off, until it is set back to `enabled`.

## Reviewed again

Each rule's `metadata.review_by` is the day to look at it again: is it still needed, does it still
fire on what it should, are its false positives still the known ones? `just lint` warns, and the
module warns at plan, once the day has passed. Then move it on, with any change the review found.

## Renamed

A rule's file name is its id in Defender. Renaming the file deletes the rule and creates a new
one, whose alerts start afresh; change `display_name` instead when only the name shown should
change.

## Retired

Delete the rule and its test file in one pull request, with any exclusion that names it:
`just lint` fails on an exclusion for a rule that is not there. The next apply deletes the rule
from the tenant; its past alerts stay in Defender.

## Kept current

Renovate opens a pull request for a new version of the module, the emulator, Terraform, just or an
action. Each runs every rule's tests, so a change in what the rules are tested against shows up
before it merges. Move each rule's `yaml-language-server` schema line to the module version with
it.

The module's version is in `terraform/main.tf`, in the docs, and in the line at the top of each rule
and exclusion that tells your editor which schema to check it against. `just bump` moves them all to
the Registry's newest version, and `just bump 4.1.2` to the one named, if the Registry has it.
`just lint` fails while any of them differ.

A new version of ATT&CK comes twice a year: `just attack 20.1` (with the new version) rewrites
`coverage/attack-enterprise.json`, and `just lint` then names each planned technique ATT&CK has
revoked, with what replaced it. A rule may keep a revoked technique until Defender takes the new
one, since its techniques go to Defender; [ATT&CK coverage](coverage.md) lists them.
