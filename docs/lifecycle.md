# A rule's life

## An idea

A threat report, an incident, a red team's finding, or a gap in the ATT&CK coverage at the foot of
[the catalogue](rules.md).

## Written and tested

On a branch: `just new`, the cases first, then the query, until `just check` passes
([Writing a rule](writing-a-rule.md)).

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
- **Too noisy to leave on while it is tuned.** Set `status: disabled` in the rule's file. The rule
  stays in the tenant, switched off, until it is set back to `enabled`.

## Renamed

A rule's file name is its id in Defender. Renaming the file deletes the rule and creates a new
one, whose alerts start afresh; change `display_name` instead when only the name shown should
change.

## Retired

Delete the rule and its test file in one pull request. The next apply deletes the rule from the
tenant; its past alerts stay in Defender.

## Kept current

Renovate opens a pull request for a new version of the module, the emulator, Terraform, just or an
action. Each runs every rule's tests, so a change in what the rules are tested against shows up
before it merges.
