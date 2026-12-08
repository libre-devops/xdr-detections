## What this changes

<!-- The rule(s) or hunt(s) added, changed or removed, and why: the threat, the gap, or the noise. -->

## How it was tested

- [ ] Each new or changed rule has cases for the behaviour it is for (`expect: alert`) and for the lookalikes it must stay quiet on (`expect: no_alert`)
- [ ] Each new or changed hunt has cases for what it must find (`expect: rows`) and the lookalikes it must not (`expect: no_rows`), each guarding a line of its query
- [ ] `just check` passes on my machine
- [ ] The query was run in advanced hunting over the last 30 days (`just measure`, signed in to the tenant), and the number of alerts it would have raised is below

| Rule | Alerts it would have raised in 30 days | Of them, true positives |
| ---- | -------------------------------------- | ----------------------- |
|      |                                        |                         |

## For the reviewer

- [ ] The comment at the top of each rule says why it exists and what keeps the lookalikes out
- [ ] Severity, ATT&CK mapping and recommended actions fit what the alert means
- [ ] Anything left out on purpose (an exclusion, a threshold) is explained where it is
