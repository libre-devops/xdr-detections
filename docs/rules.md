# The rules

Written by `just catalogue` from the rules and their tests: do not edit it by hand. 10 rules, tested by 35 cases.

## email

| Rule | Severity | Runs | ATT&CK | Tests |
| ---- | -------- | ---- | ------ | ----- |
| [Mail forwarded to an address outside the organisation](../rules/email/mail-forwarded-outside.yaml) | high | hourly | [T1114.003](https://attack.mitre.org/techniques/T1114/003/) | [4](../tests/email/mail-forwarded-outside.yaml) |
| [Phishing or malware link clicked through](../rules/email/phishing-link-clicked-through.yaml) | medium | hourly | [T1204.001](https://attack.mitre.org/techniques/T1204/001/), [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | [3](../tests/email/phishing-link-clicked-through.yaml) |

## endpoint

| Rule | Severity | Runs | ATT&CK | Tests |
| ---- | -------- | ---- | ------ | ----- |
| [Microsoft Defender protection turned off or excluded from the command line](../rules/endpoint/defender-protection-turned-off.yaml) | high | hourly | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | [3](../tests/endpoint/defender-protection-turned-off.yaml) |
| [Windows event log cleared from the command line](../rules/endpoint/event-log-cleared.yaml) | high | continuous | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | [3](../tests/endpoint/event-log-cleared.yaml) |
| [Shadow copies, backups or boot recovery deleted from the command line](../rules/endpoint/shadow-copies-deleted.yaml) | high | continuous | [T1490](https://attack.mitre.org/techniques/T1490/) | [4](../tests/endpoint/shadow-copies-deleted.yaml) |
| [Account added to a device's local Administrators group](../rules/endpoint/local-administrators-member-added.yaml) | medium | hourly | [T1078](https://attack.mitre.org/techniques/T1078/), [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | [4](../tests/endpoint/local-administrators-member-added.yaml) |
| [Built-in Windows tool downloads from a URL](../rules/endpoint/lolbin-remote-download.yaml) | medium | hourly | [T1105](https://attack.mitre.org/techniques/T1105/), [T1218.005](https://attack.mitre.org/techniques/T1218/005/), [T1218.010](https://attack.mitre.org/techniques/T1218/010/) | [3](../tests/endpoint/lolbin-remote-download.yaml) |
| [Run key set to start a script host or a file in a public folder](../rules/endpoint/run-key-launches-script-host.yaml) | medium | hourly | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [4](../tests/endpoint/run-key-launches-script-host.yaml) |

## identity

| Rule | Severity | Runs | ATT&CK | Tests |
| ---- | -------- | ---- | ------ | ----- |
| [Account added to a privileged Active Directory group](../rules/identity/privileged-group-member-added.yaml) | high | hourly | [T1078.002](https://attack.mitre.org/techniques/T1078/002/), [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | [3](../tests/identity/privileged-group-member-added.yaml) |
| [Password spray from one address](../rules/identity/password-spray-from-one-address.yaml) | medium | hourly | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | [4](../tests/identity/password-spray-from-one-address.yaml) |

## ATT&CK coverage

Defender takes only a rule's first tactic today; this counts every tactic it maps.

| Tactic | Rules |
| ------ | ----- |
| Reconnaissance | 0: none yet |
| Resource Development | 0: none yet |
| Initial Access | 1: phishing-link-clicked-through |
| Execution | 1: phishing-link-clicked-through |
| Persistence | 3: local-administrators-member-added, privileged-group-member-added, run-key-launches-script-host |
| Privilege Escalation | 2: local-administrators-member-added, privileged-group-member-added |
| Defense Evasion | 3: defender-protection-turned-off, event-log-cleared, lolbin-remote-download |
| Credential Access | 1: password-spray-from-one-address |
| Discovery | 0: none yet |
| Lateral Movement | 0: none yet |
| Collection | 1: mail-forwarded-outside |
| Command and Control | 1: lolbin-remote-download |
| Exfiltration | 0: none yet |
| Impact | 1: shadow-copies-deleted |
