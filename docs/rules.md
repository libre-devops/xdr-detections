# The rules

Written by `just catalogue` from the rules and their tests: do not edit it by hand. 42 rules, tested by 125 cases.

## cloud-apps

| Rule | Severity | Runs | ATT&CK | Tests |
| ---- | -------- | ---- | ------ | ----- |
| [Administrative action from an anonymising proxy](../rules/cloud-apps/admin-activity-from-anonymous-proxy.yaml) | high | hourly | [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1090.003](https://attack.mitre.org/techniques/T1090/003/) | [2](../tests/cloud-apps/admin-activity-from-anonymous-proxy.yaml) |
| [Exchange Online auditing turned off](../rules/cloud-apps/audit-logging-turned-off.yaml) | high | continuous | [T1562.008](https://attack.mitre.org/techniques/T1562/008/) | [3](../tests/cloud-apps/audit-logging-turned-off.yaml) |
| [Consent granted to an app for mail, files or the directory](../rules/cloud-apps/oauth-consent-to-risky-permissions.yaml) | high | hourly | [T1528](https://attack.mitre.org/techniques/T1528/), [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | [2](../tests/cloud-apps/oauth-consent-to-risky-permissions.yaml) |
| [Account given a privileged Entra ID role](../rules/cloud-apps/privileged-role-assigned.yaml) | high | hourly | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) | [2](../tests/cloud-apps/privileged-role-assigned.yaml) |
| [Burst of anonymous sharing links from one account](../rules/cloud-apps/anonymous-links-burst.yaml) | medium | hourly | [T1567](https://attack.mitre.org/techniques/T1567/) | [3](../tests/cloud-apps/anonymous-links-burst.yaml) |
| [Mass file deletion in SharePoint or OneDrive by one account](../rules/cloud-apps/mass-file-deletion.yaml) | medium | 3 hours | [T1485](https://attack.mitre.org/techniques/T1485/) | [3](../tests/cloud-apps/mass-file-deletion.yaml) |

## email

| Rule | Severity | Runs | ATT&CK | Tests |
| ---- | -------- | ---- | ------ | ----- |
| [Inbox rule hides messages about payments or security](../rules/email/inbox-rule-hides-mail.yaml) | high | hourly | [T1114.002](https://attack.mitre.org/techniques/T1114/002/), [T1564.008](https://attack.mitre.org/techniques/T1564/008/) | [3](../tests/email/inbox-rule-hides-mail.yaml) |
| [Internal mailbox sending phishing or malware](../rules/email/internal-sender-sends-threats.yaml) | high | hourly | [T1078](https://attack.mitre.org/techniques/T1078/), [T1534](https://attack.mitre.org/techniques/T1534/) | [2](../tests/email/internal-sender-sends-threats.yaml) |
| [Mail forwarded to an address outside the organisation](../rules/email/mail-forwarded-outside.yaml) | high | hourly | [T1114.003](https://attack.mitre.org/techniques/T1114/003/) | [4](../tests/email/mail-forwarded-outside.yaml) |
| [Full Access to a mailbox granted to another account](../rules/email/mailbox-full-access-granted.yaml) | medium | hourly | [T1098.002](https://attack.mitre.org/techniques/T1098/002/) | [2](../tests/email/mailbox-full-access-granted.yaml) |
| [Phishing message delivered and still in inboxes](../rules/email/phishing-delivered-to-inbox.yaml) | medium | hourly | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | [3](../tests/email/phishing-delivered-to-inbox.yaml) |
| [Phishing or malware link clicked through](../rules/email/phishing-link-clicked-through.yaml) | medium | continuous | [T1204.001](https://attack.mitre.org/techniques/T1204/001/), [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | [3](../tests/email/phishing-link-clicked-through.yaml) |
| [Program, script or disk image delivered as an email attachment](../rules/email/risky-attachment-delivered.yaml) | medium | hourly | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | [2](../tests/email/risky-attachment-delivered.yaml) |

## endpoint

| Rule | Severity | Runs | ATT&CK | Tests |
| ---- | -------- | ---- | ------ | ----- |
| [Active Directory reconnaissance tooling](../rules/endpoint/ad-reconnaissance-tooling.yaml) | high | hourly | [T1069](https://attack.mitre.org/techniques/T1069/), [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1482](https://attack.mitre.org/techniques/T1482/) | [3](../tests/endpoint/ad-reconnaissance-tooling.yaml) |
| [Attempt to turn off AMSI script scanning](../rules/endpoint/amsi-bypass-attempt.yaml) | high | continuous | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | [3](../tests/endpoint/amsi-bypass-attempt.yaml) |
| [Microsoft Defender protection turned off or excluded from the command line](../rules/endpoint/defender-protection-turned-off.yaml) | high | hourly | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | [3](../tests/endpoint/defender-protection-turned-off.yaml) |
| [Windows event log cleared from the command line](../rules/endpoint/event-log-cleared.yaml) | high | continuous | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | [3](../tests/endpoint/event-log-cleared.yaml) |
| [Kerberos ticket theft or forgery tooling](../rules/endpoint/kerberos-ticket-tooling.yaml) | high | hourly | [T1550.003](https://attack.mitre.org/techniques/T1550/003/), [T1558.001](https://attack.mitre.org/techniques/T1558/001/), [T1558.003](https://attack.mitre.org/techniques/T1558/003/), [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | [3](../tests/endpoint/kerberos-ticket-tooling.yaml) |
| [One process changed the extension of 100 files in five minutes](../rules/endpoint/mass-file-extension-change.yaml) | high | hourly | [T1486](https://attack.mitre.org/techniques/T1486/) | [3](../tests/endpoint/mass-file-extension-change.yaml) |
| [Mimikatz commands on a command line](../rules/endpoint/mimikatz-command-line.yaml) | high | continuous | [T1003.001](https://attack.mitre.org/techniques/T1003/001/), [T1003.006](https://attack.mitre.org/techniques/T1003/006/), [T1558.001](https://attack.mitre.org/techniques/T1558/001/) | [3](../tests/endpoint/mimikatz-command-line.yaml) |
| [Active Directory database (NTDS.dit) copied](../rules/endpoint/ntds-database-copied.yaml) | high | continuous | [T1003.003](https://attack.mitre.org/techniques/T1003/003/) | [3](../tests/endpoint/ntds-database-copied.yaml) |
| [Files copied out with rclone](../rules/endpoint/rclone-exfiltration.yaml) | high | hourly | [T1048](https://attack.mitre.org/techniques/T1048/), [T1567.002](https://attack.mitre.org/techniques/T1567/002/) | [3](../tests/endpoint/rclone-exfiltration.yaml) |
| [Credential registry hive saved to a file](../rules/endpoint/registry-hives-saved.yaml) | high | continuous | [T1003.002](https://attack.mitre.org/techniques/T1003/002/), [T1003.004](https://attack.mitre.org/techniques/T1003/004/), [T1003.005](https://attack.mitre.org/techniques/T1003/005/) | [3](../tests/endpoint/registry-hives-saved.yaml) |
| [Remote command output written to an admin share (Impacket)](../rules/endpoint/remote-command-output-to-admin-share.yaml) | high | continuous | [T1021.002](https://attack.mitre.org/techniques/T1021/002/), [T1047](https://attack.mitre.org/techniques/T1047/) | [3](../tests/endpoint/remote-command-output-to-admin-share.yaml) |
| [Shadow copies, backups or boot recovery deleted from the command line](../rules/endpoint/shadow-copies-deleted.yaml) | high | continuous | [T1490](https://attack.mitre.org/techniques/T1490/) | [4](../tests/endpoint/shadow-copies-deleted.yaml) |
| [WMI event subscription created from the command line](../rules/endpoint/wmi-event-subscription-created.yaml) | high | hourly | [T1047](https://attack.mitre.org/techniques/T1047/), [T1546.003](https://attack.mitre.org/techniques/T1546/003/) | [3](../tests/endpoint/wmi-event-subscription-created.yaml) |
| [Burst of discovery commands from one account](../rules/endpoint/discovery-command-burst.yaml) | medium | hourly | [T1016](https://attack.mitre.org/techniques/T1016/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1049](https://attack.mitre.org/techniques/T1049/), [T1082](https://attack.mitre.org/techniques/T1082/), [T1087](https://attack.mitre.org/techniques/T1087/) | [5](../tests/endpoint/discovery-command-burst.yaml) |
| [Account added to a device's local Administrators group](../rules/endpoint/local-administrators-member-added.yaml) | medium | hourly | [T1078](https://attack.mitre.org/techniques/T1078/), [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | [4](../tests/endpoint/local-administrators-member-added.yaml) |
| [Built-in Windows tool downloads from a URL](../rules/endpoint/lolbin-remote-download.yaml) | medium | hourly | [T1105](https://attack.mitre.org/techniques/T1105/), [T1218.005](https://attack.mitre.org/techniques/T1218/005/), [T1218.010](https://attack.mitre.org/techniques/T1218/010/) | [3](../tests/endpoint/lolbin-remote-download.yaml) |
| [Office application wrote an executable or script](../rules/endpoint/office-writes-executable.yaml) | medium | hourly | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | [3](../tests/endpoint/office-writes-executable.yaml) |
| [PowerShell runs a script straight from the internet](../rules/endpoint/powershell-download-cradle.yaml) | medium | hourly | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1105](https://attack.mitre.org/techniques/T1105/) | [3](../tests/endpoint/powershell-download-cradle.yaml) |
| [Command run on a device through a PsExec-style service](../rules/endpoint/psexec-service-on-target.yaml) | medium | hourly | [T1021.002](https://attack.mitre.org/techniques/T1021/002/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | [3](../tests/endpoint/psexec-service-on-target.yaml) |
| [Remote access tool running on a device for the first time](../rules/endpoint/remote-access-tool-new-to-device.yaml) | medium | daily | [T1219.002](https://attack.mitre.org/techniques/T1219/002/) | [3](../tests/endpoint/remote-access-tool-new-to-device.yaml) |
| [Run key set to start a script host or a file in a public folder](../rules/endpoint/run-key-launches-script-host.yaml) | medium | hourly | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | [4](../tests/endpoint/run-key-launches-script-host.yaml) |
| [Scheduled task created to run a script host, a download or a public file](../rules/endpoint/scheduled-task-runs-script-host.yaml) | medium | hourly | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | [3](../tests/endpoint/scheduled-task-runs-script-host.yaml) |
| [Service set to run a script host or a file in a public folder](../rules/endpoint/service-runs-from-user-path.yaml) | medium | hourly | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | [4](../tests/endpoint/service-runs-from-user-path.yaml) |
| [Program connected to a tunnelling service](../rules/endpoint/tunnelling-service-connection.yaml) | medium | hourly | [T1090](https://attack.mitre.org/techniques/T1090/), [T1572](https://attack.mitre.org/techniques/T1572/) | [2](../tests/endpoint/tunnelling-service-connection.yaml) |

## identity

| Rule | Severity | Runs | ATT&CK | Tests |
| ---- | -------- | ---- | ------ | ----- |
| [Account added to a privileged Active Directory group](../rules/identity/privileged-group-member-added.yaml) | high | hourly | [T1078.002](https://attack.mitre.org/techniques/T1078/002/), [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | [3](../tests/identity/privileged-group-member-added.yaml) |
| [An account's SID history was changed](../rules/identity/sid-history-changed.yaml) | high | continuous | [T1134.005](https://attack.mitre.org/techniques/T1134/005/) | [2](../tests/identity/sid-history-changed.yaml) |
| [Successful sign-in from an address that sprayed passwords](../rules/identity/sign-in-after-password-spray.yaml) | high | hourly | [T1078](https://attack.mitre.org/techniques/T1078/), [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | [3](../tests/identity/sign-in-after-password-spray.yaml) |
| [An account's Kerberos delegation was changed](../rules/identity/kerberos-delegation-changed.yaml) | medium | hourly | [T1098](https://attack.mitre.org/techniques/T1098/), [T1134.001](https://attack.mitre.org/techniques/T1134/001/) | [2](../tests/identity/kerberos-delegation-changed.yaml) |
| [Password spray from one address](../rules/identity/password-spray-from-one-address.yaml) | medium | hourly | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | [4](../tests/identity/password-spray-from-one-address.yaml) |

## ATT&CK coverage

Defender takes only a rule's first tactic today; this counts every tactic it maps.

| Tactic | Rules |
| ------ | ----- |
| Reconnaissance | 0: none yet |
| Resource Development | 0: none yet |
| Initial Access | 8: admin-activity-from-anonymous-proxy, internal-sender-sends-threats, oauth-consent-to-risky-permissions, office-writes-executable, phishing-delivered-to-inbox, phishing-link-clicked-through, risky-attachment-delivered, sign-in-after-password-spray |
| Execution | 8: office-writes-executable, phishing-link-clicked-through, powershell-download-cradle, psexec-service-on-target, remote-command-output-to-admin-share, risky-attachment-delivered, scheduled-task-runs-script-host, wmi-event-subscription-created |
| Persistence | 9: kerberos-delegation-changed, local-administrators-member-added, mailbox-full-access-granted, privileged-group-member-added, privileged-role-assigned, run-key-launches-script-host, scheduled-task-runs-script-host, service-runs-from-user-path, wmi-event-subscription-created |
| Privilege Escalation | 6: kerberos-delegation-changed, local-administrators-member-added, privileged-group-member-added, privileged-role-assigned, service-runs-from-user-path, sid-history-changed |
| Defense Evasion | 7: amsi-bypass-attempt, audit-logging-turned-off, defender-protection-turned-off, event-log-cleared, inbox-rule-hides-mail, lolbin-remote-download, sid-history-changed |
| Credential Access | 7: kerberos-ticket-tooling, mimikatz-command-line, ntds-database-copied, oauth-consent-to-risky-permissions, password-spray-from-one-address, registry-hives-saved, sign-in-after-password-spray |
| Discovery | 2: ad-reconnaissance-tooling, discovery-command-burst |
| Lateral Movement | 3: internal-sender-sends-threats, psexec-service-on-target, remote-command-output-to-admin-share |
| Collection | 2: inbox-rule-hides-mail, mail-forwarded-outside |
| Command and Control | 5: admin-activity-from-anonymous-proxy, lolbin-remote-download, powershell-download-cradle, remote-access-tool-new-to-device, tunnelling-service-connection |
| Exfiltration | 2: anonymous-links-burst, rclone-exfiltration |
| Impact | 3: mass-file-deletion, mass-file-extension-change, shadow-copies-deleted |
