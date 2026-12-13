# The hunts

Written by `just catalogue` from the hunts and their tests: do not edit it by hand. 18 hunts, tested by 85 cases. Run one in the tenant with `just hunt hunts/<category>/<name>.yaml`; [Hunting](hunting.md) says how to read its rows.

## cloud-apps

| Hunt | The question it answers | Reads | ATT&CK | Tests |
| ---- | ----------------------- | ----- | ------ | ----- |
| [Downloads far above the account's own busiest day](../hunts/cloud-apps/downloads-above-own-baseline.yaml) | Which accounts downloaded twenty or more files from cloud apps today, more than three times as many as on their own busiest day of the two weeks before? | CloudAppEvents | [T1530](https://attack.mitre.org/techniques/T1530/), [T1567.002](https://attack.mitre.org/techniques/T1567/002/) | [4](../tests/hunts/cloud-apps/downloads-above-own-baseline.yaml) |
| [Applications consented to by few people](../hunts/cloud-apps/rare-oauth-app-consents.yaml) | Which applications did one or two people consent to for the first time this week, with no one else in the organisation using them this month? | CloudAppEvents | [T1528](https://attack.mitre.org/techniques/T1528/), [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | [5](../tests/hunts/cloud-apps/rare-oauth-app-consents.yaml) |
| [One account active in two countries within an hour](../hunts/cloud-apps/two-countries-within-an-hour.yaml) | Which accounts acted in cloud apps from one country and then another less than an hour later? | CloudAppEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1539](https://attack.mitre.org/techniques/T1539/) | [4](../tests/hunts/cloud-apps/two-countries-within-an-hour.yaml) |

## email

| Hunt | The question it answers | Reads | ATT&CK | Tests |
| ---- | ----------------------- | ----- | ------ | ----- |
| [Links clicked in mail from never-seen domains](../hunts/email/new-sender-domain-link-clicked.yaml) | Which links did people click, and get through to, in mail delivered today from a domain that had not mailed the organisation in the month before? | EmailEvents, UrlClickEvents | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | [6](../tests/hunts/email/new-sender-domain-link-clicked.yaml) |
| [Rare attachment types](../hunts/email/rare-attachment-types.yaml) | Which attachment types arrived in inbound mail today that the organisation received in five messages or fewer this month? | EmailAttachmentInfo, EmailEvents | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | [5](../tests/hunts/email/rare-attachment-types.yaml) |

## endpoint

| Hunt | The question it answers | Reads | ATT&CK | Tests |
| ---- | ----------------------- | ----- | ------ | ----- |
| [Beaconing at regular intervals](../hunts/endpoint/beaconing-at-regular-intervals.yaml) | Which process on which device connects to the same internet address over and over at nearly the same interval, to an address almost no other device talks to? | DeviceNetworkEvents | [T1071](https://attack.mitre.org/techniques/T1071/), [T1573](https://attack.mitre.org/techniques/T1573/) | [4](../tests/hunts/endpoint/beaconing-at-regular-intervals.yaml) |
| [First-seen untrusted programs](../hunts/endpoint/first-seen-untrusted-binary.yaml) | Which programs ran for the first time anywhere in the estate in the last day, on three devices or fewer, without a signature Defender trusts? | DeviceProcessEvents, DeviceFileCertificateInfo | [T1036](https://attack.mitre.org/techniques/T1036/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | [5](../tests/hunts/endpoint/first-seen-untrusted-binary.yaml) |
| [Processes searching the directory over LDAP that rarely do](../hunts/endpoint/ldap-search-by-an-unusual-process.yaml) | Which programs searched Active Directory over LDAP on three devices or fewer in the last 30 days, and did their filters look like reconnaissance? | DeviceEvents | [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1482](https://attack.mitre.org/techniques/T1482/) | [3](../tests/hunts/endpoint/ldap-search-by-an-unusual-process.yaml) |
| [LSASS opened by rare processes](../hunts/endpoint/lsass-opened-by-rare-process.yaml) | Which programs, by full path, opened the LSASS process on only one or two devices this week? | DeviceEvents | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | [4](../tests/hunts/endpoint/lsass-opened-by-rare-process.yaml) |
| [Shells started by rare parents](../hunts/endpoint/rare-parent-of-shell.yaml) | Which processes start a command shell or script host on only one or two devices, where the estate's own tools start them on many? | DeviceProcessEvents | [T1059](https://attack.mitre.org/techniques/T1059/) | [4](../tests/hunts/endpoint/rare-parent-of-shell.yaml) |

## identity

| Hunt | The question it answers | Reads | ATT&CK | Tests |
| ---- | ----------------------- | ----- | ------ | ----- |
| [Accounts on many devices new to them](../hunts/identity/account-on-many-new-devices.yaml) | Which accounts signed in over the network or by remote desktop to five or more devices in the last day that they had not signed in to in the two weeks before? | DeviceLogonEvents | [T1021.001](https://attack.mitre.org/techniques/T1021/001/), [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | [5](../tests/hunts/identity/account-on-many-new-devices.yaml) |
| [Password spray spread over several addresses](../hunts/identity/distributed-password-spray.yaml) | In which hours did three or more addresses each fail to sign in to several accounts, a few times each, ten or more accounts in all? | IdentityLogonEvents | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | [4](../tests/hunts/identity/distributed-password-spray.yaml) |
| [Accounts refused by Conditional Access from several places](../hunts/identity/entra-conditional-access-failures.yaml) | Which accounts did Conditional Access refuse in the last week from three or more addresses, or from two or more countries? | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1110](https://attack.mitre.org/techniques/T1110/) | [5](../tests/hunts/identity/entra-conditional-access-failures.yaml) |
| [Accounts signing in from a country new to them](../hunts/identity/entra-first-sign-in-from-a-country.yaml) | Which accounts signed in successfully in the last day from a country they had not signed in from in the 29 days before? | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | [4](../tests/hunts/identity/entra-first-sign-in-from-a-country.yaml) |
| [Applications that few accounts sign in to](../hunts/identity/entra-rare-application-sign-ins.yaml) | Which applications did three or fewer accounts sign in to in the last 30 days, and who were they? | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1528](https://attack.mitre.org/techniques/T1528/) | [3](../tests/hunts/identity/entra-rare-application-sign-ins.yaml) |
| [Privileged accounts signing in with NTLM from devices they do not use](../hunts/identity/ntlm-logon-from-an-unusual-device.yaml) | Which privileged accounts signed in with NTLM in the last seven days from a device they had not signed in from, by any protocol, in the 23 days before? | IdentityLogonEvents, IdentityInfo | [T1550.002](https://attack.mitre.org/techniques/T1550/002/) | [5](../tests/hunts/identity/ntlm-logon-from-an-unusual-device.yaml) |
| [Privileged group membership held briefly](../hunts/identity/privileged-group-held-briefly.yaml) | Which accounts were added to a privileged Active Directory group and removed from it again within a day? | IdentityDirectoryEvents | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | [10](../tests/hunts/identity/privileged-group-held-briefly.yaml) |
| [Accounts asking for service tickets to many services at once (Kerberoasting)](../hunts/identity/rare-kerberos-service-ticket-requests.yaml) | Which accounts asked for Kerberos service tickets to ten or more different services within ten minutes, far more than they usually do, in the last seven days? | IdentityLogonEvents | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | [5](../tests/hunts/identity/rare-kerberos-service-ticket-requests.yaml) |

## ATT&CK coverage

| Tactic | Hunts |
| ------ | ----- |
| Reconnaissance | 0: none yet |
| Resource Development | 0: none yet |
| Initial Access | 7: entra-conditional-access-failures, entra-first-sign-in-from-a-country, entra-rare-application-sign-ins, new-sender-domain-link-clicked, rare-attachment-types, rare-oauth-app-consents, two-countries-within-an-hour |
| Execution | 2: first-seen-untrusted-binary, rare-parent-of-shell |
| Persistence | 1: privileged-group-held-briefly |
| Privilege Escalation | 1: privileged-group-held-briefly |
| Defense Evasion | 2: first-seen-untrusted-binary, ntlm-logon-from-an-unusual-device |
| Credential Access | 7: distributed-password-spray, entra-conditional-access-failures, entra-rare-application-sign-ins, lsass-opened-by-rare-process, rare-kerberos-service-ticket-requests, rare-oauth-app-consents, two-countries-within-an-hour |
| Discovery | 1: ldap-search-by-an-unusual-process |
| Lateral Movement | 2: account-on-many-new-devices, ntlm-logon-from-an-unusual-device |
| Collection | 1: downloads-above-own-baseline |
| Command and Control | 1: beaconing-at-regular-intervals |
| Exfiltration | 1: downloads-above-own-baseline |
| Impact | 0: none yet |
