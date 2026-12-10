# ATT&CK coverage

Written by `just catalogue` from the rules, the hunts and `coverage/plan.yaml`: do not edit it by hand. Drawn against Enterprise ATT&CK 20.1 (`coverage/attack-enterprise.json`, written by `just attack VERSION`).

42 rules and 12 hunts cover 68 techniques. 115 detections are planned in 7 slices, which would cover 135. To see it on the matrix, open [attack-navigator.json](attack-navigator.json) in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/): Open Existing Layer, then Upload from local.

## By tactic

A technique under more than one tactic counts under each.

| Tactic | By a rule | By hunts alone | Only planned |
| ------ | --------- | -------------- | ------------ |
| Reconnaissance | 0 | 0 | 0 |
| Resource Development | 0 | 0 | 0 |
| Initial Access | 5 | 0 | 2 |
| Execution | 6 | 1 | 7 |
| Persistence | 11 | 0 | 18 |
| Privilege Escalation | 13 | 0 | 20 |
| Stealth | 8 | 1 | 9 |
| Defense Impairment | 3 | 0 | 9 |
| Credential Access | 11 | 1 | 14 |
| Discovery | 8 | 0 | 2 |
| Lateral Movement | 3 | 1 | 4 |
| Collection | 2 | 1 | 3 |
| Command and Control | 5 | 2 | 1 |
| Exfiltration | 3 | 0 | 1 |
| Impact | 3 | 0 | 2 |

## The slices

| Slice | What it covers | Rules | Hunts | High priority |
| ----- | -------------- | ----- | ----- | ------------- |
| [2](#slice-2) | Entra ID sign-ins | 13 | 3 | 6 |
| [3](#slice-3) | Active Directory queries and Kerberos | 14 | 3 | 5 |
| [4](#slice-4) | Windows endpoint, deepened | 22 | 2 | 9 |
| [5](#slice-5) | Linux | 16 | 2 | 7 |
| [6](#slice-6) | macOS | 11 | 1 | 6 |
| [7](#slice-7) | Email and business email compromise | 11 | 2 | 5 |
| [8](#slice-8) | Cloud apps and administration | 14 | 1 | 8 |

## Slice 2

Entra ID sign-ins.

| Planned | Kind | Category | Reads | ATT&CK | Priority |
| ------- | ---- | -------- | ----- | ------ | -------- |
| Emergency access account signed in (`entra-break-glass-sign-in`) | rule | identity | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | high |
| Device code sign-in by an account that never uses one (`entra-device-code-sign-in`) | rule | identity | EntraIdSignInEvents | [T1528](https://attack.mitre.org/techniques/T1528/), [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | high |
| Many MFA prompts denied, then one approved (`entra-mfa-fatigue`) | rule | identity | EntraIdSignInEvents | [T1621](https://attack.mitre.org/techniques/T1621/) | high |
| Password spray against Entra ID from one address (`entra-password-spray`) | rule | identity | EntraIdSignInEvents | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | high |
| One session's token used from two addresses (token replay) (`entra-session-token-from-two-places`) | rule | identity | EntraIdSignInEvents | [T1550.004](https://attack.mitre.org/techniques/T1550/004/), [T1539](https://attack.mitre.org/techniques/T1539/) | high |
| Successful Entra ID sign-in from an address that sprayed passwords (`entra-sign-in-after-password-spray`) | rule | identity | EntraIdSignInEvents | [T1110.003](https://attack.mitre.org/techniques/T1110/003/), [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | high |
| Accounts signing in from a country they have never signed in from (`entra-first-sign-in-from-a-country`) | hunt | identity | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | medium |
| Guest account signed in to an administration portal (`entra-guest-signs-in-to-admin-portal`) | rule | identity | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | medium |
| Sign-in by a hacking tool's user agent (ROADtools, AADInternals, TokenTactics) (`entra-hacking-tool-user-agent`) | rule | identity | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1087.004](https://attack.mitre.org/techniques/T1087/004/) | medium |
| Successful sign-in over legacy authentication, which skips MFA (`entra-legacy-authentication-success`) | rule | identity | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | medium |
| High risk sign-in that succeeded (`entra-risky-sign-in-succeeded`) | rule | identity | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | medium |
| Service principal signed in from an address it has not used (`entra-service-principal-new-address`) | rule | identity | EntraIdSpnSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | medium |
| Accounts failing Conditional Access from many places (`entra-conditional-access-failures`) | hunt | identity | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | low |
| Applications few accounts sign in to, and who does (`entra-rare-application-sign-ins`) | hunt | identity | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1528](https://attack.mitre.org/techniques/T1528/) | low |
| Burst of failed sign-ins by one service principal (`entra-service-principal-credential-failures`) | rule | identity | EntraIdSpnSignInEvents | [T1110](https://attack.mitre.org/techniques/T1110/) | low |
| Unmanaged device signed in to Azure management (`entra-unmanaged-device-to-azure-management`) | rule | identity | EntraIdSignInEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | low |

## Slice 3

Active Directory queries and Kerberos.

| Planned | Kind | Category | Reads | ATT&CK | Priority |
| ------- | ---- | -------- | ----- | ------ | -------- |
| AD FS key master read, before forging SAML tokens (`adfs-dkm-key-read`) | rule | identity | IdentityDirectoryEvents | [T1606.002](https://attack.mitre.org/techniques/T1606/002/), [T1552.004](https://attack.mitre.org/techniques/T1552/004/) | high |
| AD CS certificate issued naming an account other than the requester (`certificate-issued-for-another-account`) | rule | identity | IdentityDirectoryEvents | [T1649](https://attack.mitre.org/techniques/T1649/) | high |
| Directory replication requested by a device that is not a domain controller (DCSync) (`directory-replication-by-a-non-domain-controller`) | rule | identity | IdentityDirectoryEvents | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | high |
| Kerberos pre-authentication turned off for an account (`preauthentication-turned-off`) | rule | identity | IdentityDirectoryEvents | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | high |
| Permissions changed on a sensitive object (AdminSDHolder, the domain root) (`sensitive-dacl-changed`) | rule | identity | IdentityDirectoryEvents | [T1222.001](https://attack.mitre.org/techniques/T1222/001/), [T1098](https://attack.mitre.org/techniques/T1098/) | high |
| A computer account created by an ordinary user (machine account quota) (`computer-account-created-by-a-user`) | rule | identity | IdentityDirectoryEvents | [T1136.002](https://attack.mitre.org/techniques/T1136/002/) | medium |
| Domain trusts enumerated (`domain-trusts-enumerated`) | rule | identity | IdentityDirectoryEvents | [T1482](https://attack.mitre.org/techniques/T1482/) | medium |
| A group managed service account's password read by an unexpected account (`gmsa-password-read`) | rule | identity | IdentityDirectoryEvents | [T1555](https://attack.mitre.org/techniques/T1555/) | medium |
| Group Policy settings changed outside a change window (`group-policy-settings-changed`) | rule | identity | IdentityDirectoryEvents | [T1484.001](https://attack.mitre.org/techniques/T1484/001/) | medium |
| LDAP query for accounts without Kerberos pre-authentication, before AS-REP roasting (`ldap-query-for-accounts-without-preauthentication`) | rule | identity | IdentityQueryEvents | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | medium |
| LDAP queries enumerating the privileged groups (`ldap-query-for-privileged-groups`) | rule | identity | IdentityQueryEvents | [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1087.002](https://attack.mitre.org/techniques/T1087/002/) | medium |
| LDAP query for accounts with service principal names, before Kerberoasting (`ldap-query-for-service-accounts`) | rule | identity | IdentityQueryEvents | [T1558.003](https://attack.mitre.org/techniques/T1558/003/), [T1087.002](https://attack.mitre.org/techniques/T1087/002/) | medium |
| Privileged accounts logging on with NTLM from devices they do not use (`ntlm-logon-from-an-unusual-device`) | hunt | identity | IdentityLogonEvents | [T1550.002](https://attack.mitre.org/techniques/T1550/002/) | medium |
| An account allowed to have no password (`password-not-required-set`) | rule | identity | IdentityDirectoryEvents | [T1098](https://attack.mitre.org/techniques/T1098/) | medium |
| Accounts asking for service tickets to many services at once (Kerberoasting) (`rare-kerberos-service-ticket-requests`) | hunt | identity | IdentityLogonEvents | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | medium |
| SAM-R queries for many accounts from one device (`samr-enumeration-burst`) | rule | identity | IdentityQueryEvents | [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1069.002](https://attack.mitre.org/techniques/T1069/002/) | medium |
| Processes searching the directory over LDAP that rarely do (`ldap-search-by-an-unusual-process`) | hunt | endpoint | DeviceEvents | [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1069.002](https://attack.mitre.org/techniques/T1069/002/) | low |

## Slice 4

Windows endpoint, deepened.

| Planned | Kind | Category | Reads | ATT&CK | Priority |
| ------- | ---- | -------- | ----- | ------ | -------- |
| Accessibility program replaced (sethc, utilman), a backdoor at the sign-in screen (`accessibility-program-replaced`) | rule | endpoint (windows) | DeviceFileEvents | [T1546.008](https://attack.mitre.org/techniques/T1546/008/) | high |
| Microsoft Defender Antivirus settings changed in the registry (`defender-settings-changed-in-the-registry`) | rule | endpoint (windows) | DeviceRegistryEvents | [T1685](https://attack.mitre.org/techniques/T1685/) | high |
| A debugger set for a program in Image File Execution Options (`image-file-execution-options-debugger`) | rule | endpoint (windows) | DeviceRegistryEvents | [T1546.012](https://attack.mitre.org/techniques/T1546/012/) | high |
| LSASS memory dumped with comsvcs.dll or ProcDump (`lsass-dumped-with-comsvcs`) | rule | endpoint (windows) | DeviceProcessEvents | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | high |
| Named pipe with the default name of an attack framework (`named-pipe-of-attack-frameworks`) | rule | endpoint (windows) | DeviceEvents | [T1559](https://attack.mitre.org/techniques/T1559/), [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | high |
| The same file written into many folders at once (a ransom note) (`ransom-note-written-to-many-folders`) | rule | endpoint (windows) | DeviceFileEvents | [T1486](https://attack.mitre.org/techniques/T1486/) | high |
| tscon used to take over another user's session (`rdp-session-hijacked`) | rule | endpoint (windows) | DeviceProcessEvents | [T1563.002](https://attack.mitre.org/techniques/T1563/002/) | high |
| Registry change used to bypass UAC (fodhelper, computerdefaults) (`uac-bypass-through-registry`) | rule | endpoint (windows) | DeviceRegistryEvents | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | high |
| A signed driver known to be vulnerable loaded (bring your own driver) (`vulnerable-driver-loaded`) | rule | endpoint (windows) | DeviceEvents | [T1068](https://attack.mitre.org/techniques/T1068/), [T1685](https://attack.mitre.org/techniques/T1685/) | high |
| BITS job set to run a program when it completes (`bits-job-runs-a-program`) | rule | endpoint (windows) | DeviceProcessEvents | [T1197](https://attack.mitre.org/techniques/T1197/) | medium |
| COM object registered in the user's hive to run a file from a user folder (`com-object-hijacked-in-user-hive`) | rule | endpoint (windows) | DeviceRegistryEvents | [T1546.015](https://attack.mitre.org/techniques/T1546/015/) | medium |
| Signed programs loading an unsigned DLL from a user's folder (`dll-loaded-from-a-user-folder-by-a-signed-program`) | hunt | endpoint (windows) | DeviceImageLoadEvents | [T1574.001](https://attack.mitre.org/techniques/T1574/001/) | medium |
| DPAPI protected data read by a process that is not the browser or the system (`dpapi-master-keys-accessed`) | rule | endpoint (windows) | DeviceEvents | [T1555.003](https://attack.mitre.org/techniques/T1555/003/), [T1555.004](https://attack.mitre.org/techniques/T1555/004/) | medium |
| Windows Firewall turned off, or opened for inbound, from the command line (`firewall-opened-from-the-command-line`) | rule | endpoint (windows) | DeviceProcessEvents | [T1686.003](https://attack.mitre.org/techniques/T1686/003/) | medium |
| Local account created from the command line (`local-account-created`) | rule | endpoint (windows) | DeviceProcessEvents | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | medium |
| MSBuild runs a project file from a user's folder (`msbuild-runs-a-user-project`) | rule | endpoint (windows) | DeviceProcessEvents | [T1127.001](https://attack.mitre.org/techniques/T1127/001/) | medium |
| PowerShell whose command is encoded or obfuscated, from an unusual parent (`obfuscated-powershell`) | rule | endpoint (windows) | DeviceProcessEvents | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1027.010](https://attack.mitre.org/techniques/T1027/010/) | medium |
| Script or program run from a mounted disk image or an archive (`program-run-from-a-mounted-image`) | rule | endpoint (windows) | DeviceProcessEvents | [T1553.005](https://attack.mitre.org/techniques/T1553/005/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | medium |
| rundll32 runs a DLL from a user's, temporary or public folder (`rundll32-from-a-user-folder`) | rule | endpoint (windows) | DeviceProcessEvents | [T1218.011](https://attack.mitre.org/techniques/T1218/011/) | medium |
| Service created on another device with sc (`service-created-on-another-device`) | rule | endpoint (windows) | DeviceProcessEvents | [T1021.002](https://attack.mitre.org/techniques/T1021/002/), [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | medium |
| Script or shortcut written to a Startup folder (`startup-folder-script-written`) | rule | endpoint (windows) | DeviceFileEvents | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | medium |
| A shell started by WinRM's host (wsmprovhost) (`winrm-remote-shell`) | rule | endpoint (windows) | DeviceProcessEvents | [T1021.006](https://attack.mitre.org/techniques/T1021/006/) | medium |
| A process started on this device through remote WMI (`wmi-starts-a-process-remotely`) | rule | endpoint (windows) | DeviceEvents | [T1047](https://attack.mitre.org/techniques/T1047/) | medium |
| Scheduled task commands seen on few devices (`rare-scheduled-task-commands`) | hunt | endpoint (windows) | DeviceProcessEvents | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | low |

## Slice 5

Linux.

| Planned | Kind | Category | Reads | ATT&CK | Priority |
| ------- | ---- | -------- | ----- | ------ | -------- |
| Defender for Endpoint on Linux turned off with mdatp (`linux-defender-turned-off`) | rule | endpoint (linux) | DeviceProcessEvents | [T1685](https://attack.mitre.org/techniques/T1685/) | high |
| Kernel module loaded with insmod from a temporary folder (`linux-kernel-module-loaded-from-a-temporary-path`) | rule | endpoint (linux) | DeviceProcessEvents | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) | high |
| /etc/ld.so.preload written, to load a library into every program (`linux-ld-preload-written`) | rule | endpoint (linux) | DeviceFileEvents | [T1574.006](https://attack.mitre.org/techniques/T1574/006/) | high |
| Shell with its input and output on a network socket (`linux-reverse-shell`) | rule | endpoint (linux) | DeviceProcessEvents | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | high |
| /etc/shadow copied or read by an unexpected process (`linux-shadow-file-read`) | rule | endpoint (linux) | DeviceProcessEvents, DeviceFileEvents | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) | high |
| SSH authorized_keys written by a process other than an administrator's editor (`linux-ssh-authorized-keys-written`) | rule | endpoint (linux) | DeviceFileEvents | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | high |
| Web server process starts a shell (a web shell) (`linux-web-server-starts-a-shell`) | rule | endpoint (linux) | DeviceProcessEvents | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | high |
| Container escape tooling (nsenter into PID 1, mounting the host's disk) (`linux-container-escape-tooling`) | hunt | endpoint (linux) | DeviceProcessEvents | [T1611](https://attack.mitre.org/techniques/T1611/) | medium |
| Cron set to run a download or a file in a temporary folder (`linux-cron-runs-a-download`) | rule | endpoint (linux) | DeviceProcessEvents, DeviceFileEvents | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | medium |
| Crypto miner started, by its name or its pool's address (`linux-crypto-miner`) | rule | endpoint (linux) | DeviceProcessEvents, DeviceNetworkEvents | [T1496.001](https://attack.mitre.org/techniques/T1496/001/) | medium |
| Script downloaded and piped straight into a shell (`linux-download-piped-to-shell`) | rule | endpoint (linux) | DeviceProcessEvents | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1105](https://attack.mitre.org/techniques/T1105/) | medium |
| setuid bit set on a file in a temporary folder (`linux-setuid-file-in-a-temporary-folder`) | rule | endpoint (linux) | DeviceProcessEvents | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) | medium |
| Shell history cleared or turned off (`linux-shell-history-cleared`) | rule | endpoint (linux) | DeviceProcessEvents | [T1070.003](https://attack.mitre.org/techniques/T1070/003/) | medium |
| Successful SSH sign-in from an address that failed many times (`linux-ssh-sign-in-after-failures`) | rule | endpoint (linux) | DeviceLogonEvents | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | medium |
| sudoers changed by a process other than visudo or configuration management (`linux-sudoers-changed`) | rule | endpoint (linux) | DeviceFileEvents | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | medium |
| System logs deleted or truncated (`linux-system-logs-deleted`) | rule | endpoint (linux) | DeviceProcessEvents | [T1685.006](https://attack.mitre.org/techniques/T1685/006/) | medium |
| systemd unit created to run a file in a temporary or hidden folder (`linux-systemd-unit-from-a-temporary-path`) | rule | endpoint (linux) | DeviceFileEvents | [T1543.002](https://attack.mitre.org/techniques/T1543/002/) | medium |
| Linux servers connecting to destinations no other server does (`linux-rare-outbound-from-servers`) | hunt | endpoint (linux) | DeviceNetworkEvents | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | low |

## Slice 6

macOS.

| Planned | Kind | Category | Reads | ATT&CK | Priority |
| ------- | ---- | -------- | ----- | ------ | -------- |
| osascript shows a password prompt (an infostealer asking for the password) (`macos-fake-password-prompt`) | rule | endpoint (macos) | DeviceProcessEvents | [T1056.002](https://attack.mitre.org/techniques/T1056/002/) | high |
| Gatekeeper turned off with spctl (`macos-gatekeeper-turned-off`) | rule | endpoint (macos) | DeviceProcessEvents | [T1553.001](https://attack.mitre.org/techniques/T1553/001/) | high |
| Keychain read with security dump-keychain or find-generic-password (`macos-keychain-dumped`) | rule | endpoint (macos) | DeviceProcessEvents | [T1555.001](https://attack.mitre.org/techniques/T1555/001/) | high |
| LaunchAgent or LaunchDaemon written by an unusual process (`macos-launch-agent-written`) | rule | endpoint (macos) | DeviceFileEvents | [T1543.001](https://attack.mitre.org/techniques/T1543/001/), [T1543.004](https://attack.mitre.org/techniques/T1543/004/) | high |
| Shell with its input and output on a network socket (`macos-reverse-shell`) | rule | endpoint (macos) | DeviceProcessEvents | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | high |
| TCC database written by a process other than the system's (`macos-tcc-database-written`) | rule | endpoint (macos) | DeviceFileEvents | [T1548.006](https://attack.mitre.org/techniques/T1548/006/) | high |
| Processes reading browser and wallet data, then archiving it (`macos-browser-and-wallet-data-archived`) | hunt | endpoint (macos) | DeviceFileEvents, DeviceProcessEvents | [T1555.003](https://attack.mitre.org/techniques/T1555/003/), [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | medium |
| Script downloaded and piped straight into a shell (`macos-download-piped-to-shell`) | rule | endpoint (macos) | DeviceProcessEvents | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1105](https://attack.mitre.org/techniques/T1105/) | medium |
| Program started with DYLD_INSERT_LIBRARIES (`macos-dylib-inserted`) | rule | endpoint (macos) | DeviceProcessEvents | [T1574.006](https://attack.mitre.org/techniques/T1574/006/) | medium |
| Login item added from a script (`macos-login-item-added`) | rule | endpoint (macos) | DeviceProcessEvents | [T1547.015](https://attack.mitre.org/techniques/T1547/015/) | medium |
| Quarantine attribute stripped from a download with xattr (`macos-quarantine-attribute-removed`) | rule | endpoint (macos) | DeviceProcessEvents | [T1553.001](https://attack.mitre.org/techniques/T1553/001/) | medium |
| screencapture run by a script or an unsigned program (`macos-screen-captured-by-a-script`) | rule | endpoint (macos) | DeviceProcessEvents | [T1113](https://attack.mitre.org/techniques/T1113/) | low |

## Slice 7

Email and business email compromise.

| Planned | Kind | Category | Reads | ATT&CK | Priority |
| ------- | ---- | -------- | ----- | ------ | -------- |
| An application reading mail across many mailboxes (`app-reads-many-mailboxes`) | rule | email | CloudAppEvents | [T1114.002](https://attack.mitre.org/techniques/T1114/002/) | high |
| Inbox rule created within an hour of a risky sign-in (`inbox-rule-after-risky-sign-in`) | rule | email | CloudAppEvents, EntraIdSignInEvents | [T1564.008](https://attack.mitre.org/techniques/T1564/008/), [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | high |
| Mail from a domain one character away from the organisation's own (`lookalike-sender-domain`) | rule | email | EmailEvents | [T1566](https://attack.mitre.org/techniques/T1566/), [T1684.001](https://attack.mitre.org/techniques/T1684/001/) | high |
| Malware delivered that zero-hour auto purge could not remove (`malware-not-removed-after-delivery`) | rule | email | EmailPostDeliveryEvents, EmailEvents | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | high |
| Transport rule that copies or redirects mail outside the organisation (`transport-rule-copies-mail-outside`) | rule | email | CloudAppEvents | [T1114.003](https://attack.mitre.org/techniques/T1114/003/) | high |
| HTML attachment from an external sender (HTML smuggling) (`html-attachment-from-outside`) | rule | email | EmailAttachmentInfo, EmailEvents | [T1027.006](https://attack.mitre.org/techniques/T1027/006/), [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | medium |
| Mailbox searched for passwords, invoices or bank details (`mailbox-searched-for-payments-or-passwords`) | rule | email | CloudAppEvents | [T1114.002](https://attack.mitre.org/techniques/T1114/002/) | medium |
| One account mails many external recipients it has never written to (`one-account-mails-many-outsiders`) | rule | email | EmailEvents | [T1534](https://attack.mitre.org/techniques/T1534/), [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | medium |
| Mail asking to change bank details, from senders new to the organisation (`payment-change-requests-from-new-senders`) | hunt | email | EmailEvents | [T1684.001](https://attack.mitre.org/techniques/T1684/001/) | medium |
| Message whose only link is in a QR code (`qr-code-phishing`) | rule | email | EmailUrlInfo, EmailEvents | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | medium |
| External mail whose replies go to a different domain from its sender's (`reply-to-in-another-domain`) | rule | email | EmailEvents | [T1684.001](https://attack.mitre.org/techniques/T1684/001/) | medium |
| Messages like one a user reported, still in other inboxes (`reported-phish-still-in-other-inboxes`) | hunt | email | EmailEvents, EmailPostDeliveryEvents | [T1566](https://attack.mitre.org/techniques/T1566/) | medium |
| Teams message from an external organisation carrying a link flagged as phishing (`teams-message-from-external-with-link`) | rule | email | MessageEvents, MessageUrlInfo | [T1566.003](https://attack.mitre.org/techniques/T1566/003/) | medium |

## Slice 8

Cloud apps and administration.

| Planned | Kind | Category | Reads | ATT&CK | Priority |
| ------- | ---- | -------- | ----- | ------ | -------- |
| Application given Microsoft Graph application permissions (`application-permission-granted-to-graph`) | rule | cloud-apps | CloudAppEvents | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) | high |
| Authentication method registered for another user by an administrator (`authentication-method-added-for-another-user`) | rule | cloud-apps | CloudAppEvents | [T1556.006](https://attack.mitre.org/techniques/T1556/006/), [T1098.005](https://attack.mitre.org/techniques/T1098/005/) | high |
| Conditional Access policy changed, turned off or deleted (`conditional-access-policy-changed`) | rule | cloud-apps | CloudAppEvents | [T1556.009](https://attack.mitre.org/techniques/T1556/009/) | high |
| Content search across mailboxes created and exported (`content-search-exported`) | rule | cloud-apps | CloudAppEvents | [T1114.002](https://attack.mitre.org/techniques/T1114/002/) | high |
| Secret or certificate added to an application or service principal (`credential-added-to-an-application`) | rule | cloud-apps | CloudAppEvents | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) | high |
| Domain federation added or its signing certificate changed (`domain-federation-changed`) | rule | cloud-apps | CloudAppEvents | [T1484.002](https://attack.mitre.org/techniques/T1484/002/) | high |
| Guest account given a directory role (`guest-given-a-role`) | rule | cloud-apps | CloudAppEvents | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) | high |
| Many accounts deleted by one account (`many-accounts-deleted`) | rule | cloud-apps | CloudAppEvents | [T1531](https://attack.mitre.org/techniques/T1531/) | high |
| An OAuth application downloading many files from SharePoint or OneDrive (`application-downloads-many-files`) | rule | cloud-apps | CloudAppEvents | [T1530](https://attack.mitre.org/techniques/T1530/) | medium |
| Cross-tenant access settings changed (`cross-tenant-access-settings-changed`) | rule | cloud-apps | CloudAppEvents | [T1484.002](https://attack.mitre.org/techniques/T1484/002/) | medium |
| Data loss prevention policy turned off or deleted (`data-loss-prevention-policy-turned-off`) | rule | cloud-apps | CloudAppEvents | [T1685](https://attack.mitre.org/techniques/T1685/) | medium |
| Power Automate flow created that sends mail or files outside (`flow-sends-data-outside`) | rule | cloud-apps | CloudAppEvents | [T1020](https://attack.mitre.org/techniques/T1020/), [T1567](https://attack.mitre.org/techniques/T1567/) | medium |
| One administrator resets many users' passwords (`many-passwords-reset-by-one-administrator`) | rule | cloud-apps | CloudAppEvents | [T1098](https://attack.mitre.org/techniques/T1098/) | medium |
| Account made a site collection administrator in SharePoint (`site-collection-administrator-added`) | rule | cloud-apps | CloudAppEvents | [T1098](https://attack.mitre.org/techniques/T1098/) | medium |
| PIM role activations outside each account's working hours (`pim-activations-outside-working-hours`) | hunt | cloud-apps | CloudAppEvents | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | low |

## Techniques ATT&CK has revoked

These name a technique ATT&CK 20.1 has revoked; the map draws each as what replaced it. A rule's techniques go to Defender: change one when Defender takes the new technique, and a hunt's whenever you like.

| File | Names | ATT&CK now has |
| ---- | ----- | -------------- |
| [rules/cloud-apps/audit-logging-turned-off.yaml](../rules/cloud-apps/audit-logging-turned-off.yaml) | T1562.008 (Disable or Modify Cloud Logs) | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |
| [rules/endpoint/amsi-bypass-attempt.yaml](../rules/endpoint/amsi-bypass-attempt.yaml) | T1562.001 (Disable or Modify Tools) | [T1685](https://attack.mitre.org/techniques/T1685/) |
| [rules/endpoint/defender-protection-turned-off.yaml](../rules/endpoint/defender-protection-turned-off.yaml) | T1562.001 (Disable or Modify Tools) | [T1685](https://attack.mitre.org/techniques/T1685/) |
| [rules/endpoint/event-log-cleared.yaml](../rules/endpoint/event-log-cleared.yaml) | T1070.001 (Clear Windows Event Logs) | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) |
