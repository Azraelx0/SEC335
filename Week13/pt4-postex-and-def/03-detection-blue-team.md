# Detection: The Blue-Team View

**Task 13**
**Perspective:** Blue team, detection engineering
**Attacks covered:** T1558.003 Kerberoasting, T1558.001 Golden Ticket, T1136 Account Manipulation
**Primary log source:** ws08-dc `192.168.77.53` Security log. The DC is the KDC, so Kerberos ticket activity and domain account changes both record here, not on the workstation.

## Overview

Every attack in this module was run from the attacker's chair. This task switches to the defender's. Detection here is not magic: each artifact was named in its own lesson, and this is the consolidated map plus three worked detection notes. The frame that makes it learnable is that every attack leaves a claim that does not add up, an identity asserting more than it should or doing something no legitimate peer does. A service account requesting tickets for services it never runs, a service ticket with no preceding logon, a brand-new account landing in Domain Admins. The job is to write detections that catch the assertion that does not belong.

Each note below uses the three-part format a SOC actually runs: a **hypothesis** (what the attack must generate), a **query** (the log source and filter that finds it), and **tuning** (what legitimate traffic looks like so the alert does not cry wolf, and what a true positive looks like in this lab's own logs).

## The detection map

The whole module condensed to what each attack leaves behind:

| Attack | What to watch for | Key event |
|---|---|---|
| Kerberoasting | RC4 (etype 0x17) service-ticket requests; one account pulling many SPNs it never uses | 4769 |
| DCSync | Replication request from a host that is not a DC | 4662 (replication GUIDs) |
| Golden Ticket | TGS activity with no preceding TGT request; impossible lifetimes; odd PAC groups | 4769 / 4768 |
| Silver Ticket | Service access with no KDC contact at all | 4624 type 3, no 4768/4769 |
| Account persistence | New account added to a privileged group by a non-standard source | 4720 + 4728/4732 |
| Scheduled-task persistence | New ONSTART SYSTEM task on a DC | 4698 / 4702 |
| Pass-the-Hash | NTLM logons where Kerberos is the norm | 4624 type 3 |
| Log clearing | The audit log was cleared | 1102 |

The three notes that follow are the ones worked in full.

## Detection note 1: Kerberoasting

**Hypothesis:** An attacker kerberoasting will generate a burst of service-ticket requests (4769) encrypted with RC4 (ticket encryption type 0x17) from a single account, for multiple SPNs that account never normally consumes. On an AES-only domain, RC4 ticket requests are themselves the anomaly.

**Query:**

```
EventCode=4769 Ticket_Encryption_Type=0x17
| stats count dc(Service_Name) AS distinct_spns by Account_Name
| where distinct_spns > 2
```

**Tuning:** Legitimate service-ticket requests are overwhelmingly AES (etype 0x12) on a 2025 domain, and a normal account requests tickets only for the handful of services it actually uses. A true positive is one account requesting several distinct SPNs within seconds, all etype 0x17. In this lab that signature is `student01` pulling tickets for `svc_sql`, `svc_iis`, and `svc_backup` in a single burst, all RC4, which is exactly what the roast in Task 5 produced. Baseline the few accounts that legitimately still use RC4 before enabling the alert, so those do not generate noise.

<img width="1812" height="930" alt="image" src="https://github.com/user-attachments/assets/3a6683bf-f087-48a7-89b6-8db7c0fd5857" />

## Detection note 2: Golden Ticket

**Hypothesis:** A Golden Ticket is forged offline, so its use produces service-ticket requests (4769) for an account that has no matching authentication request (4768) in the same window, and the forged ticket carries an impossible lifetime (the default forge is roughly ten years) and may name a nonexistent user or an unusual group set in its PAC.

**Query:**

```
powershell -Command "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769} -MaxEvents 80
| Where-Object { $_.Message -match 'Administrator' }
| Format-List TimeCreated, Id, Message"
```

<img width="1891" height="976" alt="image" src="https://github.com/user-attachments/assets/642eee88-f22e-4cc6-a72c-dbe48a8a3263" />

Pair this with a rule that flags any Kerberos ticket whose validity window exceeds domain policy (a multi-year lifetime is never legitimate).

**Tuning:** In normal operation every 4769 is preceded by a 4768 for the same account, because a user authenticates (gets a TGT) before requesting service tickets. A true positive is a 4769 with no corresponding 4768, or a ticket lifetime measured in years. In this lab the forged `Administrator` TGT from Task 8 was minted on Kali with a ~10-year lifetime and used against the DC's `C$` with no real AS-REP behind it, so it appears as service-ticket activity with no authentication pedigree. Tune by confirming your correlation window is wide enough to catch the real 4768 for normal users before alerting on its absence.

## Detection note 3: Backdoor account into Domain Admins

**Hypothesis:** An attacker establishing persistence will create a new domain account (4720) and add it to a privileged group (4728 for Domain Admins, a security-enabled global group) in rapid succession, often from a source host that is not a provisioning server.

**Query (SIEM):**

```
EventCode=4720 OR (EventCode=4728 Group_Name="Domain Admins")
| transaction Target_Account_Name maxspan=10m
| where eventcount>1
```

**Hunt actually run:** this is the detection run against the DC's own Security log (ground truth from our own Task 11 activity). A session was first opened on the DC with the Pass-the-Hash credential, then the Security log was queried directly:

```
impacket-smbexec -hashes :8d7d16aaca4ce189e04f3155e704fafe 'ws08.local/svc_backup@192.168.77.53'
powershell -Command "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720,4728} -MaxEvents 20 | Format-List TimeCreated, Id, Message"
```

The 4728 event shows `ws08backdoor` being added to Domain Admins:

<img width="1435" height="442" alt="Get-WinEvent on the DC returning the 4728 event, ws08backdoor added to Domain Admins" src="https://github.com/user-attachments/assets/53344f0d-4678-4e42-9789-9af8c0e295f2" />

And the 4720 event shows the creation of the `ws08backdoor` account itself:

<img width="890" height="748" alt="The 4720 event on the DC, creation of the ws08backdoor account" src="https://github.com/user-attachments/assets/dcb12219-583a-410a-a400-a620d9824449" />

**Tuning:** Legitimate accounts are created through an IT provisioning workflow and matched to a change ticket, and additions to Domain Admins are rare and planned. A true positive is a brand-new account added to Domain Admins minutes after creation with no corresponding change request, which is precisely the `ws08backdoor` pair captured above. Tune by baselining the provisioning service accounts and the small set of admins authorized to modify Domain Admins, then alert on anything outside that set.

## The common thread

All three notes hunt the same thing from different angles: an identity claiming more than it should. Kerberoasting is a low-privilege user asking for keys it has no reason to want; a Golden Ticket is a service request with no logon behind it; the backdoor is a new account vaulting straight into Domain Admins. Because this lab was run against this exact DC, its Security log is ground truth, and the 4720/4728 pair above is a hunt confirming the method works against real captured activity. The highest-leverage upstream fixes (AES-only to kill RC4 roasting, gMSA for service accounts, no SPNs on privileged accounts, and krbtgt rotation) are covered per finding in the remediation sections of the earlier tasks.
