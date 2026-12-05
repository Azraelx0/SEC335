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

**Hypothesis:** An attacker kerberoasting will generate a burst of service-ticket requests (4769) encrypted with RC4 (ticket encryption type 0x17) from a single account, for multiple SPNs that account never normally consumes. On an AES-capable domain, an RC4 service ticket is itself the anomaly.

**Query (SIEM):**

```
EventCode=4769 Ticket_Encryption_Type=0x17
| stats count dc(Service_Name) AS distinct_spns by Account_Name
| where distinct_spns > 2
```

**Hunt actually run:** the same logic against the DC's Security log, filtering 4769 events to RC4:

```
powershell -Command "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769} -MaxEvents 60 | Where-Object { $_.Message -match '0x17' } | Format-List TimeCreated, Id, Message"
```

<img width="1812" height="930" alt="4769 RC4 service-ticket request: student01 requesting a ticket for svc_backup with ticket encryption type 0x17 from the workstation" src="https://github.com/user-attachments/assets/3a6683bf-f087-48a7-89b6-8db7c0fd5857" />

**What the event shows:** the captured 4769 is `student01@WS08.LOCAL` requesting a service ticket for `svc_backup`, with **Ticket Encryption Type 0x17 (RC4)**, sourced from the workstation `192.168.77.100`. That is the Task 5 roast from the foothold. The sharp detail is in the etype fields: the client advertised AES256 and AES128 alongside RC4, yet the ticket came back RC4. That is because `svc_backup` is marked RC4-only (`msDS-SupportedEncryptionTypes`), so the KDC seals the ticket with the account's RC4 key regardless of what the client prefers. That forced RC4 downgrade on an otherwise AES-capable domain is the exact roastable condition, and it is visible in a single event.

**Tuning:** Legitimate service-ticket requests on a 2025 domain are overwhelmingly AES (etype 0x12), and a normal account requests tickets only for the services it actually uses. A true positive is one account pulling several distinct SPNs in a short window, all etype 0x17, which in this lab is `student01` requesting `svc_sql`, `svc_iis`, and `svc_backup` in one burst. Baseline the few accounts or services legitimately pinned to RC4 before enabling the alert so they do not generate noise, and raise severity when one source requests three or more RC4 tickets within seconds.

## Detection note 2: Golden Ticket

**Hypothesis:** A Golden Ticket is a TGT forged offline with the krbtgt key, so its use produces service-ticket requests (4769) for an identity with no matching authentication request (4768) behind it, often from a non-Windows client on a host that is neither the DC nor a normal workstation. The forged ticket also carries an impossible lifetime and can advertise an odd encryption-type set.

**Query (SIEM):**

```
EventCode=4769 Account_Name="Administrator@WS08.LOCAL"
| join type=left Logon_GUID [ search EventCode=4768 Account_Name="Administrator@WS08.LOCAL" ]
| where isnull(matched_4768)      /* service ticket with no preceding TGT */
```

**Hunt actually run:** 4769 events for the Administrator identity on the DC:

```
powershell -Command "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4769} -MaxEvents 80 | Where-Object { $_.Message -match 'Administrator' } | Format-List TimeCreated, Id, Message"
```

<img width="1891" height="976" alt="4769 service-ticket request for Administrator against WS08-DC$ sourced from the Kali attacker at 192.168.77.2, the golden ticket in use" src="https://github.com/user-attachments/assets/642eee88-f22e-4cc6-a72c-dbe48a8a3263" />

**What the event shows:** this 4769 is a service ticket for `Administrator@WS08.LOCAL` to the service `WS08-DC$` (the DC's machine account, meaning SMB access to the DC), and three details give the forgery away. First, the **Client Address is `::ffff:192.168.77.2`**, the Kali attacker box, not a domain member doing ordinary work, which matches the Task 8 golden-ticket use from Kali. Second, the **advertised etypes include DES-CBC-MD5 and a bare `16`** alongside RC4 and AES, a legacy set a real Windows client never sends but impacket's ticket tooling does, so the client itself is fingerprinted as non-Windows. Third, and most telling, this service request has **no preceding 4768 (TGT request)** for Administrator from that host, because the TGT was never issued by the KDC, it was forged. A normal logon always produces a 4768 before any 4769.

Pair this with a rule that flags any Kerberos ticket whose validity window exceeds domain policy. The Task 8 `describeTicket` output already showed this forged TGT carrying a roughly ten-year lifetime, which no legitimate ticket ever has.

**Tuning:** In normal operation every 4769 is preceded by a 4768 for the same account, because a user authenticates (gets a TGT) before requesting service tickets. True positives are a 4769 with no matching 4768, a service request for a privileged identity from an unexpected host, a non-Windows etype fingerprint, or a multi-year lifetime. The one caution is that `Administrator` may have legitimate logons in a shared lab, which would produce real 4768s, so the discriminator is the pairing: correlate each Administrator 4769 to a 4768 from the same host and window, and alert on the ones that stand alone, like the `192.168.77.2` request above. Running the matching `Id=4768` hunt and showing it returns nothing for that window is the clean way to prove the gap.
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
