# Recon from the Foothold

**Task 4**
**Technique:** T1087.002 Account Discovery (Domain), T1069.002 Permission Groups Discovery (Domain), T1018 Remote System Discovery
**Foothold:** ws-19-win11 as local admin `docker` · **Domain:** ws08.local · **DC:** ws08-dc `192.168.77.53`

## Overview

Recon answers three questions: where is the domain controller, who holds privilege, and which accounts are attackable. Every command below runs as an ordinary domain member with no admin rights. A Windows domain is built to be discoverable by its members, because that is how logon and service lookup function, which is exactly what makes this enumeration possible.

## Steps

### 1. Identity and DC discovery

`whoami` confirms the foothold identity, and `nltest` locates the domain controller, which is also the KDC and DNS server:

```
whoami
nltest /dsgetdc:ws08.local
net group "Domain Admins" /domain
```

`nltest` returns `ws08-dc.ws08.local` at `192.168.77.53`, and the Domain Admins listing returns two members, `Administrator` and `svc_backup`:

<img width="1329" alt="whoami, nltest DC discovery, and Domain Admins membership showing svc_backup" src="REPLACE_WITH_UPLOADED_IMAGE_URL_1" />

A service account appearing next to `Administrator` in Domain Admins is the finding this task is after.

### 2. Enumerate SPNs (the roast targets)

The accounts worth roasting are the ones with a Service Principal Name. This was enumerated with `setspn`:

```
setspn -T ws08.local -Q */*
```

**Lab note:** the foothold runs as the local account `ws-19-win11\docker`, not a domain account, so an `ActiveDirectory`-module query authenticating as that local user returns nothing from the DC. `setspn` queries through the workstation's domain machine channel, the same mechanism that let `net group` succeed, so it works without supplying domain credentials. A domain-user query (for example `Get-ADUser ... -Credential ws08.local\student01`) would be the alternative.

<img width="836" alt="setspn output listing SPNs, including svc_sql, svc_iis, and svc_backup under Service Accounts" src="REPLACE_WITH_UPLOADED_IMAGE_URL_2" />

Filtering out the DC, `krbtgt`, and computer accounts leaves three user service accounts:

| Account | SPN | Note |
|---|---|---|
| svc_sql | `MSSQLSvc/ws08-sql.ws08.local:1433` | Kerberoastable |
| svc_iis | `HTTP/intranet.ws08.local` | Kerberoastable |
| svc_backup | `HTTP/ws08-backup.ws08.local` | Kerberoastable **and a Domain Admin** |

## Why a low-privilege member can do all of this

| Command | Question it answers | Why a member can run it |
|---|---|---|
| `whoami` | What identity is held here? | n/a |
| `nltest /dsgetdc` | Where is the DC (KDC and DNS)? | Any member must locate the DC to log on |
| `net group "Domain Admins" /domain` | Who rules the domain? | Authenticated users can read group membership by default |
| `setspn -Q */*` | Which accounts are roastable? | SPNs must be readable by all so Kerberos service lookup works |

## The planted mistake

`svc_backup`, a service account with an SPN and a crackable password, is a member of Domain Admins. Service accounts routinely acquire admin rights for a one-time migration or install and are never reduced afterward, which is one of the most common real-world findings there is. A service account is also an attractive target because its password is static: set once for a service, never rotated, and never typed by a human who might object to its weakness.

## What this is worth

`svc_backup` has two problems: it is roastable, because its SPN lets any domain user request its service ticket and crack the password offline, and it is a Domain Admin. A single offline crack of one service password therefore yields Domain Admin rights directly, with no privilege escalation step in between. Domain Admin then unlocks DCSync to replicate the domain's secrets, including the `krbtgt` key, and that key enables a Golden Ticket and domain-wide control that survives password resets. This one misconfiguration converts a local foothold on a single workstation into a full domain compromise. This is why it is identified here before any exploitation begins.

## Graded deliverable

**Why a service account in Domain Admins is worse than a human admin with the same password:** the service account's password is static, set once and never rotated. In addition, it has no MFA and no human operating the account who would notice a change. Lastly, its SPN exposes a crackable ticket that any domain user can pull and brute-force offline without needing to touch an account. A human admin's credential is rotated, can be protected by MFA, and is not published through an SPN for offline roasting.

## Fix

- No service account should hold Domain Admin. Scope service accounts to least privilege and tier administrative access.
- Use Group Managed Service Accounts (gMSA), whose long, automatically rotated passwords defeat roasting.
- Where legacy service accounts must remain, set long, strong passwords and rotate them on a schedule.
- Detection: alert when a service account is added to a privileged group, and monitor service-ticket requests (event ID 4769) for roastable accounts.
