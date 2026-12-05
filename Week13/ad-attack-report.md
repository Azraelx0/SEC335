# Active Directory Penetration Test: WS08 Domain (Simulated Lab)

**Target:** `ws08.local` -- Windows Server 2025 domain (DC `ws08-dc`, 192.168.77.53)
**Assessment type:** Internal Active Directory penetration test, assumed-breach (single workstation foothold)
**Methodology:** Penetration Testing Execution Standard (PTES), MITRE ATT&CK
**Author:** Azraelx0 (SEC335)

---

## 1. Scope and Authorization

Testing was limited to the isolated ws-08 lab mesh (192.168.77.0/24): the domain controller `ws08-dc` (192.168.77.53), the workstation `ws08-win11` (192.168.77.100), and the Kali attack host (192.168.77.2). All activity was conducted with the explicit authorization of the course instructor against a training domain, and no host outside the authorized mesh was touched. The engagement began from an assumed-breach position: code execution on a single workstation as a local administrator, with no domain privileges.

## 2. Executive Summary

A low-privilege foothold on one workstation was escalated to full, persistent control of the ws08.local domain. The entire compromise traces to a single misconfiguration: a service account, `svc_backup`, that carries a Service Principal Name and a weak password while also being a member of Domain Admins.

Because any authenticated domain user can request a service ticket for any SPN, that account's password was captured as a crackable Kerberos hash and recovered offline in seconds, with no privileged action taken on the domain. Since the account is a Domain Admin, that single offline crack yielded domain-administrator rights directly, with no separate privilege-escalation step. From there the domain's root cryptographic keys were replicated off the controller (DCSync), which in turn enabled forged Kerberos tickets (Golden and Silver), direct reuse of the stolen password hash (Pass-the-Hash), and durable persistence planted on the domain controller itself.

Overall risk is assessed as **Critical**. An attacker starting from an unprivileged foothold achieved complete and persistent domain compromise using only built-in protocol behavior, with no software exploit involved.

**Findings by severity:**

| Severity | Count |
|---|---|
| Critical | 4 |
| High | 3 |

## 3. Methodology

The engagement followed the PTES lifecycle, moving from the initial foothold through recon, credential access, and the forging and reuse of Kerberos material, into post-exploitation and persistence. Each technique is mapped to its MITRE ATT&CK identifier. The Kerberos fundamentals the attacks abuse are documented in [pt1-foundations/01-kerberos.md](./pt1-foundations/01-kerberos.md), and the kill chain and working method in [pt1-foundations/02-methodology.md](./pt1-foundations/02-methodology.md). Tooling included Metasploit (foothold and psexec delivery), Rubeus and mimikatz/kiwi on the workstation, impacket (GetUserSPNs, secretsdump, ticketer, smbexec, wmiexec), john and hashcat for offline cracking, and faketime for the lab's clock skew. All activity was reproduced end to end against the live domain.

## 4. Findings Summary

| # | Finding | Severity | ATT&CK | Detail |
|---|---|---|---|---|
| 1 | Kerberoastable service account in Domain Admins | Critical | T1558.003 | [View](./pt2-foothold-and-roast/02-recon-foothold.md) |
| 2 | Weak, RC4-only service-account passwords | High | T1558.003 / T1110.002 | [View](./pt2-foothold-and-roast/03-kerberoasting.md) |
| 3 | DCSync replication of all domain secrets | Critical | T1003.006 | [View](./pt3-forged-tickets/01-dcsync.md) |
| 4 | Golden Ticket forgery and domain-wide persistence | Critical | T1558.001 | [View](./pt3-forged-tickets/02-golden-ticket.md) |
| 5 | Silver Ticket service-ticket forgery | High | T1558.002 | [View](./pt3-forged-tickets/03-silver-ticket.md) |
| 6 | Pass-the-Hash to the domain controller | High | T1550.002 | [View](./pt4-postex-and-def/02-psexec-pth.md) |
| 7 | Post-exploitation persistence (rogue Domain Admin, DC scheduled task) | Critical | T1136 / T1053.005 / T1078 | [View](./pt4-postex-and-def/01-post-exploitation.md) |

Severity reflects the chained impact in this environment. Several findings (3 through 7) require privilege obtained earlier in the chain, but each is scored for the access it ultimately confers.

## 5. Attack Narrative

The findings chain into a single path from an unprivileged foothold to persistent domain ownership.

**Foothold and recon.** The engagement began with a Meterpreter session on `ws08-win11` as the local administrator `WS08\Docker`, an account with no domain rights (Task 3). Enumeration from that foothold, run as an ordinary domain member, located the domain controller and surfaced the planted mistake: the service account `svc_backup` is a member of Domain Admins and also carries a Service Principal Name (Task 4). A service account with an SPN is requestable by any domain user, and one in Domain Admins turns a single password recovery into full domain compromise.

**Credential access.** All three SPN accounts (`svc_sql`, `svc_iis`, `svc_backup`) were kerberoasted with Rubeus from the foothold, returning RC4 service-ticket hashes (Task 5). Because the accounts are marked RC4-only, the hashes cracked offline against the lab wordlist in seconds, recovering `svc_backup`'s password with no activity on the domain beyond the ticket requests themselves (Task 6). That password is a Domain Admin credential.

**Domain key extraction.** Using the `svc_backup` Domain Admin credential, a DCSync replication request was issued against the controller through the workstation pivot, dumping the NTLM hashes and Kerberos keys for every account, including the `krbtgt` key and the DC machine account key (Task 7). DCSync abuses legitimate replication and runs no code on the DC.

**Forged and reused credentials.** With the `krbtgt` AES256 key, a Golden Ticket was forged impersonating the domain Administrator and used to access the controller's `C$` with no password (Task 8), then injected into a live session on the workstation to write proof to the DC (Task 10). With the DC machine account key, a Silver Ticket was forged for the DC's SMB service and confirmed by inspection (Task 9). Separately, `svc_backup`'s recovered NTLM hash was used directly, with no password, to open a SYSTEM session on the controller via Pass-the-Hash (Task 12).

**Persistence.** From domain-administrator context, a rogue account (`ws08backdoor`) was created and added to Domain Admins, and a SYSTEM scheduled task was planted on the controller to survive reboots, giving persistence independent of any single artifact (Task 11). A loot sweep of the DC's administrative shares recovered a deployment answer file, and the host's endpoint protection was found already disabled.

In ATT&CK terms the engagement moved from Valid Accounts and Account/SPN discovery, through Kerberoasting (T1558.003) and DCSync (T1003.006), into Golden and Silver Ticket forgery (T1558.001, T1558.002) and Pass-the-Hash (T1550.002), ending in Account Manipulation and Scheduled Task persistence (T1136, T1053.005).

## 6. Detailed Findings

Each finding is documented in full, with commands, evidence, impact, and remediation, in its linked writeup.

### 6.1 Kerberoastable service account in Domain Admins (Critical)

`svc_backup` holds a Service Principal Name and is a member of Domain Admins. Any authenticated user can request its service ticket, and because the account is privileged, cracking that one ticket yields Domain Admin directly. This single misconfiguration is the root cause of the entire compromise. Full writeup: [pt2-foothold-and-roast/02-recon-foothold.md](./pt2-foothold-and-roast/02-recon-foothold.md).

### 6.2 Weak, RC4-only service-account passwords (High)

The three service accounts are marked RC4-only and use dictionary passwords, so their kerberoasted hashes cracked offline almost instantly, entirely outside the domain's view. Full writeup: [pt2-foothold-and-roast/03-kerberoasting.md](./pt2-foothold-and-roast/03-kerberoasting.md) and [pt2-foothold-and-roast/04-cracking-hashes.md](./pt2-foothold-and-roast/04-cracking-hashes.md).

### 6.3 DCSync replication of all domain secrets (Critical)

A Domain Admin credential can issue a replication request and pull every account's secrets from the controller, including the `krbtgt` key, without running code on the DC. This converts one privileged credential into the domain's root cryptographic material. Full writeup: [pt3-forged-tickets/01-dcsync.md](./pt3-forged-tickets/01-dcsync.md).

### 6.4 Golden Ticket forgery and persistence (Critical)

The `krbtgt` key signs every TGT in the domain, so an attacker holding it can forge a ticket for any identity, with any privilege and lifetime, which the KDC will accept. Password resets do not revoke these tickets; only a double rotation of `krbtgt` does. Full writeup: [pt3-forged-tickets/02-golden-ticket.md](./pt3-forged-tickets/02-golden-ticket.md) and [pt3-forged-tickets/04-windows-ticket.md](./pt3-forged-tickets/04-windows-ticket.md).

### 6.5 Silver Ticket service forgery (High)

With a service or machine account key, an attacker can forge a service ticket for that service offline, with no KDC contact at all, producing a quiet and durable foothold on that one service. The ticket was forged and confirmed by inspection. Full writeup: [pt3-forged-tickets/03-silver-ticket.md](./pt3-forged-tickets/03-silver-ticket.md).

### 6.6 Pass-the-Hash to the domain controller (High)

NTLM authentication derives its challenge-response from the NT hash, so the dumped `svc_backup` hash authenticates as the account with no plaintext password, opening a SYSTEM session on the controller. The hash is a working credential until the password is changed. Full writeup: [pt4-postex-and-def/02-psexec-pth.md](./pt4-postex-and-def/02-psexec-pth.md).

### 6.7 Post-exploitation persistence (Critical)

From domain-administrator context, a rogue Domain Admin account and a SYSTEM scheduled task on the controller were established as independent persistence mechanisms, each surviving removal of the other. Full writeup: [pt4-postex-and-def/01-post-exploitation.md](./pt4-postex-and-def/01-post-exploitation.md).

## 7. Remediation Summary

Priorities are ordered by risk reduction per unit of effort.

1. **Remove SPNs from privileged accounts (Findings 1, 2).** No Domain Admin should be kerberoastable. De-privileging `svc_backup` alone breaks the chain at its source, since it is the one mistake that turns a single crack into full compromise.
2. **Kill RC4 and move service accounts to gMSA (Findings 2).** Enforcing AES makes captured hashes far slower to crack, and Group Managed Service Accounts use long, auto-rotated passwords that defeat offline cracking entirely.
3. **Tier administration and constrain replication (Finding 3).** Keep Domain Admin credentials off workstations, and alert on replication requests (event 4662 with the replication GUIDs) from any host that is not a domain controller.
4. **Rotate krbtgt and treat dumped material as burned (Findings 4, 5).** After any suspected compromise, rotate the `krbtgt` password twice with replication between the resets to invalidate forged tickets, and rotate exposed service and machine account passwords.
5. **Reduce NTLM and rotate exposed hashes (Finding 6).** Prefer Kerberos-only authentication and treat any dumped hash as a live password to be reset.
6. **Monitor for persistence (Finding 7).** Alert on additions to Domain Admins (4728), new accounts (4720), and scheduled-task creation on domain controllers (4698), and investigate any disabled endpoint protection.

The common root cause is that a single over-privileged, weakly-secured service account collapsed the distance between an unprivileged user and the domain's root keys. Every later technique is a consequence of that first mistake.

## 8. Appendix

- **Kerberos fundamentals:** [pt1-foundations/01-kerberos.md](./pt1-foundations/01-kerberos.md)
- **Methodology and ATT&CK mapping:** [pt1-foundations/02-methodology.md](./pt1-foundations/02-methodology.md)
- **Blue-team detection write-up:** [pt4-postex-and-def/03-detection-blue-team.md](./pt4-postex-and-def/03-detection-blue-team.md)
