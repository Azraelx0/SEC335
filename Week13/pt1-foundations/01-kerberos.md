# Lab Access & Tool Check
The first thing done in this lab is to confirm access levels and tool checks.

Confirm attacker IP, `hostname -I` or `ip addr`:

<img width="244" height="68" alt="image" src="https://github.com/user-attachments/assets/46d6bc62-868f-4133-b163-0869126f7958" />

Confirm reachability to DC, `ping -c 3 192.168.77.53`:

<img width="571" height="202" alt="image" src="https://github.com/user-attachments/assets/7f90c16b-36f8-4761-a4e7-8f334f50d175" />

RDP confirmation, `xfreerdp /v:192.168.77.100 /u:<user> /p:<pass> /cert:ignore`

<img width="1044" height="852" alt="image" src="https://github.com/user-attachments/assets/1a96f4c5-9e82-46a0-af01-be7f4a7aeb55" />

Attack surfaces probes, `nmap -sV -p 88,389,445 192.168.77.53`:

<img width="1082" height="263" alt="image" src="https://github.com/user-attachments/assets/b9737de5-8efd-4072-bb66-b171ec15ffae" />

| Port | Service | Attack class it enables |
|---|---|---|
| 88/TCP | Kerberos | TGT/TGS attacks — Kerberoasting and Golden/Silver ticket forgery. |
| 389/TCP | LDAP | Directory enumeration — pulling users, SPNs, and group membership. |
| 445/TCP | SMB | File shares plus remote execution (psexec/wmiexec/smbexec) and payload staging. |

Setup kerberos client config for lab:
```
cat > /tmp/krb5.conf <<'EOF'
[libdefaults]
    default_realm = WS08.LOCAL
    dns_lookup_kdc = false
    dns_lookup_realm = false
    rdns = false
    ticket_lifetime = 24h
    forwardable = true
[realms]
    WS08.LOCAL = {
        kdc = 192.168.77.53
        admin_server = 192.168.77.53
    }
[domain_realm]
    .ws08.local = WS08.LOCAL
    ws08.local = WS08.LOCAL
EOF
```
<img width="325" height="337" alt="image" src="https://github.com/user-attachments/assets/4d7ea922-d241-4e44-bef9-8933137268c0" />

Why set KRB5_CONFIG=/tmp/krb5.conf: Kerberos normally relies on DNS to find the domain controller (the KDC or Key Distribution Center). This lab's DNS doesn't answer those lookups the way the attacker tools expect, so instead of guessing, we hand Kerberos a config file that names the DC directly by IP (192.168.77.53) and turns DNS lookups off. Every impacket command from here on is prefixed with KRB5_CONFIG=/tmp/krb5.conf so it reads that file and talks straight to the DC. Skip it and the ticket tools can hang or fail trying to resolve a KDC that isn't published.

Lab Map:

```mermaid
flowchart LR
    subgraph mesh["Isolated mesh &bull; 192.168.77.0/24 &bull; ws08.local"]
        kali["kali<br/>Attacker &bull; Kali Linux<br/>192.168.77.2"]
        win11["ws08-win11<br/>Windows 11 client<br/>foothold / pivot host<br/>192.168.77.100"]
        dc["ws08-dc<br/>Domain Controller &bull; Server 2025<br/>AD DS / DNS / KDC &bull; holds all account keys<br/>192.168.77.53"]
    end

    kali -->|"RDP 3389 &bull; initial access / C2"| win11
    kali -->|"Kerberos 88 / LDAP 389 / SMB 445"| dc
    win11 -.->|"pivot / lateral movement"| dc

    classDef attacker fill:#0d2137,stroke:#1f6feb,color:#e6edf3;
    classDef client fill:#06232a,stroke:#1f9fb8,color:#e6edf3;
    classDef dcnode fill:#2b2206,stroke:#b8860b,color:#e6edf3;
    class kali attacker;
    class win11 client;
    class dc dcnode;
```
## Kerberos

Every technique that follows is a forged or abused Kerberos ticket, so the mechanics come first. Kerberos is a ticket system built on one idea: **tickets are signed or encrypted with keys, and whoever holds a key can mint or read the tickets that key protects.**

### The cast
- **Client** — the authenticating account; in this lab, `student01`. It holds a password, and the domain stores the key derived from it.
- **KDC (Key Distribution Center)** — runs on the DC. Two services in one: the **AS** (verifies identity) and the **TGS** (issues tickets for specific services).
- **Service / SPN** — any service with a Service Principal Name, e.g. `MSSQLSvc/ws08-sql.ws08.local` -> `svc_sql`. The SPN tells Kerberos which account's key encrypts that service's ticket.
- **krbtgt** — the account whose key signs every TGT. No one logs in as it. Its key is the domain's root of trust: with it, an attacker can mint tickets the KDC will believe (Golden Ticket).
- **PAC (Privilege Attribute Certificate)** — the blob inside a ticket stating the holder's identity (user, groups, validity). Services trust it because the KDC signed it.

### The three-step exchange
1. **AS-REQ / AS-REP** — the client authenticates with its password and receives a **TGT**. The TGT is signed with the **krbtgt key**, and its PAC states the client's identity.
2. **TGS-REQ / TGS-REP** — the client presents the TGT and receives a **service ticket** for one SPN. That ticket is encrypted with the **service account's key** and carries the same PAC.
3. **AP-REQ** — the client presents the service ticket to the service, which decrypts it with its own key, trusts the PAC, and grants access.

Two facts cause all the damage later: first, in step 2 the KDC never checks whether the requester is permitted to use a service so any authenticated user can request a ticket for any SPN. Second, a ticket is only as trustworthy as the key that signed it.

### Why the lab uses RC4
A recovered hash is only as weak as the ticket's encryption type. **RC4 (etype 23)** uses the account's NT hash directly -> `$krb5tgs$23$`, cracked quickly (hashcat 13100). **AES256 (etype 18)** is PBKDF2 with thousands of iterations -> `$krb5tgs$18$`, slow by design. Server 2025 defaults to AES, so this lab deliberately marks the service accounts RC4-only, letting roasting yield fast-crackable hashes as it is a simulated environment. In the real-world roasting usually returns AES and costs GPU-days. The weakening affects **cracking speed only** when tickets are forged later, this KDC rejects RC4 and requires AES256.

### The attack map
Each later task breaks one part of the exchange:

| Attack | Step abused | The flaw | Task |
|---|---|---|---|
| Kerberoasting | Step 2 | Any user can request a service ticket for any SPN; the reply is encrypted with the service account's password-derived key, then cracked offline | Task 5 |
| DCSync | Replication | Domain Admins can legitimately replicate all secrets from the DC over the network which is abused to pull hashes | Task 7 |
| Golden Ticket | Step 1 | With the krbtgt key, an attacker forges TGTs with any PAC, so any user, any groups, any lifetime | Task 8 |
| Silver Ticket | Step 2 | With a service account's key, an attacker forges service tickets for that service offline, with no KDC contact | Task 9 |
| Pass-the-Hash | NTLM / RC4 key | The NT hash is the credential (and the RC4 Kerberos key) so hashes are reusable passwords | Task 12 |

---

## Lab Deliverable: Kerberos Fundamentals

The AS/TGS exchange, with the key used at each step:

```mermaid
sequenceDiagram
    participant C as Client (student01)
    participant AS as KDC · AS
    participant TGS as KDC · TGS
    participant S as Service (SPN)

    C->>AS: AS-REQ — authenticate with password
    AS-->>C: AS-REP — TGT, signed with krbtgt key (carries PAC)
    C->>TGS: TGS-REQ — present TGT, request one SPN
    TGS-->>C: TGS-REP — service ticket, encrypted with service account key (repeats PAC)
    C->>S: AP-REQ — present service ticket
    S-->>C: Access granted — service decrypts with its own key, trusts PAC
```

**What the PAC claims, and who signs it:** The PAC is the identity blob inside every ticket. It claims who the ticket holder is (user RID, group memberships, and the ticket's validity window) and the **KDC signs it with the krbtgt key**, which is why services trust it without re-verifying.

**Why any domain user can kerberoast any SPN account:** In step 2 the KDC issues a service ticket for any requested SPN without checking authorization, and encrypts it with the service account's password-derived key so any authenticated user can request one and brute-force that key offline.
