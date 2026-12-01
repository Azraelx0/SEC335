# Lab Access & Tool Check
The first thing done in this lab is to confirm access levels and tool checks.

Confirm attacker IP, `hostname -I` or `ip addr`:

<img width="244" height="68" alt="image" src="https://github.com/user-attachments/assets/46d6bc62-868f-4133-b163-0869126f7958" />

Confirm reachability to DC, `ping -c 3 192.168.77.53`:

<img width="571" height="202" alt="image" src="https://github.com/user-attachments/assets/7f90c16b-36f8-4761-a4e7-8f334f50d175" />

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
