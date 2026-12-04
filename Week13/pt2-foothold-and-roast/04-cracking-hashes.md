# Cracking the Hashes

**Task 6**
**Technique:** T1110.002 Password Cracking
**Attacker:** Kali `192.168.77.2`

## Overview

Offline cracking turns the captured TGS-REP ciphertexts into plaintext service passwords. For etype 23, each password guess is run through the RC4 key derivation (the key is the MD4 of the password) and tested against the ticket blob's checksum. Nothing is sent to the domain during this phase: no failed logons, no lockouts, no KDC involvement. This is why kerberoasting is valued. The only moment with any detection opportunity was the ticket request in Task 5, and the cracking itself happens entirely offline at the attacker's own pace.

## Steps

### 1. Crack with john (wordlist pass.txt)

A default john run against the three captured hashes loaded only two of them. john treats the colon as its field separator (the `login:hash` convention), and the `svc_sql` SPN contains a port, `MSSQLSvc/ws08-sql.ws08.local:1433`. That colon split the `svc_sql` line into two invalid pieces, so john skipped it, while `svc_iis` and `svc_backup` (whose SPNs have no colon) loaded normally.

Overriding the field separator to a character that does not appear in any hash loads all three:

```
john --format=krb5tgs --field-separator-char='|' --wordlist=pass.txt hashes.txt
john --format=krb5tgs --field-separator-char='|' --show hashes.txt
```

john then reported `Loaded 3 password hashes` and cracked all three, `0 left`:

<img width="948" height="452" alt="john cracking all three TGS-REP hashes with the pipe field separator, 3 cracked and 0 left" src="https://github.com/user-attachments/assets/086a8669-c0e7-44d8-884c-17a76f498a1b" />

## Cracked credentials

| Account | Password | SPN | Note |
|---|---|---|---|
| svc_sql | `sunshine1!` | `MSSQLSvc/ws08-sql.ws08.local:1433` | |
| svc_iis | `chocolate1!` | `HTTP/intranet.ws08.local` | |
| svc_backup | `trustno1!` | `HTTP/ws08-backup.ws08.local` | **Domain Admin credential** |

The result that matters is `svc_backup:trustno1!`. Recon showed `svc_backup` is a member of Domain Admins, so a service password recovered entirely offline is now a Domain Admin credential, which is what makes DCSync possible next.

## Why this phase is silent

Cracking generated no security events on the domain because it is pure local computation against the captured ciphertext. The attacker never contacts the KDC or any domain service while guessing, so there are no authentication attempts, no failed-logon events, and no account lockouts to log. The entire on-domain footprint of this attack was the single batch of service-ticket requests back in Task 5; from the domain's point of view the attack was already over before cracking began.

## Remediation

- **Group Managed Service Accounts (gMSA)** with 120-bit auto-rotated passwords make offline cracking useless, since no wordlist contains the password.
- **Kill RC4 / enforce AES** so captured hashes are the slow etype 18 instead of fast RC4.
- **Long, random service passwords.** Complexity rules on human-chosen passwords lose to a wordlist, as `trustno1!`, `chocolate1!`, and `sunshine1!` show here.
- **Detection must happen upstream.** Because cracking is invisible, the only place to catch this is the request phase: monitor event ID 4769 for RC4 (etype 0x17) service-ticket requests.
