# Cracking the Hashes

**Task 6**
**Technique:** T1110.002 Password Cracking
**Attacker:** Kali `192.168.77.2`

## Overview

Offline cracking turns the captured TGS-REP ciphertexts into plaintext service passwords. For etype 23, each password guess is run through the RC4 key derivation (the key is the MD4 of the password) and tested against the ticket blob's checksum. Nothing is sent to the domain during this phase: no failed logons, no lockouts, no KDC involvement. This is why kerberoasting is valued. The only moment with any detection opportunity was the ticket request in Task 5, and the cracking itself happens entirely offline at the attacker's own pace.

## Steps

### 1. Crack with john (wordlist pass.txt)

With the hashes on Kali and the provided wordlist, john was run against the file:

```
john --wordlist=pass.txt --format=krb5tgs hashes.txt
john --show --format=krb5tgs hashes.txt
```

john cracked both hashes it loaded, reporting `0 left`:

<img width="1080" alt="john cracking the TGS-REP hashes, 2 cracked and 0 left" src="REPLACE_WITH_UPLOADED_IMAGE_URL_1" />

**Tool note:** john reported `Loaded 2 password hashes` even though all three captured hashes are present in the file. The `svc_sql` hash is far larger than the other two, because its service ticket is bigger, and john's `krb5tgs` parser skips a hash that long, so only `svc_iis` and `svc_backup` were loaded. `--show` prints the account as `?` because john does not extract the account name from a `krb5tgs` hash. The account is read from the `$krb5tgs$23$*<account>$...` field of each hash line instead.


## Cracked credentials

Each cracked password mapped back to its account and SPN:

| Account | Password | SPN | Note |
|---|---|---|---|
| svc_iis | `chocolate1!` | `HTTP/intranet.ws08.local` | |
| svc_backup | `trustno1!` | `HTTP/ws08-backup.ws08.local` | **Domain Admin credential** |
| svc_sql | not cracked | `MSSQLSvc/ws08-sql.ws08.local:1433` | hash captured; skipped by john, hashcat had no backend |

The result that matters is `svc_backup:trustno1!`. Recon showed `svc_backup` is a member of Domain Admins, so a service password recovered entirely offline is now a Domain Admin credential, which is what makes DCSync possible next.

## Why this phase is silent

Cracking generated no security events on the domain because it is pure local computation against the captured ciphertext. The attacker never contacts the KDC or any domain service while guessing, so there are no authentication attempts, no failed-logon events, and no account lockouts to log. The entire on-domain footprint of this attack was the single batch of service-ticket requests back in Task 5; from the domain's point of view the attack was already over before cracking began.

## Remediation

- **Group Managed Service Accounts (gMSA)** with 120-bit auto-rotated passwords make offline cracking useless, since no wordlist contains the password.
- **Kill RC4 / enforce AES** so captured hashes are the slow etype 18 instead of fast RC4.
- **Long, random service passwords.** Complexity rules on human-chosen passwords lose to a wordlist, as `trustno1!` and `chocolate1!` show here.
- **Detection must happen upstream.** Because cracking is invisible, the only place to catch this is the request phase: monitor event ID 4769 for RC4 (etype 0x17) service-ticket requests.
