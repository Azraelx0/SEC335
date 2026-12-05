# WS08 Active Directory Attack & Post-Exploitation

**Lab:** `ws08.local` -- a Windows Server 2025 domain on an isolated classroom mesh (192.168.77.0/24)
**Hosts:** DC `ws08-dc` (192.168.77.53) · workstation `ws08-win11` (192.168.77.100) · Kali attacker (192.168.77.2)

## Overview

An end-to-end internal Active Directory attack, run from an assumed-breach foothold on one workstation to full, persistent control of the domain. The week is organized by phase (foundations, foothold and roasting, forged tickets, post-exploitation and defense), and every technique is explained at the protocol level before the commands. Techniques are mapped to MITRE ATT&CK throughout.

For grading, the required tasks and the three chosen electives are listed first with a full task index follows. A formal external-style engagement report that ties the whole chain together is in [ad-attack-report.md](./ad-attack-report.md).

Each phase is a `pt#-` directory, and files within a phase are numbered in attack order.

Progress: all tasks in the lab complete except for Tasks 14 and 16.

## Required Tasks (graded)
| Task | File |
|---|---|
| Task 3 -- Initial Access | [pt2-foothold-and-roast/01-initial-access.md](./pt2-foothold-and-roast/01-initial-access.md) |
| Task 5 -- Kerberoasting | [pt2-foothold-and-roast/03-kerberoasting.md](./pt2-foothold-and-roast/03-kerberoasting.md) |
| Task 6 -- Cracking the Hashes | [pt2-foothold-and-roast/04-cracking-hashes.md](./pt2-foothold-and-roast/04-cracking-hashes.md) |
| Task 8 -- Golden Ticket | [pt3-forged-tickets/02-golden-ticket.md](./pt3-forged-tickets/02-golden-ticket.md) |
| Task 11 -- Post-Exploitation | [pt4-postex-and-def/01-post-exploitation.md](./pt4-postex-and-def/01-post-exploitation.md) |
| Task 13 -- Detection Write-Up | [pt4-postex-and-def/03-detection-blue-team.md](./pt4-postex-and-def/03-detection-blue-team.md) |

## Electives (graded -- three chosen)
| Task | File |
|---|---|
| Task 7 -- DCSync | [pt3-forged-tickets/01-dcsync.md](./pt3-forged-tickets/01-dcsync.md) |
| Task 10 -- Windows-Side Ticket Injection | [pt3-forged-tickets/04-windows-ticket.md](./pt3-forged-tickets/04-windows-ticket.md) |
| Task 12 -- Pass-the-Hash | [pt4-postex-and-def/02-psexec-pth.md](./pt4-postex-and-def/02-psexec-pth.md) |

## All Tasks
| Task | File |
|---|---|
| Task 1 -- Lab Access & Tool Check | [pt1-foundations/01-kerberos.md](./pt1-foundations/01-kerberos.md) |
| Task 2 -- Kerberos Fundamentals | [pt1-foundations/01-kerberos.md](./pt1-foundations/01-kerberos.md) |
| Methodology & ATT&CK Mapping | [pt1-foundations/02-methodology.md](./pt1-foundations/02-methodology.md) |
| Task 3 -- Initial Access | [pt2-foothold-and-roast/01-initial-access.md](./pt2-foothold-and-roast/01-initial-access.md) |
| Task 4 -- Recon from the Foothold | [pt2-foothold-and-roast/02-recon-foothold.md](./pt2-foothold-and-roast/02-recon-foothold.md) |
| Task 5 -- Kerberoasting | [pt2-foothold-and-roast/03-kerberoasting.md](./pt2-foothold-and-roast/03-kerberoasting.md) |
| Task 6 -- Cracking the Hashes | [pt2-foothold-and-roast/04-cracking-hashes.md](./pt2-foothold-and-roast/04-cracking-hashes.md) |
| Task 7 -- DCSync | [pt3-forged-tickets/01-dcsync.md](./pt3-forged-tickets/01-dcsync.md) |
| Task 8 -- Golden Ticket | [pt3-forged-tickets/02-golden-ticket.md](./pt3-forged-tickets/02-golden-ticket.md) |
| Task 9 -- Silver Ticket | [pt3-forged-tickets/03-silver-ticket.md](./pt3-forged-tickets/03-silver-ticket.md) |
| Task 10 -- Windows-Side Ticket Injection | [pt3-forged-tickets/04-windows-ticket.md](./pt3-forged-tickets/04-windows-ticket.md) |
| Task 11 -- Post-Exploitation | [pt4-postex-and-def/01-post-exploitation.md](./pt4-postex-and-def/01-post-exploitation.md) |
| Task 12 -- Pass-the-Hash | [pt4-postex-and-def/02-psexec-pth.md](./pt4-postex-and-def/02-psexec-pth.md) |
| Task 13 -- Detection Write-Up | [pt4-postex-and-def/03-detection-blue-team.md](./pt4-postex-and-def/03-detection-blue-team.md) |
| Full Engagement Report | [ad-attack-report.md](./ad-attack-report.md) |
