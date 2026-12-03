# this file will be deleted later, it simply serves as a notepad for initial lab setup and will be imported to the final files once done.

## Scope
ws-08 lab mesh (192.168.77.0/24): 

- Domain Controller (DC) at `192.168.77.53`
- Windows workstation at `192.168.77.100`
- Kali (Attacker) at `192.168.77.2`

## Common Commands
Command to rdp into the windows box: `xfreerdp /v:192.168.77.100 /u:<user> /p:<pass> /cert:ignore`

## Repo Naming Conventions
Every phase of the lab or attack is broken into a directory labelled pt1, pt2, etc.
Every file within those parts will be labelled by number starting at 01, 02, etc., to ensure they can be easily read in order in their respective phases. 
Note that this differs from the original lab structure in that each phase's tasks restart at 01 rather than counting each task separately up to 14.
Every task is named within the readme of said task as the number it is in the lab document. 
For example, "Recon from the Foothold" is labelled 05 on the lab document, however, it is only the fourth actual task, so it's called Task 4 in the readme found in pt2-foothold-and-roast -> 02-recon-foothold.md.
This may be obvious, but I wanted to avoid any confusion.

## Repo Structure Notes
Lab is largely structured as found in guide layout. Notable exception is task 14 which is the full attack chain.
This task will be in the main directory rather than phase 4. The loot directory will contain everything extracted from the victim machine(s).
This might include TGS hashes, cracked credentions, krbtgt key, etc. In addition, scripts will contain any external scripts that are used.

Also note that the first deliverable for "Lab Access and Tool Check" is bundled in with 01-kerberos.md in pt1-foundations.
