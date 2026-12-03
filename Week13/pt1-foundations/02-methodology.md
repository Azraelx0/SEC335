# Methodology
Whether attacking a Web application or Active Directory, the method is the same: understand the environment, find the flaw, exploit it, explain why it worked, and record the fix. The sections below set out the kill chain this engagement follows, the ATT&CK vocabulary used to describe it, and the working loop applied at every step.

## The kill chain

![WS08 kill chain](../assets/kill-chain.svg)

Each link exists because the previous one made it possible. A cracked service password is only a password until recon shows the account is a Domain Admin; DCSync turns that into the krbtgt key; and that key becomes a ticket that survives every password reset in the domain. In the report that follows, this chain is the structure: **finding, evidence, impact.**

## ATT&CK mapping
Each phase maps to the technique a defender would use to name it:

| Phase | Technique |
|---|---|
| Initial access | T1566 Phishing / T1204 User Execution |
| Kerberoasting | T1558.003 Kerberoasting |
| DCSync | T1003.006 OS Credential Dumping: DCSync |
| Golden Ticket | T1558.001 Golden Ticket |
| Silver Ticket | T1558.002 Silver Ticket |
| Post-exploitation | T1136 Account Manipulation, T1053.005 Scheduled Task, T1078 Valid Accounts |
| Pass-the-Hash | T1550.002 Use Alternate Authentication Material |

### The workflow
- **Map first, exploit second.** Until the accounts, the location of the DC, and the trust relationships are known, any exploit is a guess.
- **Find the flaw before the tool.** The flaw in this domain is a privileged service account with a weak password and an SPN, not the tooling. Tools only press the button.
- **Exploit, then explain.** After each command, the question to answer is what the protocol just did and why the target believed it. If that cannot be answered, the command is re-run with tracing and read line by line.
- **Fix is part of the exercise.** Every finding ends with its defensive fix. A finding without a remediation is incomplete work.
- **Evidence at every hop.** Command output is written to files, because an engagement is reviewed months later from those logs.

## The golden signal
In the web module the signal was a difference between two responses. In Active Directory the signal is an identity asserting more than it should: a service account in Domain Admins, a ticket with a ten-year lifetime, a replication request from a host that is not a domain controller. The method is tuned to spot the assertion that does not belong.
