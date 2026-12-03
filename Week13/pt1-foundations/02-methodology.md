# Methodology
Whether attacking a Web application or Active Directory, the method is the same: understand the environment, find the flaw, exploit it, explain why it worked, and record the fix. The sections below set out the kill chain this engagement follows, the ATT&CK vocabulary used to describe it, and the working loop applied at every step.

## The kill chain

<svg xmlns="http://www.w3.org/2000/svg" width="708" height="512" viewBox="0 0 708 512" font-family="ui-sans-serif, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif">
  <defs>
    <marker id="arw" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M0,0 L10,5 L0,10 z" fill="#8b949e"/>
    </marker>
  </defs>

  <rect x="0" y="0" width="708" height="512" rx="14" fill="#0d1117"/>

  <!-- connectors -->
  <!-- row 1 left to right -->
  <line x1="214" y1="82" x2="260" y2="82" stroke="#8b949e" stroke-width="2" marker-end="url(#arw)"/>
  <line x1="446" y1="82" x2="492" y2="82" stroke="#8b949e" stroke-width="2" marker-end="url(#arw)"/>
  <!-- turn down (right side) -->
  <line x1="586" y1="134" x2="586" y2="204" stroke="#8b949e" stroke-width="2" marker-end="url(#arw)"/>
  <!-- row 2 right to left -->
  <line x1="494" y1="258" x2="448" y2="258" stroke="#8b949e" stroke-width="2" marker-end="url(#arw)"/>
  <line x1="262" y1="258" x2="216" y2="258" stroke="#8b949e" stroke-width="2" marker-end="url(#arw)"/>
  <!-- turn down (left side) -->
  <line x1="122" y1="310" x2="122" y2="380" stroke="#8b949e" stroke-width="2" marker-end="url(#arw)"/>

  <!-- boxes -->
  <!-- box 1 -->
  <g>
    <rect x="30" y="30" width="184" height="104" rx="8" fill="#161b22" stroke="#30363d"/>
    <text x="122" y="52" text-anchor="middle" fill="#e6edf3" font-size="11.5" font-weight="700">1. Initial access</text>
    <text x="122" y="71" text-anchor="middle" fill="#adbac7" font-size="9">RAT on ws08-win11,</text>
    <text x="122" y="84" text-anchor="middle" fill="#adbac7" font-size="9">C2 callback to Kali</text>
    <text x="122" y="110" text-anchor="middle" fill="#768390" font-size="9">Task 3</text>
  </g>
  <!-- box 2 -->
  <g>
    <rect x="262" y="30" width="184" height="104" rx="8" fill="#161b22" stroke="#30363d"/>
    <text x="354" y="52" text-anchor="middle" fill="#e6edf3" font-size="11.5" font-weight="700">2. Recon</text>
    <text x="354" y="71" text-anchor="middle" fill="#adbac7" font-size="9">locate the DC, Domain</text>
    <text x="354" y="84" text-anchor="middle" fill="#adbac7" font-size="9">Admins, SPN accounts</text>
    <text x="354" y="110" text-anchor="middle" fill="#768390" font-size="9">Task 4</text>
  </g>
  <!-- box 3 -->
  <g>
    <rect x="494" y="30" width="184" height="104" rx="8" fill="#161b22" stroke="#30363d"/>
    <text x="586" y="52" text-anchor="middle" fill="#e6edf3" font-size="11.5" font-weight="700">3. Kerberoasting</text>
    <text x="586" y="71" text-anchor="middle" fill="#adbac7" font-size="9">request TGS-REP</text>
    <text x="586" y="84" text-anchor="middle" fill="#adbac7" font-size="9">hashes, crack offline</text>
    <text x="586" y="110" text-anchor="middle" fill="#768390" font-size="9">Tasks 5 to 6</text>
  </g>
  <!-- box 4 -->
  <g>
    <rect x="494" y="206" width="184" height="104" rx="8" fill="#161b22" stroke="#30363d"/>
    <text x="586" y="228" text-anchor="middle" fill="#e6edf3" font-size="11.5" font-weight="700">4. DCSync</text>
    <text x="586" y="247" text-anchor="middle" fill="#adbac7" font-size="9">over-privileged account</text>
    <text x="586" y="260" text-anchor="middle" fill="#adbac7" font-size="9">dumps the domain keys</text>
    <text x="586" y="286" text-anchor="middle" fill="#768390" font-size="9">Task 7</text>
  </g>
  <!-- box 5 -->
  <g>
    <rect x="262" y="206" width="184" height="104" rx="8" fill="#161b22" stroke="#30363d"/>
    <text x="354" y="228" text-anchor="middle" fill="#e6edf3" font-size="11.5" font-weight="700">5. Golden Ticket</text>
    <text x="354" y="247" text-anchor="middle" fill="#adbac7" font-size="9">forge a TGT with the</text>
    <text x="354" y="260" text-anchor="middle" fill="#adbac7" font-size="9">krbtgt key, full power</text>
    <text x="354" y="286" text-anchor="middle" fill="#768390" font-size="9">Task 8</text>
  </g>
  <!-- box 6 -->
  <g>
    <rect x="30" y="206" width="184" height="104" rx="8" fill="#161b22" stroke="#30363d"/>
    <text x="122" y="228" text-anchor="middle" fill="#e6edf3" font-size="11.5" font-weight="700">6. Silver Ticket</text>
    <text x="122" y="247" text-anchor="middle" fill="#adbac7" font-size="9">forge a TGS with a</text>
    <text x="122" y="260" text-anchor="middle" fill="#adbac7" font-size="9">service key, stealthy</text>
    <text x="122" y="286" text-anchor="middle" fill="#768390" font-size="9">Task 9</text>
  </g>
  <!-- box 7 -->
  <g>
    <rect x="30" y="382" width="184" height="104" rx="8" fill="#161b22" stroke="#30363d"/>
    <text x="122" y="404" text-anchor="middle" fill="#e6edf3" font-size="11.5" font-weight="700">7. Post-exploitation</text>
    <text x="122" y="423" text-anchor="middle" fill="#adbac7" font-size="9">persistence and reuse</text>
    <text x="122" y="436" text-anchor="middle" fill="#adbac7" font-size="9">of that access</text>
    <text x="122" y="462" text-anchor="middle" fill="#768390" font-size="9">Tasks 11 to 12</text>
  </g>
</svg>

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
