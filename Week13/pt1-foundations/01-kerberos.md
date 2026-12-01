# Lab Access & Tool Check

Confirm attacker IP, `hostname -I` or `ip addr`:

<img width="244" height="68" alt="image" src="https://github.com/user-attachments/assets/46d6bc62-868f-4133-b163-0869126f7958" />

Confirm reachability to DC, `ping -c 3 192.168.77.53`:

<img width="571" height="202" alt="image" src="https://github.com/user-attachments/assets/7f90c16b-36f8-4761-a4e7-8f334f50d175" />

Attack surfaces probes, `nmap -sV -p 88,389,445 192.168.77.53`:

<img width="1082" height="263" alt="image" src="https://github.com/user-attachments/assets/b9737de5-8efd-4072-bb66-b171ec15ffae" />

## Kerberose
