# Intrusion Forensics Investigation: CyberTech University

Intrusion Forensics course project (CSC 404), Fall 2026.

An investigation of a fictional data breach at a university, using a VirtualBox lab
(Kali, Ubuntu and Windows) and fictional log datasets.

## Findings
- Workstation ws15 submitted a password to a link from a suspected phishing email
- About 9 minutes later the portal accepted a password-only login for `registrar07` from an outside address
- That session exported 240 student academic records and 65 faculty contacts
- A later request for the research archive was denied

## What the evidence covers
- Lab setup, network topology and patch history
- Windows and Linux baseline logs, firewall and IDS alerts
- Email, web, firewall and system logs correlated by time
- Python detection scripts and Snort rules, tested on boundary and duplicate cases
- Hash verification of the evidence

## Files
| File | Contents |
|---|---|
| [Investigation Report.pdf](Investigation%20Report.pdf) | Full report |
| [evidence/](evidence/) | Evidence folders (below) |

| Evidence folder | Contents |
|---|---|
| 01_Lab_Configuration | Lab setup, network topology, VirtualBox settings, patch history |
| 02_Baseline_Evidence | Windows ports and services before the incident |
| 03_Post_Attack_Evidence | Before and after comparison of files, event logs and logons |
| 05_System_Firewall_IDS_Logs | Ubuntu syslog, UFW and Apache logs, Snort rules and alerts |
| 06_Email_Web_Synthetic_Logs | Case logs, timeline analysis, MITRE ATT&CK mapping, detection scripts |
| 07_Hash_Verification | SHA-256 hashes of the disk images and evidence files |
| 08_Forensic_Timeline.xlsx | Combined timeline of the incident |
| 10_Followup_Windows_Test | Follow-up test with packet captures, firewall and IDS results |

Large raw files are not included: the virtual disk images, Windows event logs (.evtx),
Linux journals, the first packet capture (folder 04) and the screenshots (folder 09).
The hashes of the disk images and log files are listed in `07_Hash_Verification`.

All names, accounts and addresses in the case are fictional.
