# CSC404 basic lab setup

## Stage A — Machines and network

All three VirtualBox machines use only Adapter 1 on the CSC404-LAB internal network, subnet 192.168.77.0/24. Addresses are assigned using fixed DHCP reservations. Shared clipboard and drag-and-drop are disabled. Each machine has two virtual CPUs. Kali and Ubuntu have 2 GB RAM each, and Windows has 4 GB.

| VirtualBox name | Role | Verified address |
| --- | --- | --- |
| CSC404-Kali | Lab workstation for connectivity checks | 192.168.77.10 |
| CSC404-Windows11 | Windows 11 Home workstation, hostname csc404-win | 192.168.77.20 |
| CSC404-Ubuntu | Ubuntu Server 24.04 LTS, hostname csc404-ubuntu | 192.168.77.30 |

The final Kali disk came from a fresh official download. Windows was installed from fresh verified Microsoft media. Windows Home was selected because the plan specifies Windows 11 without choosing an edition. No product key was entered. Windows activation and all available Windows or Kali updates were not verified.

## Stage B — Ubuntu web server and monitoring

Fixed the obsolete installation-disc package source and updated Ubuntu. Installed Apache, UFW, tcpdump and Snort 3. The fictional university site lists student Morgan Vale (S1001) and faculty member Rowan Reed (F1001). Apache records requests in /var/log/apache2/access.log. The firewall permits web traffic from the lab subnet and logs it. Snort monitors the Ubuntu interface enp0s3 through the csc404-snort service.

Kali fetched the page and received a reply to its test ping. Snort logged rule 1000404 with source 192.168.77.10 and destination 192.168.77.30. That verifies detection on traffic addressed to the Ubuntu server.

## Stage C — Windows workstation

Installed Wireshark 4.6.9 and Npcap 1.90. Enabled auditing for successful and failed logons and read an event from the Security log. Verified the three Windows firewall profiles and Microsoft Defender real-time protection were enabled. Created the standard fictional local account morgan.vale and the file Fictional-advising.csv in the public CyberTech University documents folder.

The Windows guest contains C:\CSC404\setup-log.txt, running-services.csv, listening-ports.csv and setup-check.pcapng. Reopening the test capture with TShark showed a GET from Windows to Ubuntu and an HTTP 200 OK response. These files document routine setup activity.

## Access and evidence

Start CSC404-Ubuntu first to serve the site, then start CSC404-Windows11 and open http://192.168.77.30 in the guest. Ubuntu and Windows use the administrator username labadmin. The Windows guest password is stored separately on the host in the private CSC404-Windows11 VM folder. Setup screenshots are in Figures 2-7 of the [investigation report](../../Final_Investigation_Report.docx). VirtualBox-network.txt contains the checked adapter settings.

The forensic disk acquisition and investigation are later stages.
