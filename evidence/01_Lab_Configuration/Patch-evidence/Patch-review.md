# Updates recorded during lab setup

The lab plan asks for software updates before isolation. This review checked package transactions on the two Linux working disks and the saved Windows baseline. A later update cannot establish a machine's state on the original test day.

| Machine | What the evidence shows on 14 November 2026 |
|---|---|
| Ubuntu | APT recorded a system upgrade starting at 14:05:39 and ending at 14:09:09 on the guest clock. The completed transaction lists 204 upgraded packages. Earlier entries record installation of Apache, UFW and tcpdump. The November 14 connectivity evidence places the isolated web and IDS tests later that day. |
| Kali | The attached project disk was the Kali 2026.3 VirtualBox image. Its APT history contains five installation transactions from the image build on 9 October. The available history contains no November upgrade transaction. Pre-isolation patch completion remains unverified. |
| Windows | The saved baseline SOFTWARE registry records EditionID Core (Home), build 26300, UBR 9457 and DisplayVersion 26H2. The baseline System event export contains no records from the WindowsUpdateClient provider. Build metadata establishes the installed revision. This evidence cannot establish that all updates available on the lab date had been applied. |

## Verify the package records

The copies below were read directly from /var/log/apt/history.log inside each working VDI on 21 November 2026. The VM configuration identified the attached Kali disk. The review opened both virtual disks read-only and copied the logs without starting either machine. Linux APT times are reproduced as logged. For Ubuntu, search the file for 14:05:39 and read through the corresponding End-Date line.

| Preserved file | Bytes | SHA-256 |
|---|---:|---|
| [Ubuntu APT history](CSC404-Ubuntu-apt-history.log) | 89,467 | 8A44DA802322233A7F3DA06956DD7971804F35B8DE56C4E87E0C4B7F5FE5F23E |
| [Kali APT history](CSC404-Kali-apt-history.log) | 127,196 | 0976089A9DEED849315AFD540C7DCB15136633F1B28DBBD9765C7056C9515D4E |

To verify Windows, open Windows\System32\config\SOFTWARE in the separately held baseline disk read-only (see the [external disk inventory](../../07_Hash_Verification/External-disk-images.csv) and [handoff instructions](../../07_Hash_Verification/Evidence-handoff.md)). Inspect Microsoft\Windows NT\CurrentVersion for the four named values. The [baseline System log](../../05_System_Firewall_IDS_Logs/Windows-baseline/System.evtx) is available separately.
