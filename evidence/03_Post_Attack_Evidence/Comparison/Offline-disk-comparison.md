# What changed on the Windows workstation

On 21 November 2026, both saved Windows disks were opened read-only. The student exercise on 14 November created a local note. A direct comparison of the allocated files in the guest's C:\CSC404 folder found four files in the baseline and five in the second image. The new file was Simulation-note.txt. All four original files had the same contents in both acquisitions.

## Files recovered from the disks

| Guest filename in C:\CSC404 | Bytes | Before | After | SHA-256 of file content |
|---|---:|---|---|---|
| listening-ports.csv | 429 | Present | Present | D60A19B02FE18674D6A3941E0C4675AA9A1B9128833EBB3E27547A6C2F246EC7 |
| running-services.csv | 3,672 | Present | Present | 6F452A766C4097BDACCDFB85D9C1353AA685F608776BBBEC7B8F73504A5EA3BC |
| setup-check.pcapng | 2,312 | Present | Present | F8AE21952B09B2F203C33158059AD5DF389D88624B4BCE70AA9FDC747A6F1EB1 |
| setup-log.txt | 1,685 | Present | Present | 678F3A690C7524E7B01BACFF83CF085BBFE51581890A213C833AF0D722946BB4 |
| Simulation-note.txt | 177 | Absent | Present | DAF97F97C05900A3F9D9B819728CD72EF7FC7E37BFA55BABF567100E8AAEB5D7 |

The hashes also agree with the separately exported copies. The services and ports CSVs record what was observed during setup. Identical CSVs show those saved inventories were preserved. [Original artifact hashes](../../07_Hash_Verification/Exported_artifacts_SHA256.csv) · [Recovered test note](Simulation-note.txt)

## Configuration recovered from both disks

The Windows SYSTEM registry hive identifies the active control set as ControlSet001 in both acquisitions. The following values were read independently from each hive.

| Value under ControlSet001 | Before | After | Meaning |
|---|---|---|---|
| Control\ComputerName\ComputerName → ComputerName | CSC404-WIN | CSC404-WIN | Workstation hostname |
| Services\EventLog → Start | 2 | 2 | Windows Event Log, automatic startup |
| Services\MpsSvc → Start | 2 | 2 | Windows Defender Firewall service, automatic startup |
| Services\WinDefend → Start | 2 | 2 | Microsoft Defender Antivirus service, automatic startup |
| Services\Npcap → Start | 1 | 1 | Npcap driver, system startup |

These are startup settings. The [setup transcript](../../02_Baseline_Evidence/Windows-configuration/setup-log.txt) separately records Event Log running, all three Windows firewall profiles enabled, and Defender real-time protection enabled during setup.

## How to reproduce the comparison

1. Verify each VDI against its own [before](../../07_Hash_Verification/Windows_Before_Attack_SHA256.txt) or [after](../../07_Hash_Verification/Windows_After_Attack_SHA256.txt) acquisition record.
2. Open each VDI as evidence in a read-only forensic viewer. Select the Windows basic data partition. Its start offset is 554,696,704 bytes on each disk. The review read the NTFS file index and file contents directly, using Dissect NTFS 3.16.
3. List C:\CSC404 in each image and compute SHA-256 for each file in the table. Read Windows\System32\config\SYSTEM with a read-only registry viewer. This review used Dissect Registry 3.14. Read Select → Current, then the named values under the selected control set.
4. Compare the exported Windows event records alongside the disk findings. The Security log has four successful local interactive logon records for labadmin after the baseline. The records fall into two pairs of near-identical timestamps. They do not identify a remote source or establish four separate sign-ins. [Logon records](test-logons.csv) · [Event counts](event-log-comparison.csv)

The file conclusion covers C:\CSC404 only. The Windows logs also changed. The selected evidence supports the documented local exercise. It supplies no basis for attributing a Windows compromise to Kali or to an executable sample.
