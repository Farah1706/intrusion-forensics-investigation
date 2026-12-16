# Windows lab demonstration, 21 November 2026

This run completed the harmless workflow described in Part 3 of Intrusion Pro. During one recording, Kali tried to connect to Windows, Windows retrieved the fictional university page from Ubuntu, and a local Windows test created a visit note. Ubuntu's firewall recorded the web connection, and Snort detected a separate Kali ping. Neither the note nor the successful web request shows that Kali gained access to Windows.

## Show the group

| What to open | What to point out |
|---|---|
| Figure 16 of the report and [original capture](Followup.pcapng) | Frames **1–5** show one Kali connection attempt from 192.168.77.10 port 41444 to Windows at 192.168.77.20 port 40480. The first SYN was followed by four retransmissions. There was no reply in that stream. |
| [Kali result](Kali-test.txt), [Windows listener](Windows-listener.txt) and [active firewall settings](Firewall-observed.csv) | Kali timed out after five seconds. The Windows test listener accepted no connection. All three firewall profiles had a default inbound block policy, and logging for dropped traffic was disabled. There is no per-packet Windows firewall record identifying the reason for this timeout. The listener's configured HTTP 403 response was never delivered. |
| Frames **9 and 11** in the same capture, [Apache access log](Apache-access.log) and [Ubuntu firewall log](Ubuntu-UFW.log) | Windows requested the specially marked university home page and Ubuntu returned HTTP 200. Wireshark reports a 240-byte HTTP body. The UFW allow record matches the endpoints, Windows source port 49673, destination port 80 and SYN IPv4 ID 54737. |
| [Visit note metadata](Visit-note-metadata.csv) and [offline Windows comparison](Offline-Windows-comparison.txt) | The path was absent before the test. The after image contained the 135-byte Visit-note.txt in NTFS file record 152543. Its SHA-256 matched the exported file and the digest recorded by Windows. |
| [Kali ping](Kali-monitor-check.txt) and [Ubuntu Snort journal excerpt](Ubuntu-monitor/Snort-alert-and-provenance.txt) | Kali received one ping reply from Ubuntu. Snort rule 1000404 recorded the ICMP packet from .10 to .30 at 16:10:22.470723 on the Ubuntu clock. The journal recorded receipt of that alert later. Ubuntu Snort was observing traffic directed to Ubuntu. |

## Times, sources and acquisition

The Windows capture timestamps the HTTP request at 16:10:09.5227427 UTC. Apache records it at 16:10:17 UTC, and the Windows activity log records the HTTP success at 16:09:45.3502451 UTC. Use the unique request path, TCP endpoints and request/response order to correlate those observations. Sorting the timestamps from different clocks can reverse their apparent order. The [Excel timeline](../08_Forensic_Timeline.xlsx) identifies the clock for each event.

A second [capture from the Windows VM's virtual adapter](VirtualBox-adapter.pcap) independently contains the same five SYN segments in frames 75–79 and the GET and HTTP 200 in frames 85 and 87. The IPv4 IDs match the in-guest capture. This adapter trace has relative-looking time values near the Unix epoch. Use it to verify frame order and contents. Use the in-guest capture and server logs for dated observations.

The [Windows Security log](Windows-events/Security.evtx) was recovered from the verified after image. A check from 16:05 to 16:12 UTC on the Windows event clock found 67 success records (4624). Among the four event IDs checked (4624, 4625, 5152 and 5157), no record in that interval named Kali's address. The success records are insufficient to attribute a sign-in to Kali. The [Application](Windows-events/Application.evtx) and [System](Windows-events/System.evtx) logs were also preserved.

The [before acquisition](Windows_Before_acquisition.txt) and [after acquisition](Windows_After_acquisition.txt) are independent compressed copies of the powered-off Windows working disk. Both decompressed copies matched the SHA-256 of their respective sources. The after copy was verified at 20:35:51 UTC on 21 November, which was 00:35:51 on 22 November in Dubai. Background activity and administrative collection also occurred between acquisitions. The [original Windows activity log](Windows-activity.txt) records restoration of the original firewall logging settings at 16:07:32 UTC before observation. Dropped-packet logging was disabled during the test, as shown by [the active firewall settings](Firewall-observed.csv).

## Scope of the observed exercise

These files show an attempted connection, a successful ordinary web visit, a local file change and working monitoring. The observed evidence establishes those activities and provides no evidence of an unauthorized Windows login or workstation compromise.
