# Retrospective Snort analysis of the Windows capture

Snort 3.9.0.0 on CSC404-Ubuntu processed a SHA-256-verified copy of the original `Followup.pcapng` offline using the configuration `/usr/local/etc/snort/snort.lua`. The file `windows-syn.rules` is the separate offline rule used for this analysis. Its SHA-256 is `e763b0b33dd3b1b51b3e9570fa953a559f8aae91211626038359a2e8e2a07888`. The original live Ubuntu sensor and the preserved historical capture were unchanged. No new connection was sent.

To reproduce the later verification from the extracted `10_Followup_Windows_Test` directory on the documented Snort installation:

```sh
sudo /usr/local/bin/snort -q -c /usr/local/etc/snort/snort.lua -R ./windows-syn.rules -r ./Followup.pcapng -A alert_fast | tee ./windows-syn-alert-replay.txt
```

The native output from the retrospective run is `windows-syn-alert.txt`, SHA-256 `f6695f6525a97e6ccb1e1f5db14b0e97f7abef663058b071b079dd90b0786871`. Both the rule and output match the hashes computed in Ubuntu. Rule 1000406, revision 1, matches TCP packets from 192.168.77.10:41444 to 192.168.77.20:40480 with only the SYN flag set, without requiring an established stream. The following frames correspond to the five alerts. Times refer to the capture clock in UTC, displayed to microseconds by Snort.

| Capture frame | UTC time | Interpretation |
|---|---|---|
| 1 | 16:09:47.006680 | Initial SYN |
| 2 | 16:09:48.043415 | Retransmission |
| 3 | 16:09:49.060637 | Retransmission |
| 4 | 16:09:50.082953 | Retransmission |
| 5 | 16:09:51.109981 | Retransmission |

Five packets matched one observed connection attempt; the four additional alerts represent retransmissions. The saved Windows listener accepted zero connections. These alerts identify the recorded traffic and do not establish a successful login or the cause of the timeout.


## Independent connection-level comparison

Frames 1–5 all have endpoints 192.168.77.10:41444 to 192.168.77.20:40480, raw TCP sequence 3604366159, only the SYN flag set, and no reverse reply in the stream. The native Snort rule remains the exact-flow retrieval rule, not a general intrusion classifier. A separate port-independent offline TShark comparison on the same preserved capture found one unanswered connection attempt with five SYN packets and four retransmissions, and one normal connection from client port 49673 with a single SYN and a completed handshake (frames 6–8). This initial packet-level comparison preceded the separate native replay documented below. See 10_Followup_Windows_Test/TCP-connection-comparison.csv and compare_tcp_connections.py. The comparison considers every TCP stream in this capture without restricting the client port. A SYN match alone is not a security incident; the response and handshake determine the observed connection outcome. The two streams are actual captured traffic, not generated packets. To reproduce with the Wireshark command-line decoder installed, run `python compare_tcp_connections.py` from this directory. No new traffic was transmitted.


The capture metadata records a filter selecting traffic involving Kali on TCP port 40480 or Ubuntu on TCP port 80. The later comparison examined both captured streams without restricting the client port; unrelated traffic was not collected by that filter. This scope is recorded in the original PCAPNG interface metadata; it does not establish activity elsewhere on the network.

## Port-independent SYN comparison rule

The separate `windows-syn-comparison.rules` rule (SID 1000407, revision 1) checks TCP packets within the fictional lab subnet with only the SYN flag set; unlike historical rule 1000406, it fixes neither client's source port nor either endpoint's destination port. It is a passive observation rule, not evidence by itself of an attack. The original capture, rule 1000406 and native alert output remain unchanged. TShark's actual offline decoding finds six SYN packets (frames 1–6), corresponding to **two distinct observed connection attempts**: five packets (one initial SYN and four retransmissions) in stream 0 to Windows and one initial SYN from Windows client port 49673 in the benign completed HTTP connection to Ubuntu (stream 1, handshake frames 6–8). The SYN-ACK and ACK in frames 7 and 8 are outside the SYN-only match condition.

`SYN-rule-comparison.csv` records the actual TShark-decoded SYNs, expected matches, and both native Snort replay outcomes per frame. In the first replay, the broader rule 1000407 generated five alerts for Windows capture frames 1–5. No alert appeared for frame 6. TShark verified that frame 6's TCP checksum (0x1baa) matched only the pseudo-header partial checksum, with calculated complete checksum 0x6dc9, consistent with capture before checksum offload completion. Its IPv4 header checksum was also unverified/zero in that capture. The independent VirtualBox adapter trace records the corresponding SYN at frame 82 with complete checksum 0x6dc9; the same endpoints, ports, flags and initial sequence are present. This is consistent with the observed native replay difference; it is not evidence of attack evasion.

For the controlled comparison, `SYN-comparison-adapter.pcap` is a derived eight-frame subset of the preserved `VirtualBox-adapter.pcap`: original frames 75–79, 82–84 become subset frames 1–8. Packet data and recorded relative times were preserved. No HTTP body was copied into this subset. Every selected IPv4 and TCP checksum was verified. Reproduction: select those frames from the original adapter trace using Wireshark's Editcap, preserving packet bytes and times. The source capture is unchanged.

The native Snort 3 comparison on the subset produced **six alerts**, for subset frames 1–6. Frames 1–5 identify one unanswered connection attempt, including four retransmissions; frame 6 identifies a second, normal connection, from client port 49673 to port 80. Subset frames 7 and 8 are SYN-ACK and ACK, completing the benign handshake; neither produced a SYN-only alert. Thus the broader rule retrieves a different source port, while handshake analysis determines the connection outcome. Six packet alerts represent two distinct connection attempts, not six attacks. The adapter capture records relative timestamps, which Snort renders with 01/01 date notation; these are not the case's calendar date or UTC event times. The Windows capture carries its own absolute timestamps.

On the existing Ubuntu Snort installation, the student ran the following read-only offline replays, saving both outputs. No live IDS settings were changed, and no network traffic was generated:

```sh
sudo /usr/local/bin/snort -q -c /usr/local/etc/snort/snort.lua -R ~/windows-syn-comparison.rules -r ~/Followup.pcapng -A alert_fast | tee ~/windows-syn-comparison-alert.txt
sudo /usr/local/bin/snort -q -c /usr/local/etc/snort/snort.lua -R ~/windows-syn-comparison.rules -r ~/SYN-comparison-adapter.pcap -A alert_fast | tee ~/windows-syn-adapter-alert.txt
```

The two text outputs in this folder were transcribed exactly from the student's Ubuntu console screenshots. Both transcriptions match the SHA-256 digests of the actual guest output files reported by `sha256sum`; this verifies the text byte-for-byte. The student also verified the original Windows capture, derived adapter subset and rule SHA-256 in the guest. Native execution and verification occurred on 30 November 2026.

| File | SHA-256 | Observed result |
|---|---|---|
| windows-syn-comparison.rules | `eeb47c067c5f99f5f4cdb2ba53d9c7bc4058f6fedd246d91f831f3542f6f3b1f` | SID 1000407 rev 1 |
| Followup.pcapng | `71a489450ebe2d1bfea3acf2a25c7c339b2f1c9191607b5e1e171bc363bc633c` | Original capture |
| SYN-comparison-adapter.pcap | `860a140729e524226226111f018bb46f66c17ae50a6464bbfb667daa76612f04` | Eight selected original adapter frames |
| windows-syn-comparison-alert.txt | `95d9acd6dcb3b69cf51f2e6bcbed2af305aded97e7efc97bb9b08da0b6dc6e13` | Five native alerts |
| windows-syn-adapter-alert.txt | `05e805276f64bb0aecc346f50a89c8a1d11f2bbf14ded25893b455e1d694528f` | Six native alerts |

The student-provided Ubuntu console screenshot in Figure 16 (Port-Independent Native Snort Comparison) shows the six native adapter alerts and the SHA-256 verification of the rule and both outputs. It is embedded as supplied, not recreated. The screenshot is supplementary proof; the native text, capture and manifest provide reproducible evidence.
