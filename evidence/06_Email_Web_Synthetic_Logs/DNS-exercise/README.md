# DNS signature exercise

These two constructed DNS queries illustrate a detection method for the **fictional 6 November case**. The [packet file](dns-demo.pcap) is a teaching example. The observed VirtualBox traffic is in `setup-check.pcapng` (not included in this repository). The two captures have different sources and purposes.

## Reproduce the alert

1. Open `dns-demo.pcap` in Wireshark. Enter `dns` in the display filter and press Enter. Two queries appear. Expand **Internet Protocol Version 4**, **User Datagram Protocol** and **Domain Name System → Queries** to inspect the addresses, ports and queried names.
2. Change the filter to `dns.flags.response == 0 && udp.dstport == 53 && dns.qry.name == "sso-review.example"`. Packet 2 remains. Clearing the filter brings back the comparison query.
3. With Python 3 available, open a terminal in this folder and run `python detect.py`. The [detector](detect.py) reads the supplied file offline and prints two rows. Compare the decisions with the saved [results](results.csv). The detector lowercases the query name and checks it against the case indicator.

| Frame | Time on 6 November 2026 (UTC) | IPv4 and UDP endpoints | DNS question | Decision |
|---|---|---|---|---|
| 1 | 08:00:01 | 10.20.1.15 port 51001 → 192.0.2.53 port 53 | A record for `library.cybertech.example` | No match |
| 2 | 09:03:10 | 10.20.1.15 port 51600 → 192.0.2.53 port 53 | A record for `sso-review.example` | Alert |

The 85-byte first frame and the 78-byte second frame both carry IPv4 protocol 17 (UDP). The DNS response bit is clear and both questions request type 1 (an IPv4 address). The second name matches the link host in email M102. Its timestamp, source and port correspond to the DNS flow in [network.csv](../network.csv). The matching endpoint DNS event in [system.csv](../system.csv) supplies the resolved address. The illustrative frames contain only the questions. Firewall and endpoint records supply the evidence for the later HTTPS connection and form submission.

**Verification.** Offline TShark decoding and a separate run of the Python detector on 21 November 2026 reproduced the table above. Only the second query matched. This two-query result demonstrates the chosen signature and a negative comparison. It cannot establish accuracy on other traffic, a password disclosure by itself, or an alert during the live VirtualBox exercise. The supplied PCAP's SHA-256 is `662eb981d8256cfcdaff98d7550479fd7d9ff893d8291d6c53c899337ffafd91`.


## Snort 3 offline verification

Figure 22 includes the Python detector result (`results.csv`) and a native Snort alert. Snort 3.9.0.0 on CSC404-Ubuntu used `/usr/local/etc/snort/snort.lua`. The rule in `dns-case.rules` is the exact 149-byte file used in the Ubuntu account; its SHA-256 is `1bfc663e1dec894550eafeed67a855b93710c7623ef1c693a6f58c06ce7c5120`. This is separate from the live ICMP rule, SID 1000404.

On a Snort 3.9.0.0 installation using the documented configuration, open a terminal in this extracted DNS-exercise directory and run:

```sh
sudo /usr/local/bin/snort -q -c /usr/local/etc/snort/snort.lua -R ./dns-case.rules -r ./dns-demo.pcap -A alert_fast | tee ./snort-alert-replay.txt
```

The native stdout saved in `snort-alert.txt` came from the repeated offline verification on the original unchanged capture. The saved file is 128 bytes; its SHA-256 is `cd0e14d912d0dff9ca06e57860de23aa34163dbcf782b6600d5675e42c7dd27e`. Both supplied files were checked against the hashes displayed by `sha256sum` on Ubuntu. The live sensor configuration was not changed.

Rule 1000405, revision 1, checks UDP packets to destination port 53 for the case-insensitive length-prefixed hostname `sso-review.example` and its terminating zero byte at DNS payload offset 12, within the 20-byte question-name field. Both capture frames are IPv4/UDP A-record queries. The offline run generated exactly one alert, at 09:03:10 UTC with source port 51600, corresponding to frame 2. The library query in frame 1 had no matching alert. Frame 2 corresponds to the case indicator in M102 and the ws15 DNS event in `../system.csv`; the later endpoint event records the password-field submission. The two-query test establishes detection on the supplied constructed evidence.
