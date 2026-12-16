# Separate DNS comparison capture

The original `dns-demo.pcap` and its two records are unchanged. `dns-validation.pcap` contains those exact two original frames and one separately constructed benign query, frame 3. Frame 3 asks for an AAAA record for the same fictional hostname in the Internet class. It uses source port 51601 and time 09:03:11 UTC. The first two frames are the original library A-record control and lure A-record query. SHA-256 of the separate validation PCAP: `3e44c898835f14608e38b6db1ed36f46f949fbbb628e5642aaad9d61fbb60097`.

Run the supplied unchanged Python detector against this validation capture with `python replay-python-validation.py`. The saved output is `dns-validation-python-results.csv`. The original parser accepts A/IN questions only, so it outputs records for frames 1 and 2 and does not evaluate frame 3. This is an omitted record, not a negative hostname match. No network packet was transmitted.

For the Snort comparison, use the same original `dns-case.rules` from this directory and the documented Snort 3 configuration. The rule matches the encoded hostname in the UDP payload and does not constrain the question's type or class.

```sh
sudo /usr/local/bin/snort -q -c /usr/local/etc/snort/snort.lua -R ./dns-case.rules -r ./dns-validation.pcap -A alert_fast | tee ./dns-validation-snort-replay.txt
```


## Observed Snort result

The offline Snort 3.9.0.0 validation produced exactly two alerts, matching frames 2 and 3 by their source ports and packet timestamps. No alert was generated for frame 1. The native output is saved in `dns-validation-snort.txt` (256 bytes; SHA-256 `aefb160990ea45531436ee9c104aa33136085aedc73e3f2c543004d8ee05a65f`). The PCAP, original rule and native output hashes were checked in Ubuntu and the submitted copies matched them.

| Frame | Query type | Snort observed | Python observed |
|---|---|---|---|
| 1 | A/IN library | No alert | No match |
| 2 | A/IN fictional lure | Alert | Alert |
| 3 | AAAA/IN fictional lure (constructed control) | Alert | Excluded; no row |

The differences follow the detection criteria. The Snort rule matches the hostname bytes at DNS payload offset 12 within the specified 20-byte span; it has no QTYPE or QCLASS requirement. The Python parser checks the question's A/IN type and class before evaluating its hostname. The added frame demonstrates that equivalent results on the original two records did not establish identical detector scope.

Figure 22 includes the student-provided Ubuntu console screenshot of the extended test, showing the two native alerts and the capture, rule and native output hashes. The student-supplied screenshot is cropped only to remove empty margins, not recreated; the preserved files remain the reproducible evidence.

Crop verification: original screenshot SHA-256 `5c46ebd50d31b9015311da02d92071dc1d8b398260319cfde76c675b945774f0`; embedded cropped image SHA-256 `8abd2195a62a703563956e9ad688a27e27aecbc7fecd6ac4acead78628d4493b`. The 1206 × 205 original is held separately in local QA storage; the crop rectangle is (30, 47, 1053, 179), with right and bottom exclusive. All retained pixels are unchanged and all console text remains visible.
