# CyberTech University indicators of compromise

The strongest evidence of likely account takeover is the sequence linking a delivered email, a password submission and an authenticated export session. All times below are UTC on 6 November 2026. The five source logs are in [Part 1](./).

| Indicator | Where to verify it | Finding |
|---|---|---|
| Sender `helpdesk@sso-review.example` and URL `https://sso-review.example/verify` | Email M102 at 09:00:00 and the ws15 system event at 09:03:14 | An email warning of mailbox expiry reached registrar07. The workstation recorded a password-field submission to the exact URL from M102. The SPF pass applied to the external sender domain. The university's recorded messages used cybertech.example. |
| Destination `203.0.113.42` | System DNS lookup at 09:03:10, network and firewall records at 09:03:12 | The workstation resolved the email domain to this address and opened an allowed HTTPS connection two seconds later. Endpoint telemetry supplies the URL and form activity that the connection log alone cannot reveal. |
| Source `198.51.100.77`, account `registrar07`, session `S81` | Web requests R79 and R80, portal login events at 09:12:01 and 09:12:21, firewall allow at 09:12:20 | A failed login was followed by a successful password-only login under MFA exemption REG-LEGACY. It occurred nine minutes and seven seconds after the password submission. The timing and subsequent exports support likely credential misuse. The records do not identify the operator or establish that the same password was entered at both sites. |
| Two exports from S81 | Web requests R81 and R82, portal export events at 09:14:01 and 09:14:09, network flows beginning at 09:14:00 and 09:14:08 | Both requests returned HTTP 200. Portal audit records count 240 student academic rows and 65 faculty contact rows. Response bodies total 60,400 bytes. These are row counts; the number of distinct people is unknown. The later research archive request R83 returned 403. |

## Other alerts

At 08:22, the firewall denied probes from `198.51.100.61` to ports 22, 23 and 445. The same source then attempted SQL injection, cross-site scripting and directory traversal. Web records R02–R04 each returned 403. The firewall allowed the SQL injection request through to the application firewall, which blocked it. No session or request ID connects this source to S81.

At 08:45, the firewall blocked a request from `10.20.1.18` to `203.0.113.88` for `/update.exe`. This involved a different workstation from ws15. The available evidence establishes an attempted download only.

## Threat intelligence check

On 21 November 2026 at 10:05:28 UTC, a retrospective check of the OpenPhish Community Feed found **0 exact hostname matches among 300 URL entries** for `sso-review.example`. The check parsed all 300 nonempty lines as URLs, extracted the host, converted it to lowercase and compared it with the domain. It did not contact any listed site. The reviewed file was 13,534 bytes and its SHA-256 was `c190f2d420693d292b634d34d513aedab3fdcc3090cef273c5347f8a32ad157e`. The version link below identifies the exact input so another reviewer can repeat the comparison. [OpenPhish feed description](https://openphish.com/phishing_feeds.html) · [Exact feed revision](https://github.com/openphish/public_feed/blob/d94c059321fea126f29d2ea6bb14de1cce952990/feed.txt)

The feed has limited coverage and the snapshot postdates the fictional 6 November incident. A real-world reputation verdict is inapplicable to these indicators. The `.example` suffix is reserved for examples, and IANA designates the external IPv4 ranges used here as TEST-NET documentation networks. The case finding rests on the email, endpoint, authentication and export records. The mailbox-expiry link and subsequent password-field submission support MITRE's **T1598.003** spearphishing link for information; the email record does not include a message body proving a password request. The later credential submission makes **T1056.003** web portal capture plausible. Neither a live phishing infrastructure nor a specific actor is identified. [IANA special-use domains](https://www.iana.org/assignments/special-use-domain-names/special-use-domain-names.xhtml) · [IANA IPv4 special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml) · [MITRE T1598.003](https://attack.mitre.org/techniques/T1598/003/) · [MITRE T1056.003](https://attack.mitre.org/techniques/T1056/003/)

## Behavioral comparison with a reported university phishing case

In a 2018 indictment announcement, the U.S. Department of Justice described an alleged university-focused campaign in which email links and imitated university sign-in pages were used to collect credentials. M102 and the recorded password-field submission show a comparable pattern. This similarity supports the phishing interpretation, but the fictional evidence identifies no actor and establishes no connection to that campaign. The DOJ account describes allegations, not a finding about CyberTech University. [U.S. Department of Justice case description (2018)](https://www.justice.gov/usao-sdny/pr/nine-iranians-charged-conducting-massive-cyber-theft-campaign-behalf-islamic)

The [offline DNS exercise](DNS-exercise/README.md) demonstrates the hostname match on two constructed packets. The [TTP analysis](TTP-analysis.md) and [root cause and scope](Root-cause-and-scope.md) trace how the records support the case findings.

