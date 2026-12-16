# Part 4 — Root cause and extent of compromise

**Finding.** Credential phishing most likely supplied the password used to access CyberTech University's registrar portal. The confirmed authentication weakness was the REG-LEGACY exemption: the portal explicitly accepted a password alone for registrar07. Once authenticated, the client could use the account's existing export permissions to obtain student academic records and faculty contact information. The evidence identifies the policy that applied. Its owner, approval history and business justification remain unknown.

### Reconstruction on 6 November 2026

| Time (UTC) | Evidence | Significance |
|---|---|---|
| 09:00:00 | Email M102 delivered an external verification link under the subject “Mailbox access expires today.” | Establishes the lure and recipient. Delivery alone would leave user interaction unresolved. |
| 09:03:10–09:03:14 | The ws15 endpoint resolved the link's hostname. Network and firewall logs record an allowed HTTPS connection from 10.20.1.15 to 203.0.113.42. The browser then recorded a password-field submission from M102. | Connects the email to the recorded form-submission event on the registrar workstation. |
| 09:12:00–09:12:21 | R79 failed from 198.51.100.77. R80 succeeded from the same address. The portal audit names registrar07, REG-LEGACY, password-only authentication and session S81. | The successful login occurred 9 minutes 7 seconds after submission. This supports credential misuse. The two external addresses served different observed roles; their ownership is unknown. |
| 09:14:00–09:14:09 | R81 and R82 returned HTTP 200 to that same source under S81. Audit events paired with the request IDs record 240 student academic rows and 65 faculty contact rows. | Establishes what the portal released to the external session. The 48,000-byte and 12,400-byte response bodies total 60,400 bytes. |
| 09:15:00–09:15:01 | R83 requested the research archive under S81. The portal returned HTTP 403 and logged that the role lacked research access. | Establishes an enforced permission boundary for this request. Research archive disclosure is unsubstantiated. |

Web timestamps record request starts, and portal audit timestamps record event completions. This accounts for the one-second differences across matching records. [Log conventions](<./README.txt>) · [Email](<./email.csv>) · [System events](<./system.csv>) · [Web requests](<./web.csv>) · [Network flows](<./network.csv>) · [Firewall](<./firewall.csv>)

### Why the compromise succeeded

Three links explain the outcome. Workstation ws15 recorded a password-field submission to the URL in M102. The portal's MFA exemption allowed anyone holding the correct password to establish the observed session without an independent factor. The account's export rights then determined which records that session could retrieve. Requiring an independent factor would have made the password alone insufficient for this login. Whether the registrar legitimately needed each export permission is a separate access-review question.

### Competing explanations

| Possible explanation | Evidence and judgment |
|---|---|
| Successful exploitation of a web vulnerability | At 08:22–08:23, 198.51.100.61 scanned ports and attempted SQL injection, cross-site scripting and directory traversal. The firewall denied the port probes, and R02–R04 each received HTTP 403. The source differs from the S81 client. These selected records support attempted exploitation only. |
| Malware on the registrar workstation | At 08:45 the firewall blocked an executable download by 10.20.1.18. The registrar workstation was 10.20.1.15. The records provide neither execution evidence nor a connection from the blocked download to S81. |
| Legitimate remote work or intentional insider use | A valid login and authorized exports could individually reflect ordinary registrar activity. The earlier recorded password-field submission makes external misuse more plausible. An account-holder interview and managed-device sign-in history would help establish who operated S81. |
| Password guessing or credentials obtained earlier | One failed login precedes the success. That sequence cannot establish a guessing campaign or distinguish which password the external operator obtained. The documented submission shortly before login gives phishing the strongest direct supporting evidence. |

### Scope and confidence

The portal released **305 rows** to external session S81. Unauthorized use is the most likely explanation. The available records do not identify the operator or establish how many distinct people were affected. They provide no evidence of altered grades, service interruption, research-file disclosure or endpoint code execution. The logs are selected records, so 305 describes the observed exports and cannot serve as a ceiling for the entire incident.

Confidence is high in the policy decision and data release because the portal audit identifies the account, session, policy, request IDs and export counts, and the web records independently corroborate the requests and responses. Phishing followed by credential reuse is the most likely causal explanation. Verifying the operator and determining whether further sessions or exports occurred would require broader identity-provider and portal audit history.

### Consequences for the fictional university

Student grades could reveal academic performance. Faculty contacts could make targeted impersonation easier. The records do not show subsequent misuse of either export. The denied research-archive request raises an intellectual-property concern, but there is no successful research download in the supplied records. Loss of student or faculty trust is a plausible consequence of disclosing university records. These logs contain no complaints, public reporting or other measurement of reputational damage. The [privacy and mitigation plan, Table 11](../../Final_Investigation_Report.docx) assigns the registrar and privacy lead responsibility for verifying the fields and people affected and determining appropriate communications.
