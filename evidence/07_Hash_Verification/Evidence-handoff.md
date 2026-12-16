# Evidence handoff and document provenance

## Review package

The submitted ZIP's top-level directory is `Intrusion Final Project/`, containing `Final_Investigation_Report.docx` and `CyberTech_University_Forensic_Evidence/`. The current `Review-evidence-SHA256.csv` in this directory lists actual packaged files relative to `Intrusion Final Project/` and excludes the manifest itself.

## Separately held original disk images

The four files in `External-disk-images.csv` are outside the compact archive. Evidence identifiers refer to the custodian's original `CSC404_Final_Project` holding directory. The initial exercise used the original before and after VDI copies. The follow-up used independent before and after gzip archives of the Windows VDI. All four files were located and read locally, and a fresh full SHA-256 check matched their recorded digests. The gzip digests identify the stored compressed files; the acquisition records also contain source/decompressed VDI digests. Preserve these files as acquired and inspect independent copies.

Controlled handoff: the examiner should request the specific evidence identifiers from the project evidence custodian. The custodian verifies recipient authorization and uses an instructor-approved institutional file-transfer destination or encrypted physical storage device. The examiner verifies byte length and SHA-256 against `External-disk-images.csv` and acknowledges receipt. The custodian records the authorized recipient, file identifiers, verification results, and handoff details. Local retrieval and integrity were tested. External recipient access and receipt have not yet been tested and depend on the instructor-approved transfer method. No public sharing link has been created.

## Historical records and reviewer copies

`Exported_artifacts_SHA256.csv` is the preserved historical acquisition manifest. Its entries retain their acquisition-era relative paths and digests. Twenty-eight of its twenty-nine records are present in this package and match the original digests. Its separately held historical screenshot is `09_Evidence_Screenshots/Windows-benign-simulation.png` (190609 bytes, SHA-256 `05FE3EAB1CAE9FA3BF012841F81B941297F5FA0CB90D870C949EDAE58573242C`). The original screenshot was located and its digest verified. The current report presents the relevant evidence in Figure 12. Historical source references to excluded standalone screenshots designate the original evidence collection. The recommendations and verification guide are included in the Word report.

The four redacted reviewer copies retain their relative filenames for traceability. `Redaction-integrity.csv` records the separately held original evidence identifiers, original and derivative byte lengths, and their SHA-256 digests. Restricted originals are available through the custodian's authorized handoff procedure.


Figure 2 has a separately held local QA original, identified in the redaction ledger as LOCAL-QA/Figure2/privacy-figure2-original.png. The original remains in the local QA holding area outside this submission, with the digest and size recorded. The submitted derivative is the embedded PNG at the named DOCX member; no unredacted prompt is included in the archive. The retained image pixels matched the corresponding original crop and the settings were compared with 01_Lab_Configuration/VirtualBox-network.txt by an automated review. An independent human sign-off is not claimed. Any original retrieval follows the custodian authorization procedure above.


Fresh reviewer-copy check: 2026-11-29 UTC; reviewer role/case Automated evidence-integrity check, case CSC404-RV-02. Original and derivative sizes and hashes were checked again for all five ledger entries; the four text copies also matched their originals after only the documented collector-profile substitution and review header, and Figure 2 retained the exact original crop. The reviewer DOCX core creator and lastModifiedBy values were cleared to avoid revealing additional personal metadata; the visible cover and all image bytes were preserved. The final report digest is in the current review manifest. This is an automated check, not an independent human approval.


Figure 8 uses two existing, undated page-view screenshots. Their originals are held separately in the local QA evidence holding area, identified as LOCAL-QA/Figure8/privacy-figure8-curl-original.png and LOCAL-QA/Figure8/privacy-figure8-edge-original.png. The submitted embedded images have opaque pixel masks of fictional names, IDs and departments, not reversible Word overlays. All retained pixels match the originals; both original and derivative SHA-256 hashes, byte lengths, coordinates and reviewer role/case/date are recorded in Redaction-integrity.csv. The historical curl exchange is corroborated by setup-check.pcapng frames 6 and 8; the later Edge visit by Apache-access.log line 5. The screenshots themselves do not carry timestamps. Request controlled access to unmasked originals only if the custodian authorizes it.
