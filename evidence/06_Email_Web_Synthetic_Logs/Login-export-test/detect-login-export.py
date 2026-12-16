"""Offline, defensive correlation of portal authentication and export audit records."""
from __future__ import annotations

import csv
import ipaddress
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path


CAMPUS = ipaddress.ip_network("10.20.0.0/16")
TRUSTED_PORTAL_AUDIT_HOST = "portal10"
WINDOW_SECONDS = 300
CLOCK_TOLERANCE_SECONDS = 2
# The original single-day fictional case and its legacy controls supply only
# HH:MM:SS. Their documented case date is explicit; multi-day inputs must
# supply full ISO-8601 UTC timestamps on each row.
LEGACY_CASE_DATE = date(2026, 11, 6)
SENSITIVE_DATASETS = {
    "student academic records": "/exports/student-grades.csv",
    "faculty contact directory": "/exports/faculty-contacts.csv",
}
FIELDS = [
    "dataset", "account", "session", "login_source", "authentication", "login_system_line",
    "login_web_line", "export_system_lines", "export_web_lines", "request_ids", "unique_request_count", "exported_rows",
    "response_body_bytes", "duplicate_system_lines", "duplicate_web_lines", "conflicting_requests",
    "conflicting_system_lines", "conflicting_web_lines", "login_system_lines", "login_web_lines",
    "login_conflict", "login_evidence_status", "untrusted_system_lines", "unresolved_requests", "unresolved_system_lines",
    "unresolved_web_lines", "total_status", "review_required", "result", "reason",
]


def records(path: Path) -> list[dict[str, str | int]]:
    with path.open(encoding="utf-8-sig", newline="") as file:
        return [dict(row, line=line) for line, row in enumerate(csv.DictReader(file), start=2)]


def utc_instant(value: str) -> datetime:
    if re.fullmatch(r"\d{2}:\d{2}:\d{2}", value):
        clock = datetime.strptime(value, "%H:%M:%S").time()
        return datetime.combine(LEGACY_CASE_DATE, clock, timezone.utc)
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if instant.tzinfo is None:
        # The input field is explicitly named time_utc.
        instant = instant.replace(tzinfo=timezone.utc)
    return instant.astimezone(timezone.utc)


def seconds(value: str) -> float:
    return utc_instant(value).timestamp()


def elapsed_seconds(later: dict, earlier: dict) -> float:
    return (utc_instant(later["time_utc"]) - utc_instant(earlier["time_utc"])).total_seconds()


def near_time(left: dict, right: dict) -> bool:
    return abs(elapsed_seconds(left, right)) <= CLOCK_TOLERANCE_SECONDS


def fingerprint(row: dict) -> tuple:
    """Compare recorded values without the CSV source-line identifier."""
    return tuple(sorted((key, value) for key, value in row.items() if key != "line"))


def line_list(rows: list[dict]) -> str:
    return ";".join(str(number) for number in sorted(row["line"] for row in rows))


def export_groups(systems: list[dict]) -> dict:
    """Index completion audit records without attributing them to a login."""
    grouped = {}
    for export in systems:
        if export["event"] != "export_completed":
            continue
        parsed = re.fullmatch(r"(\S+) (.+) (\d+) rows request (\S+)", export["detail"])
        if parsed:
            session, dataset, count, request_id = parsed.groups()
            grouped.setdefault(session, {}).setdefault((session, request_id), []).append((export, dataset, int(count)))
    return grouped


def sensitive_web(row: dict, session: str) -> bool:
    return (row["session"] == session and row["method"] == "GET"
            and row["request_target"] in SENSITIVE_DATASETS.values() and row["status"] == "200")


def withheld_login(label: str, session: str, audit_logins: list[dict], web_logins: list[dict],
                   audit_groups: dict, webs: list[dict], status: str, reason: str, conflicts=()) -> dict:
    """Preserve candidate source records but do not attribute quantities from an unverified login."""
    candidate_requests = dict.fromkeys(request for (_, request) in audit_groups)
    candidate_requests.update(dict.fromkeys(row["request_id"] for row in webs if sensitive_web(row, session)))
    system_refs, web_refs = [], []
    for request_id in candidate_requests:
        audits = [candidate[0] for candidate in audit_groups.get((session, request_id), [])]
        responses = [row for row in webs if row["session"] == session and row["request_id"] == request_id]
        if audits:
            system_refs.append(f"{request_id}:{line_list(audits)}")
        if responses:
            web_refs.append(f"{request_id}:{line_list(responses)}")
    untrusted = [row for row in audit_logins if row.get("host") != TRUSTED_PORTAL_AUDIT_HOST]
    untrusted += [candidate[0] for candidates in audit_groups.values() for candidate in candidates
                  if candidate[0].get("host") != TRUSTED_PORTAL_AUDIT_HOST]
    decision = {field: "" for field in FIELDS}
    decision.update(dataset=label, session=session,
                    login_system_lines=line_list(audit_logins), login_web_lines=line_list(web_logins),
                    login_conflict="; ".join(conflicts), login_evidence_status=status,
                    untrusted_system_lines=line_list(untrusted), unresolved_requests=";".join(candidate_requests),
                    unresolved_system_lines=" | ".join(system_refs), unresolved_web_lines=" | ".join(web_refs),
                    total_status="withheld", review_required="yes", result="REVIEW", reason=reason)
    return decision


def analyze(label: str, systems: list[dict], webs: list[dict]) -> list[dict]:
    decisions = []
    # One authentication group per recorded session. Keep every source line,
    # including identical copies; conflicting values are reviewed, not guessed.
    login_groups = {}
    for login in systems:
        if login["event"] != "login":
            continue
        session_match = re.search(r"\bsession (\S+)$", login["detail"])
        if session_match:
            login_groups.setdefault(session_match.group(1), []).append(login)
    exports_by_session = export_groups(systems)
    # Preserve candidate export sessions even if their authentication audit is
    # absent. A web-only indication is evidence to review, not proof of release.
    sessions = dict.fromkeys(login_groups)
    sessions.update(dict.fromkeys(exports_by_session))
    sessions.update(dict.fromkeys(r["session"] for r in webs if r["session"] and sensitive_web(r, r["session"])))
    for session in sessions:
        audit_logins = login_groups.get(session, [])
        audit_groups = exports_by_session.get(session, {})
        if not any(r["outcome"] == "success" for r in audit_logins) and not audit_groups and not any(sensitive_web(r, session) for r in webs):
            continue
        # Include all records bearing the session's web login request IDs so
        # changed status, source, session or other recorded fields cannot be
        # silently ignored as if they were exact duplicates.
        login_ids = {r["request_id"] for r in webs if r["session"] == session
                     and (r["method"] == "POST" or r["request_target"] == "/login")}
        web_logins = sorted((r for r in webs if r["request_id"] in login_ids), key=lambda r:r["line"])
        audit_logins.sort(key=lambda r:r["line"])
        conflicts = []
        untrusted_logins = [r for r in audit_logins if r.get("host") != TRUSTED_PORTAL_AUDIT_HOST]
        if len({fingerprint(r) for r in audit_logins}) > 1:
            conflicts.append("system login")
        if len({fingerprint(r) for r in web_logins}) > 1:
            conflicts.append("web login")
        if conflicts or untrusted_logins:
            decisions.append(withheld_login(label, session, audit_logins, web_logins, audit_groups, webs,
                              "untrusted_login" if untrusted_logins else "conflicting_login",
                              "Untrusted authentication audit host; export attribution withheld pending review" if untrusted_logins else
                              "Conflicting authentication records; export attribution withheld pending review", conflicts))
            continue
        if not any(r["outcome"] == "success" for r in audit_logins):
            decisions.append(withheld_login(label, session, audit_logins, web_logins, audit_groups, webs,
                              "missing_successful_audit_login",
                              "No successful authentication audit for the recorded session; export attribution withheld pending review"))
            continue
        login = audit_logins[0]
        detail = login["detail"]
        source = detail.split()[0]
        external = ipaddress.ip_address(source) not in CAMPUS
        password_only = "password only" in detail.lower()
        login_requests = [row for row in web_logins if row["session"] == session and row["src_ip"] == source
                          and row["method"] == "POST" and row["request_target"] == "/login" and row["status"] == "200"
                          and near_time(row, login)]
        if not login_requests:
            decisions.append(withheld_login(label, session, audit_logins, web_logins, audit_groups, webs,
                              "mismatching_web_login" if web_logins else "missing_web_login",
                              "No matching successful web login for the recorded audit login; candidate exports retained without attribution"))
            continue

        hits = []
        duplicate_system, duplicate_web = [], []
        conflicting_requests, conflicting_system, conflicting_web = [], [], []
        unresolved_requests, unresolved_system, unresolved_web = [], [], []
        untrusted_exports = []
        for (export_session, request_id), candidates in audit_groups.items():
            audit_rows = [candidate[0] for candidate in candidates]
            web_rows = [row for row in webs if row["session"] == export_session and row["request_id"] == request_id]
            qualifying = []
            eligible = []
            for export, dataset, count in candidates:
                elapsed = elapsed_seconds(export, login)
                if export["outcome"] != "success" or export["account"] != login["account"] or dataset not in SENSITIVE_DATASETS or not 0 <= elapsed <= WINDOW_SECONDS:
                    continue
                qualifying.append(export)
                responses = [row for row in web_rows if row["src_ip"] == source and row["method"] == "GET"
                             and row["request_target"] == SENSITIVE_DATASETS[dataset] and row["status"] == "200"
                             and near_time(row, export)]
                if responses:
                    eligible.append((export, responses[0], count))
            if not qualifying:
                continue
            # A matching HTTP response is not evidence that a workstation
            # audit row is an authoritative portal export-completion record.
            wrong_host = [r for r in audit_rows if r.get("host") != TRUSTED_PORTAL_AUDIT_HOST]
            if wrong_host:
                untrusted_exports.extend(wrong_host)
                conflicting_requests.append(request_id)
                conflicting_system.append(f"{request_id}:{line_list(audit_rows)}")
                conflicting_web.append(f"{request_id}:{line_list(web_rows)}")
                continue
            # Conflicting copies cannot establish a reliable quantity. Keep all
            # supporting line numbers and withhold that request from the totals.
            if len({fingerprint(r) for r in audit_rows}) != 1 or len({fingerprint(r) for r in web_rows}) > 1:
                conflicting_requests.append(request_id)
                conflicting_system.append(f"{request_id}:{line_list(audit_rows)}")
                conflicting_web.append(f"{request_id}:{line_list(web_rows)}")
                continue
            # A qualifying audit record without a corroborating web response
            # is unresolved evidence, not a zero-row export or a clean result.
            if not eligible:
                unresolved_requests.append(request_id)
                unresolved_system.append(f"{request_id}:{line_list(audit_rows)}")
                if web_rows:
                    unresolved_web.append(f"{request_id}:{line_list(web_rows)}")
                continue
            if len(audit_rows) > 1:
                duplicate_system.append(f"{request_id}:{line_list(audit_rows)}")
            if len(web_rows) > 1:
                duplicate_web.append(f"{request_id}:{line_list(web_rows)}")
            hits.append(eligible[0])

        # Symmetric completeness check: an otherwise qualifying response with
        # no export audit record cannot independently establish a row count.
        orphan_ids = dict.fromkeys(row["request_id"] for row in webs if sensitive_web(row, session)
                        and row["src_ip"] == source and 0 <= elapsed_seconds(row, login) <= WINDOW_SECONDS
                        and (session, row["request_id"]) not in audit_groups)
        for request_id in orphan_ids:
            unresolved_requests.append(request_id)
            web_rows = [row for row in webs if row["session"] == session and row["request_id"] == request_id]
            unresolved_web.append(f"{request_id}:{line_list(web_rows)}")
        review = bool(conflicting_requests or unresolved_requests)
        if not hits and not review:
            continue

        alert = bool(hits) and external and password_only
        reason = ("External password-only successful authentication followed by corroborated sensitive exports" if alert else
                  "Successful export observed; login does not meet both external-source and password-only conditions" if hits else
                  "No unambiguous corroborated sensitive export")
        if conflicting_requests:
            reason += "; conflicting copies require review and are excluded from totals"
        if untrusted_exports:
            reason += "; untrusted export audit host, affected requests withheld"
        if unresolved_requests:
            reason += "; qualifying records lack a corresponding audit or web response; unresolved requests excluded, corroborated total is incomplete"
        decisions.append({
            "dataset": label, "account": login["account"], "session": session, "login_source": source,
            "authentication": "password only" if password_only else "MFA authenticated" if "MFA authenticated" in detail else "other",
            "login_system_line": login["line"], "login_web_line": login_requests[0]["line"],
            "login_system_lines": line_list(audit_logins), "login_web_lines": line_list(web_logins), "login_conflict": "", "login_evidence_status": "corroborated",
            "export_system_lines": ";".join(str(item[0]["line"]) for item in hits),
            "export_web_lines": ";".join(str(item[1]["line"]) for item in hits),
            "request_ids": ";".join(item[1]["request_id"] for item in hits),
            "unique_request_count": len(hits) if hits else "",
            "exported_rows": sum(item[2] for item in hits) if hits else "",
            "response_body_bytes": sum(int(item[1]["response_body_bytes"]) for item in hits) if hits else "",
            "duplicate_system_lines": " | ".join(duplicate_system),
            "duplicate_web_lines": " | ".join(duplicate_web),
            "conflicting_requests": ";".join(conflicting_requests),
            "conflicting_system_lines": " | ".join(conflicting_system),
            "conflicting_web_lines": " | ".join(conflicting_web),
            "untrusted_system_lines": line_list(untrusted_exports),
            "unresolved_requests": ";".join(unresolved_requests),
            "unresolved_system_lines": " | ".join(unresolved_system),
            "unresolved_web_lines": " | ".join(unresolved_web),
            "total_status": "partial" if review and hits else "withheld" if review else "corroborated",
            "review_required": "yes" if review else "no",
            "result": "ALERT" if alert else "REVIEW" if review else "NO ALERT",
            "reason": reason,
        })
    return decisions


def main() -> None:
    here = Path(__file__).resolve().parent
    source = here.parent
    # Optional first argument lets the same script use a separate source directory
    # during local verification while the delivered copy defaults to its parent.
    if len(sys.argv) == 2:
        source = Path(sys.argv[1])
    case = analyze("Original fictional case", records(source / "system.csv"), records(source / "web.csv"))
    control = analyze("Constructed legitimate control", records(here / "legitimate-system.csv"), records(here / "legitimate-web.csv"))
    writer = csv.DictWriter(sys.stdout, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(case + control)


if __name__ == "__main__":
    main()
