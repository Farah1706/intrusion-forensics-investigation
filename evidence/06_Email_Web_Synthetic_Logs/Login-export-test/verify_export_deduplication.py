"""Offline regression tests on separately labelled constructed comparison records."""
import csv
import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('detector', here / 'detect-login-export.py')
detector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(detector)

# Expected results are independent of the detector output. All comparison files
# are constructed tests, never changes to the original case or timeline.
cases = [
    ('Original case', here.parent / 'system.csv', here.parent / 'web.csv', 'ALERT', 2, 305, 60400, 'no', '', '', ''),
    ('Repeated R81 audit', here / 'duplicate-export-system.csv', here.parent / 'web.csv', 'ALERT', 2, 305, 60400, 'no', 'R81:11;14', '', ''),
    ('Conflicting R81 audit', here / 'conflicting-export-system.csv', here.parent / 'web.csv', 'ALERT', 1, 65, 12400, 'yes', '', '', 'R81'),
    ('Repeated R81 response', here.parent / 'system.csv', here / 'duplicate-response-web.csv', 'ALERT', 2, 305, 60400, 'no', '', 'R81:8;11', ''),
    ('Constructed authorized remote work', here / 'remote-legitimate-system.csv', here / 'remote-legitimate-web.csv', 'ALERT', 1, 12, 2400, 'no', '', '', ''),
]
fields = ['scenario', 'system_input', 'web_input', 'session', 'expected_alert_count', 'observed_alert_count',
          'expected_result', 'observed_result', 'expected_requests', 'observed_requests', 'expected_rows',
          'observed_rows', 'expected_bytes', 'observed_bytes', 'expected_review', 'observed_review', 'request_ids',
          'duplicate_system_lines', 'duplicate_web_lines', 'conflicting_requests', 'conflicting_system_lines',
          'conflicting_web_lines', 'login_system_lines', 'login_web_lines', 'login_conflict', 'login_evidence_status', 'untrusted_system_lines',
          'expected_unresolved', 'unresolved_requests', 'unresolved_system_lines', 'unresolved_web_lines',
          'expected_total_status', 'observed_total_status', 'matched_expectation']
writer = csv.DictWriter(sys.stdout, fieldnames=fields, lineterminator='\n')
writer.writeheader()
for label, system_path, web_path, expected, count, rows, byte_count, review, dup_s, dup_w, conflicts in cases:
    decisions = detector.analyze(label, detector.records(system_path), detector.records(web_path))
    assert len(decisions) == 1, (label, decisions)
    d = decisions[0]
    alerts = sum(r['result'] == 'ALERT' for r in decisions)
    expected_status = 'partial' if review == 'yes' else 'corroborated'
    matches = (alerts == 1 and d['result'] == expected and d['unique_request_count'] == count
               and d['exported_rows'] == rows and d['response_body_bytes'] == byte_count
               and d['review_required'] == review and d['duplicate_system_lines'] == dup_s
               and d['duplicate_web_lines'] == dup_w and d['conflicting_requests'] == conflicts
               and d['total_status'] == expected_status and d['login_evidence_status'] == 'corroborated')
    if conflicts:
        matches = matches and d['conflicting_system_lines'] == 'R81:11;14' and d['conflicting_web_lines'] == 'R81:8'
    writer.writerow(dict(scenario=label, system_input=system_path.name, web_input=web_path.name,
                         session=d['session'], expected_alert_count=1, observed_alert_count=alerts,
                         expected_result=expected, observed_result=d['result'], expected_requests=count,
                         observed_requests=d['unique_request_count'], expected_rows=rows, observed_rows=d['exported_rows'],
                         expected_bytes=byte_count, observed_bytes=d['response_body_bytes'], expected_review=review,
                         observed_review=d['review_required'], request_ids=d['request_ids'], duplicate_system_lines=d['duplicate_system_lines'],
                         duplicate_web_lines=d['duplicate_web_lines'], conflicting_requests=d['conflicting_requests'],
                         conflicting_system_lines=d['conflicting_system_lines'], conflicting_web_lines=d['conflicting_web_lines'],
                         login_system_lines=d['login_system_lines'], login_web_lines=d['login_web_lines'], login_conflict=d['login_conflict'], login_evidence_status=d['login_evidence_status'], untrusted_system_lines=d['untrusted_system_lines'],
                         expected_total_status=expected_status, observed_total_status=d['total_status'], matched_expectation='yes' if matches else 'no'))
    assert matches, (label, d)

# Additional in-memory copies of the original authentication records. They
# retain their synthetic appended CSV line numbers and never change raw logs.
systems = detector.records(here.parent/'system.csv')
webs = detector.records(here.parent/'web.csv')
audit = next(r for r in systems if r['line']==10)
web_login = next(r for r in webs if r['line']==7)
assert audit['detail'].endswith('session S81') and web_login['request_id']=='R80'
audit_dup = dict(audit, line=max(r['line'] for r in systems)+1)
web_dup = dict(web_login, line=max(r['line'] for r in webs)+1)
audit_conflict = dict(audit_dup, detail=audit_dup['detail'].replace('password only','MFA authenticated'))
web_conflict = dict(web_dup, status='401')
login_cases = [
    ('Repeated successful system login', systems+[audit_dup], webs, 'ALERT', '10;14','7',''),
    ('Repeated R80 web login', systems, webs+[web_dup], 'ALERT','10','7;11',''),
    ('Both login records repeated', systems+[audit_dup], webs+[web_dup], 'ALERT','10;14','7;11',''),
    ('Conflicting system login', systems+[audit_conflict], webs, 'REVIEW','10;14','7','system login'),
    ('Conflicting R80 web login', systems, webs+[web_conflict], 'REVIEW','10','7;11','web login'),
]
for label, sy, we, expected, system_lines, web_lines, conflict in login_cases:
    ds=detector.analyze(label,sy,we)
    assert len(ds)==1, (label,ds)
    d=ds[0]; alerts=sum(r['result']=='ALERT' for r in ds)
    count, rows, byte_count=(2,305,60400) if expected=='ALERT' else ('','','')
    n_alerts=int(expected=='ALERT'); review='yes' if conflict else 'no'
    expected_status='corroborated' if n_alerts else 'withheld'
    matches=(d['session']=='S81' and alerts==n_alerts and d['result']==expected and d['unique_request_count']==count
             and d['exported_rows']==rows and d['response_body_bytes']==byte_count and d['review_required']==review
             and d['login_system_lines']==system_lines and d['login_web_lines']==web_lines and d['login_conflict']==conflict
             and d['request_ids']==('R81;R82' if n_alerts else '') and d['total_status']==expected_status)
    if conflict:
        matches=matches and d['unresolved_requests']=='R81;R82' and d['unresolved_system_lines']=='R81:11 | R82:12' and d['unresolved_web_lines']=='R81:8 | R82:9'
    writer.writerow(dict(scenario=label, system_input='system.csv + constructed copy' if len(sy)>len(systems) else 'system.csv',
                         web_input='web.csv + constructed copy' if len(we)>len(webs) else 'web.csv',session=d['session'],
                         expected_alert_count=n_alerts,observed_alert_count=alerts,expected_result=expected,observed_result=d['result'],
                         expected_requests=count,observed_requests=d['unique_request_count'],expected_rows=rows,observed_rows=d['exported_rows'],
                         expected_bytes=byte_count,observed_bytes=d['response_body_bytes'],expected_review=review,observed_review=d['review_required'],
                         request_ids=d['request_ids'],login_system_lines=d['login_system_lines'],login_web_lines=d['login_web_lines'],
                         login_conflict=d['login_conflict'],login_evidence_status=d['login_evidence_status'],untrusted_system_lines=d['untrusted_system_lines'],
                         unresolved_requests=d['unresolved_requests'],unresolved_system_lines=d['unresolved_system_lines'],unresolved_web_lines=d['unresolved_web_lines'],
                         expected_total_status=expected_status,observed_total_status=d['total_status'],matched_expectation='yes' if matches else 'no'))
    assert matches,(label,d)

# Host-provenance controls: modify only copies of the audit host label and
# retain the original CSV line identifiers for comparison. No source files change.
source_cases = [
    ('Both exports from untrusted host', {11,12}, 'REVIEW', '','','','11;12','R81;R82'),
    ('Login from untrusted host', {10}, 'REVIEW', '','','','10',''),
    ('Login and exports from untrusted host', {10,11,12}, 'REVIEW', '','','','10;11;12',''),
    ('One export from untrusted host', {11}, 'ALERT', 1,65,12400,'11','R81'),
]
for label, lines, expected, count, rows, byte_count, untrusted, conflicted in source_cases:
    copied=[dict(r,host='ws15') if r['line'] in lines else dict(r) for r in systems]
    ds=detector.analyze(label,copied,webs)
    assert len(ds)==1,(label,ds)
    d=ds[0]; alerts=sum(r['result']=='ALERT' for r in ds); n_alerts=int(expected=='ALERT')
    expected_status='partial' if n_alerts else 'withheld'
    matches=(d['session']=='S81' and alerts==n_alerts and d['result']==expected
             and d['unique_request_count']==count and d['exported_rows']==rows and d['response_body_bytes']==byte_count
             and d['review_required']=='yes' and d['untrusted_system_lines']==untrusted and d['conflicting_requests']==conflicted
             and d['total_status']==expected_status)
    writer.writerow(dict(scenario=label, system_input='system.csv (constructed host-label comparison)',web_input='web.csv',session=d['session'],
                         expected_alert_count=n_alerts,observed_alert_count=alerts,expected_result=expected,observed_result=d['result'],
                         expected_requests=count,observed_requests=d['unique_request_count'],expected_rows=rows,observed_rows=d['exported_rows'],
                         expected_bytes=byte_count,observed_bytes=d['response_body_bytes'],expected_review='yes',observed_review=d['review_required'],
                         request_ids=d['request_ids'],conflicting_requests=d['conflicting_requests'],conflicting_system_lines=d['conflicting_system_lines'],
                         conflicting_web_lines=d['conflicting_web_lines'],login_system_lines=d['login_system_lines'],login_web_lines=d['login_web_lines'],
                         login_conflict=d['login_conflict'],login_evidence_status=d['login_evidence_status'],untrusted_system_lines=d['untrusted_system_lines'],
                         unresolved_requests=d['unresolved_requests'],unresolved_system_lines=d['unresolved_system_lines'],unresolved_web_lines=d['unresolved_web_lines'],
                         expected_total_status=expected_status,observed_total_status=d['total_status'],matched_expectation='yes' if matches else 'no'))
    assert matches,(label,d)

# Deliberately incomplete or mismatching web evidence, on separate in-memory
# copies. Original line numbers are retained even when a row is removed.
missing_cases = [
    ('Missing R81 response', [r for r in webs if r['request_id']!='R81'], 'ALERT', 1,65,12400,'R81','R81:11','','partial'),
    ('Both export responses missing', [r for r in webs if r['request_id'] not in {'R81','R82'}], 'REVIEW', '','','','R81;R82','R81:11 | R82:12','','withheld'),
    ('R81 response does not corroborate audit', [dict(r,status='403') if r['request_id']=='R81' else r for r in webs], 'ALERT', 1,65,12400,'R81','R81:11','R81:8','partial'),
]
for label, we, expected, count, rows, byte_count, unresolved, audit_lines, web_lines, status in missing_cases:
    ds=detector.analyze(label,systems,we)
    assert len(ds)==1,(label,ds)
    d=ds[0]; alerts=sum(r['result']=='ALERT' for r in ds); n_alerts=int(expected=='ALERT')
    matches=(d['session']=='S81' and alerts==n_alerts and d['result']==expected and d['unique_request_count']==count
             and d['exported_rows']==rows and d['response_body_bytes']==byte_count and d['review_required']=='yes'
             and d['unresolved_requests']==unresolved and d['unresolved_system_lines']==audit_lines
             and d['unresolved_web_lines']==web_lines and d['total_status']==status)
    writer.writerow(dict(scenario=label,system_input='system.csv',web_input='web.csv (constructed incomplete comparison)',session=d['session'],
                         expected_alert_count=n_alerts,observed_alert_count=alerts,expected_result=expected,observed_result=d['result'],
                         expected_requests=count,observed_requests=d['unique_request_count'],expected_rows=rows,observed_rows=d['exported_rows'],
                         expected_bytes=byte_count,observed_bytes=d['response_body_bytes'],expected_review='yes',observed_review=d['review_required'],
                         request_ids=d['request_ids'],login_system_lines=d['login_system_lines'],login_web_lines=d['login_web_lines'],login_evidence_status=d['login_evidence_status'],
                         expected_unresolved=unresolved,unresolved_requests=d['unresolved_requests'],unresolved_system_lines=d['unresolved_system_lines'],
                         unresolved_web_lines=d['unresolved_web_lines'],expected_total_status=status,observed_total_status=d['total_status'],
                         matched_expectation='yes' if matches else 'no'))
    assert matches,(label,d)

# Missing or mismatching authentication corroboration must keep the original
# session and all surviving candidate export sources. None of their quantities
# is attributed through that login, even when R81 and R82 each survive.
missing_login_cases = [
    ('Missing R80 web login', systems, [r for r in webs if r['request_id']!='R80'], '10', '', 'missing_web_login'),
    ('R80 status does not corroborate login', systems, [dict(r,status='401') if r['request_id']=='R80' else r for r in webs], '10', '7', 'mismatching_web_login'),
    ('R80 client does not corroborate login', systems, [dict(r,src_ip='192.0.2.19') if r['request_id']=='R80' else r for r in webs], '10', '7', 'mismatching_web_login'),
    ('R80 time does not corroborate login', systems, [dict(r,time_utc='09:12:10') if r['request_id']=='R80' else r for r in webs], '10', '7', 'mismatching_web_login'),
    ('R80 method does not corroborate login', systems, [dict(r,method='GET') if r['request_id']=='R80' else r for r in webs], '10', '7', 'mismatching_web_login'),
    ('Missing successful audit login', [r for r in systems if r['line']!=10], webs, '', '7', 'missing_successful_audit_login'),
]
for label, sy, we, system_lines, web_lines, login_status in missing_login_cases:
    ds=detector.analyze(label,sy,we)
    assert len(ds)==1,(label,ds)
    d=ds[0]; alerts=sum(r['result']=='ALERT' for r in ds)
    matches=(d['session']=='S81' and alerts==0 and d['result']=='REVIEW' and d['review_required']=='yes'
             and d['login_system_lines']==system_lines and d['login_web_lines']==web_lines and d['login_evidence_status']==login_status
             and d['unresolved_requests']=='R81;R82' and d['unresolved_system_lines']=='R81:11 | R82:12'
             and d['unresolved_web_lines']=='R81:8 | R82:9' and d['total_status']=='withheld'
             and d['unique_request_count']==d['exported_rows']==d['response_body_bytes']==''
             and d['account']==d['login_source']==d['authentication']==d['request_ids']==d['export_system_lines']==d['export_web_lines']=='')
    writer.writerow(dict(scenario=label,system_input='system.csv (constructed comparison)' if sy is not systems else 'system.csv',
                         web_input='web.csv (constructed comparison)' if we is not webs else 'web.csv',session=d['session'],
                         expected_alert_count=0,observed_alert_count=alerts,expected_result='REVIEW',observed_result=d['result'],
                         observed_requests=d['unique_request_count'],observed_rows=d['exported_rows'],observed_bytes=d['response_body_bytes'],
                         expected_review='yes',observed_review=d['review_required'],request_ids=d['request_ids'],
                         login_system_lines=d['login_system_lines'],login_web_lines=d['login_web_lines'],login_evidence_status=d['login_evidence_status'],
                         expected_unresolved='R81;R82',unresolved_requests=d['unresolved_requests'],unresolved_system_lines=d['unresolved_system_lines'],
                         unresolved_web_lines=d['unresolved_web_lines'],expected_total_status='withheld',observed_total_status=d['total_status'],
                         matched_expectation='yes' if matches else 'no'))
    assert matches,(label,d)

# Symmetric missing completion audits: retain responses without claiming rows.
missing_audit_cases = [
    ('Missing R81 completion audit', {11}, 'ALERT', 1, 65, 12400, 'R81', 'R81:8', 'partial'),
    ('Both completion audits missing', {11,12}, 'REVIEW', '', '', '', 'R81;R82', 'R81:8 | R82:9', 'withheld'),
]
for label, lines, expected, count, rows, byte_count, unresolved, web_lines, total_status in missing_audit_cases:
    ds=detector.analyze(label,[r for r in systems if r['line'] not in lines],webs)
    assert len(ds)==1,(label,ds)
    d=ds[0]; alerts=sum(r['result']=='ALERT' for r in ds); n_alerts=int(expected=='ALERT')
    matches=(d['session']=='S81' and alerts==n_alerts and d['result']==expected and d['review_required']=='yes'
             and d['unique_request_count']==count and d['exported_rows']==rows and d['response_body_bytes']==byte_count
             and d['unresolved_requests']==unresolved and d['unresolved_system_lines']=='' and d['unresolved_web_lines']==web_lines
             and d['total_status']==total_status and d['login_evidence_status']=='corroborated')
    writer.writerow(dict(scenario=label,system_input='system.csv (constructed incomplete comparison)',web_input='web.csv',session=d['session'],
                         expected_alert_count=n_alerts,observed_alert_count=alerts,expected_result=expected,observed_result=d['result'],
                         expected_requests=count,observed_requests=d['unique_request_count'],expected_rows=rows,observed_rows=d['exported_rows'],
                         expected_bytes=byte_count,observed_bytes=d['response_body_bytes'],expected_review='yes',observed_review=d['review_required'],
                         request_ids=d['request_ids'],login_system_lines=d['login_system_lines'],login_web_lines=d['login_web_lines'],
                         login_evidence_status=d['login_evidence_status'],expected_unresolved=unresolved,unresolved_requests=d['unresolved_requests'],
                         unresolved_system_lines=d['unresolved_system_lines'],unresolved_web_lines=d['unresolved_web_lines'],
                         expected_total_status=total_status,observed_total_status=d['total_status'],matched_expectation='yes' if matches else 'no'))
    assert matches,(label,d)
