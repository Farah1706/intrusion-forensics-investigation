"""Replay four independently labelled synthetic controls using the detector."""
import csv
import importlib.util
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('detector', here / 'detect-login-export.py')
detector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(detector)

cases = [
    ('external-mfa', 'External + MFA', 'NO ALERT'),
    ('campus-password', 'Campus + password only', 'NO ALERT'),
    ('boundary-300', 'Five-minute boundary', 'ALERT'),
    ('boundary-301', 'Beyond five minutes', 'NO ALERT'),
]
fields = ['scenario', 'session', 'source', 'authentication', 'elapsed_seconds', 'export_rows', 'http_status', 'expected', 'observed', 'detector_decisions', 'matched_expectation', 'login_utc', 'export_utc']
writer = csv.DictWriter(sys.stdout, fieldnames=fields, lineterminator='\n')
writer.writeheader()
for stem, label, expected in cases:
    systems = detector.records(here / f'{stem}-system.csv')
    webs = detector.records(here / f'{stem}-web.csv')
    assert len(systems) == len(webs) == 2
    login, export = systems
    login_web, export_web = webs
    elapsed = int(detector.elapsed_seconds(export, login))
    assert export['outcome'] == 'success' and export_web['status'] == '200'
    assert detector.near_time(login, login_web) and detector.near_time(export, export_web)
    assert login_web['session'] == export_web['session']
    decisions = detector.analyze(label, systems, webs)
    assert len(decisions) <= 1
    observed = decisions[0]['result'] if decisions else 'NO ALERT'
    writer.writerow(dict(scenario=label, session=login_web['session'], source=login_web['src_ip'],
                         authentication='MFA' if 'MFA authenticated' in login['detail'] else 'password only',
                         elapsed_seconds=elapsed, export_rows=12, http_status=export_web['status'],
                         expected=expected, observed=observed, detector_decisions=len(decisions),
                         matched_expectation='yes' if expected == observed else 'no', login_utc=detector.utc_instant(login['time_utc']).isoformat(),
                         export_utc=detector.utc_instant(export['time_utc']).isoformat()))
    assert observed == expected

# Reuse the successful boundary control, changing only timestamps in copies.
# A full UTC date is present in every multi-day test record.
base_systems=detector.records(here/'boundary-300-system.csv')
base_webs=detector.records(here/'boundary-300-web.csv')
daytime=datetime(2026,11,6,12,0,0,tzinfo=timezone.utc)
midnight=datetime(2026,11,6,23,59,0,tzinfo=timezone.utc)
def iso(t): return t.isoformat().replace('+00:00','Z')
for label,start,elapsed,expected in [
    ('Daytime two minutes',daytime,120,'ALERT'),
    ('Cross-midnight two minutes',midnight,120,'ALERT'),
    ('Cross-midnight five-minute boundary',midnight,300,'ALERT'),
    ('Cross-midnight beyond five minutes',midnight,301,'NO ALERT'),
    ('Next-day same clock time plus two minutes',daytime,86520,'NO ALERT'),
]:
    end=start+timedelta(seconds=elapsed)
    sy=[dict(base_systems[0],time_utc=iso(start)),dict(base_systems[1],time_utc=iso(end))]
    we=[dict(base_webs[0],time_utc=iso(start-timedelta(seconds=1))),dict(base_webs[1],time_utc=iso(end-timedelta(seconds=1)))]
    assert detector.elapsed_seconds(sy[1],sy[0])==elapsed
    ds=detector.analyze(label,sy,we)
    observed=ds[0]['result'] if ds else 'NO ALERT'
    matches=observed==expected and len(ds)==int(expected=='ALERT')
    if ds:
        matches=matches and ds[0]['exported_rows']==12 and ds[0]['response_body_bytes']==2400 and ds[0]['review_required']=='no'
    writer.writerow(dict(scenario=label,session=we[0]['session'],source=we[0]['src_ip'],authentication='password only',elapsed_seconds=elapsed,
                         export_rows=12,http_status=we[1]['status'],expected=expected,observed=observed,detector_decisions=len(ds),
                         matched_expectation='yes' if matches else 'no',login_utc=iso(start),export_utc=iso(end)))
    assert matches,(label,ds)
