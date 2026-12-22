"""Bounded, read-only summaries of alert occurrences and health-query retries."""
import datetime as dt
import html
import json
import math
from pathlib import Path

LIMIT=20


def utc(value):
    return dt.datetime.fromtimestamp(value,dt.timezone.utc).isoformat() if value is not None else None


def recent_alerts(db,include_archived=False):
    rows=db.execute('SELECT m.id,m.incident_key,m.title,m.body,m.created,m.sent,m.cancelled,m.resolved,m.acknowledged,m.archived,'
        'i.occurrence,i.active,i.updated,i.opened FROM messages m LEFT JOIN incidents i '
        'ON i.key=m.incident_key '+('' if include_archived else 'WHERE m.archived IS NULL ')+
        'ORDER BY m.created DESC,m.id LIMIT ?',(LIMIT,)).fetchall()
    history=[]
    for row in rows:
        resolved=row['resolved'];state='unknown'
        if resolved is not None:state='resolved'
        elif row['occurrence']==row['id']:
            state='active' if row['active'] else 'resolved'
            if not row['active']:resolved=row['updated']
        elif row['cancelled'] is not None:
            state='resolved';resolved=row['cancelled']
        elif row['occurrence'] is not None and row['opened']>=row['created']:
            # A new occurrence can only be created after the earlier one
            # resolved. Legacy records did not retain that resolution time.
            state='resolved'
        delivery='sent' if row['sent'] is not None else ('cancelled' if row['cancelled'] is not None else 'pending')
        history.append(dict(id=row['id'],key=row['incident_key'],title=row['title'],body=row['body'],
            state=state,opened_utc=utc(row['created']),resolved_utc=utc(resolved),
            email_sent_utc=utc(row['sent']),delivery=delivery,
            acknowledged_utc=utc(row['acknowledged']),cleared_utc=utc(row['archived'])))
    return history


def retry_history(root,health=None):
    path=Path(root)/'Private'/'health-retries.json'
    try:
        records=json.loads(path.read_text(encoding='utf-8-sig')) if path.exists() else []
        if not isinstance(records,list) or not all(isinstance(r,dict) for r in records):
            raise ValueError('Invalid retry history')
        entries=[]
        for row in reversed(records[-LIMIT:]):
            elapsed=row.get('elapsed_seconds')
            if elapsed is not None:
                elapsed=float(elapsed)
                if not math.isfinite(elapsed) or elapsed<0:raise ValueError('Invalid retry duration')
            attempts=row.get('attempts',[])
            if not isinstance(attempts,list) or not all(isinstance(a,dict) for a in attempts):
                raise ValueError('Invalid retry attempts')
            for item in [row]+attempts:
                problems=item.get('problems',[])
                if not isinstance(problems,list) or not all(isinstance(p,str) for p in problems):
                    raise ValueError('Invalid retry description')
            recovered=row.get('recovered_utc')
            if row.get('recovered_after_retry'):
                state='recovered_on_retry';recovered=recovered or row.get('checked_utc')
            elif recovered:state='recovered_later'
            else:state=('fault_reported' if row.get('problems') else 'scan_paused') if row.get('query_ok') else 'query_failed'
            # For pre-update records, a currently healthy check proves later
            # recovery, but is labelled as confirmation rather than first recovery.
            if not recovered and health and health.get('query_ok') and health.get('safe_to_scan'):
                checked=health.get('checked_utc');past=row.get('checked_utc')
                if checked and past and dt.datetime.fromisoformat(checked)>dt.datetime.fromisoformat(past):
                    state='recovered_later';recovered=checked
            entries.append(dict(checked_utc=row.get('checked_utc'),
                started_utc=attempts[0].get('checked_utc') if attempts else row.get('checked_utc'),
                state=state,recovery_confirmed_utc=recovered,elapsed_seconds=elapsed,
                attempt_count=len(attempts),problems=row.get('problems',[]),
                attempts=[dict(attempt=a.get('attempt'),checked_utc=a.get('checked_utc'),query_ok=a.get('query_ok'),
                    safe_to_scan=a.get('safe_to_scan'),problems=a.get('problems',[]),
                    query_error_type=a.get('query_error_type'),query_error_stage=a.get('query_error_stage')) for a in attempts]))
        return dict(entries=entries,retained_count=len(records),error=None)
    except (OSError,ValueError,TypeError) as exc:
        return dict(entries=[],retained_count=None,error='Retry history could not be read ('+type(exc).__name__+').')


CSS='''
.history-panel{background:white;border:1px solid #dce5ed;border-radius:14px;padding:22px 24px;margin:20px 0}.history-panel>p{font-size:13px;color:#596a79;margin:0 0 16px}.history-event{border:0;border-top:1px solid #e4ebf0;border-radius:0;padding:14px 0;margin:0;background:transparent}.history-event>summary{list-style:none;display:grid;grid-template-columns:1fr auto;gap:8px;align-items:start;font-size:14px}.history-event>summary::-webkit-details-marker{display:none}.event-title{font-weight:600}.event-date{display:block;font-size:12px;color:#596a79;font-weight:400;margin-top:4px}.history-event>summary:focus-visible{outline:2px solid #2866c5;outline-offset:5px}.history-event p{font-size:13px;margin:8px 0}.history-event pre{font-size:13px;background:#f5f7fa;padding:12px;border-radius:8px}.badge{border-radius:99px;padding:3px 10px;font-size:11px;font-weight:650;white-space:nowrap;background:#eef2f6;color:#4d6071}.badge.resolved,.badge.recovered_on_retry,.badge.recovered_later{background:#e6f5ed;color:#15633f}.badge.active,.badge.query_failed,.badge.fault_reported{background:#fff1dc;color:#8a4b00}.history-older{padding:12px 0;border:0;border-top:1px solid #e4ebf0;border-radius:0;margin:0}.history-older>summary{font-size:13px;color:#285f9b}.attempts{font-size:13px;padding-left:20px}.attempts li{margin:6px 0}.event-hint{font-size:11px;color:#596a79;font-weight:400;margin-left:8px}
@media(max-width:650px){.history-panel{padding:18px}.history-event>summary{grid-template-columns:1fr}.badge{justify-self:start}}
'''


def time_tag(value):
    if not value:return 'Time not recorded'
    return '<time datetime="'+html.escape(str(value),quote=True)+'">'+html.escape(str(value))+'</time>'


def event(title,badge,state,when,body):
    return ('<details class="history-event"><summary><span class="event-title">'+html.escape(title)+
        '<span class="event-hint">Details</span><span class="event-date">'+time_tag(when)+
        '</span></span><span class="badge '+state+'">'+html.escape(badge)+'</span></summary>'+body+'</details>')


def group(title,note,rows,empty):
    text='<section class="history-panel"><h2>'+title+'</h2><p>'+note+'</p>'
    if not rows:text+='<p>'+html.escape(empty)+'</p>'
    text+=''.join(rows[:5])
    if len(rows)>5:
        text+='<details class="history-older"><summary>Show '+str(len(rows)-5)+' older entries</summary>'+''.join(rows[5:])+'</details>'
    return text+'</section>'


def render(status):
    alerts=status.get('alerts',{}).get('recent_alerts',[]);rows=[]
    for row in alerts:
        state=row['state'];label={'active':'Active','resolved':'Resolved','unknown':'Status not recorded'}.get(state,'Status not recorded')
        body='<pre>'+html.escape(row['body'])+'</pre><p>Opened: '+time_tag(row['opened_utc'])+'</p>'
        if row.get('acknowledged_utc'):body+='<p>Acknowledged: '+time_tag(row['acknowledged_utc'])+'. The issue remains active until recovery is confirmed.</p>' if state=='active' else '<p>Acknowledged: '+time_tag(row['acknowledged_utc'])+'</p>'
        if row.get('cleared_utc'):body+='<p>Cleared from recent alerts: '+time_tag(row['cleared_utc'])+'</p>'
        if state=='active' and row.get('acknowledged_utc'):label='Acknowledged · active'
        if state=='resolved':body+='<p>Recovery confirmed: '+time_tag(row.get('resolved_utc'))+'</p>'
        if row['delivery']=='sent':body+='<p>Email sent: '+time_tag(row['email_sent_utc'])+'</p>'
        elif status.get('email_enabled') is False:body+='<p>Email is disabled.</p>'
        elif row['delivery']=='cancelled':body+='<p>Resolved before email delivery; no warning email was sent for this occurrence.</p>'
        else:body+='<p>Warning email is pending delivery.</p>'
        rows.append(event(row['title'],label,state,row['opened_utc'],body))
    text=group('Recent alerts','Latest '+str(LIMIT)+' retained alerts, newest first. Expand an entry for the warning, email and recovery times.',rows,'No alert history is recorded yet.')
    retry=status.get('retry_history') or dict(entries=[],error=None);rows=[]
    for row in retry['entries']:
        state=row['state'];label={'recovered_on_retry':'Recovered on retry','recovered_later':'Recovered later',
            'query_failed':'Checks failed','fault_reported':'Fault reported','scan_paused':'Maintenance pause'}[state]
        body='<p>'+str(row['attempt_count'])+' '+('attempt' if row['attempt_count']==1 else 'attempts')
        if row.get('elapsed_seconds') is not None:body+=' over '+str(round(float(row['elapsed_seconds']),1))+' seconds'
        body+='.</p>'
        if row.get('recovery_confirmed_utc'):body+='<p>Recovery confirmed: '+time_tag(row['recovery_confirmed_utc'])+'</p>'
        if state=='recovered_on_retry':body+='<p>Recovered before an alert was needed; no warning email was queued for this check.</p>'
        body+='<ol class="attempts">'
        for attempt in row['attempts']:
            outcome='Query failed' if not attempt['query_ok'] else ('Healthy' if attempt['safe_to_scan'] else 'Scanning paused')
            body+='<li>'+html.escape(outcome)+' · '+time_tag(attempt.get('checked_utc'))
            details=list(attempt.get('problems') or [])
            if attempt.get('query_error_stage'):details.append('Check: '+attempt['query_error_stage'])
            if details:body+='<br>'+html.escape(' '.join(details))
            body+='</li>'
        body+='</ol>'
        rows.append(event('Windows storage-health check',label,state,row['started_utc'],body))
    empty=retry.get('error') or 'No health-check retries have been recorded since retry logging was enabled.'
    text+=group('Health-check retry history','Latest '+str(LIMIT)+' checks that needed retries or could not verify health. Successful first attempts are omitted.',rows,empty)
    return text
