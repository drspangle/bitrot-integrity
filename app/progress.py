"""Display-only progress summaries; no database writes or scan policy changes."""
import html
import math
import logging
import datetime as dt


def number(value):
    try:
        value=float(value)
        return max(0,value) if math.isfinite(value) else 0
    except (TypeError,ValueError):return 0


def amount(value):
    value=number(value)
    for unit,scale in (('TB',1e12),('GB',1e9),('MB',1e6),('KB',1e3)):
        if value>=scale:return f'{value/scale:,.2f} {unit}'
    return f'{value:,.0f} B'


def measure(done,total):
    total=number(total);done=min(number(done),total)
    return dict(done=done,total=total,remaining=total-done,
                percent=100*done/total if total else 0,known=total>0)


def summary(status):
    totals=status['totals'];total=number(totals['bytes'])
    use_bytes=total>0
    baseline=measure(totals['baseline_bytes'] if use_bytes else totals['baseline_files'],
                     total if use_bytes else totals['files'])
    baseline['basis']='bytes' if use_bytes else 'files'
    # Older reports lack a byte-weighted verification measure. Label their
    # file-count progress honestly instead of estimating bytes from file counts.
    verified_bytes=use_bytes and totals.get('verified_bytes') is not None
    verified=measure(totals['verified_bytes'] if verified_bytes else totals['verified_files'],
                     total if verified_bytes else totals['files'])
    verified['basis']='bytes' if verified_bytes else 'files'
    initial=status.get('initial') or {}
    initial_active=bool(initial.get('worker_active'))
    active=bool(status.get('current_run_active')) or initial_active
    if initial_active:
        rate=number(initial.get('measured_MBps'));rate_label='Current run average'
        processed=number(totals['baseline_bytes']);processed_label='Baseline saved'
    elif active:
        rate=number(status.get('current_run_MBps'));rate_label='Current run average'
        processed=number(status.get('current_run_bytes'));processed_label='Read this run'
    else:
        rate=number(status.get('last_run_MBps'));rate_label='Last overnight average'
        processed=number(status.get('last_run_bytes'));processed_label='Read last overnight run'
    return dict(baseline=baseline,verified=verified,active=active,rate=rate,
                rate_label=rate_label,processed=processed,processed_label=processed_label)


def scheduled_finish(seconds,now,start,end,active):
    """Project work into local scan windows, including a partly used night."""
    if not 0<=start<end<=24:raise ValueError('Invalid scan window')
    midnight=now.replace(hour=0,minute=0,second=0,microsecond=0)
    first=midnight+dt.timedelta(hours=start)
    stop=midnight+dt.timedelta(hours=end)
    if now>=stop or (now>=first and not active):
        first+=dt.timedelta(days=1);stop+=dt.timedelta(days=1)
    cursor=max(now,first);available=(stop-cursor).total_seconds()
    if seconds<=available:return cursor+dt.timedelta(seconds=seconds),1
    remaining=seconds-available;full=(end-start)*3600
    extra=math.ceil(remaining/full)
    return first+dt.timedelta(days=extra,seconds=remaining-(extra-1)*full),extra+1


def event_hold(health,now):
    """Read display-only hold metadata; never infer that a health fault cleared."""
    try:
        hold=dt.datetime.fromisoformat(health.get('event_hold_until_utc','').replace('Z','+00:00'))
        if hold.tzinfo is None:return None
        hold=hold.astimezone(now.tzinfo) if now.tzinfo else hold.astimezone().replace(tzinfo=None)
        return hold if hold>now else None
    except (AttributeError,TypeError,ValueError,OverflowError):return None


def _completion(status,now=None,stage=None):
    now=dt.datetime.now() if now is None else now
    data=summary(status);initial=status.get('initial') or {}
    baseline_pending=data['baseline']['remaining']>0
    stage=stage or ('baseline' if baseline_pending else 'verification')
    if stage not in ('baseline','verification'):raise ValueError('Invalid completion stage')
    bar=data['baseline'] if stage=='baseline' else data['verified']
    result=dict(label='Estimated '+stage+' completion',state='unavailable',finish=None,
                scan_hours=None,windows=None,stage=stage)
    if not bar['known']:
        return dict(result,value='Awaiting inventory',note='An estimate appears once data has been counted.')
    if bar['remaining']==0:
        return dict(result,state='complete',value='Complete',note='Current coverage is complete; scheduled checks continue.')
    if bar['basis']!='bytes':
        return dict(result,value='Awaiting byte totals',note='File counts alone cannot estimate the remaining read time.')
    health=status.get('health') or {};safe=health.get('safe_to_scan')
    paused=safe is not True or status.get('scan_enabled') is False
    hold=event_hold(health,now) if paused else None
    initial_pending=initial.get('state') in ('requested','inventory','running')
    continuous=bool(stage=='baseline' and baseline_pending and initial_pending)
    paused=paused or (continuous and not initial.get('worker_active'))
    if stage=='verification' and initial_pending:
        return dict(result,value='After the initial baseline',note='A verification date appears when nightly comparisons begin.')
    rate=0
    if continuous:rate=number(initial.get('measured_MBps'))
    elif (data['active'] and not paused and number(status.get('current_run_seconds'))>=60
          and number(status.get('current_run_bytes'))>=64*1024*1024):
        rate=number(status.get('current_run_MBps'))
    if not rate and not continuous:rate=number(status.get('last_run_MBps'))
    if not rate:
        return dict(result,value='Measuring…',note='Waiting for a measured scan rate; the speed limit is not an estimate.')
    # Unbaselined bytes need a reference read as well as their later comparison.
    prerequisite=data['baseline']['remaining'] if stage=='verification' and data['baseline']['basis']=='bytes' else 0
    seconds=(bar['remaining']+prerequisite)/(rate*1e6)
    if continuous:
        finish=(hold or now)+dt.timedelta(seconds=seconds);windows=0
        note=f'About {seconds/3600:,.1f} scan hours remaining · continuous initial scan'
    else:
        schedule=status.get('nightly_policy') or {}
        if 'start_hour' not in schedule or 'end_hour' not in schedule:
            return dict(result,value='Schedule unavailable',note='A completion date needs the configured scan window.')
        start=int(schedule['start_hour']);end=int(schedule['end_hour'])
        forecast_now=now;active=bool(status.get('current_run_active')) and not paused
        if hold:
            # A nightly scan is launched at its daily start, not automatically
            # midway through a window when a health hold expires.
            forecast_now=hold.replace(hour=0,minute=0,second=0,microsecond=0)+dt.timedelta(hours=start)
            if forecast_now<hold:forecast_now+=dt.timedelta(days=1)
            active=True  # projected future run, not the current worker state
        finish,windows=scheduled_finish(seconds,forecast_now,start,end,active)
        note=f'About {seconds/3600:,.1f} scan hours · {windows:,} nightly '+('window' if windows==1 else 'windows')+' remaining'
    if paused:
        if hold:
            hold_label=f'{hold.strftime("%b")} {hold.day}, {hold.hour%12 or 12}:{hold.minute:02d} '+('AM' if hold.hour<12 else 'PM')
            note+=' · Paused: allows for the storage-event hold until '+hold_label+'. Assumes no new errors and a healthy check before resuming'
            if status.get('scan_enabled') is False:note+=', with scanning re-enabled'
            note+='.'
        else:
            reason='scanning is re-enabled and health checks pass' if status.get('scan_enabled') is False else 'health checks pass'
            if continuous and safe is True and status.get('scan_enabled') is not False:reason='the initial scan resumes'
            when='now' if continuous else 'by the next scheduled start'
            note+=f' · Paused: assumes {reason} {when}.'
    # Round the displayed date/time to an hour to avoid spurious precision.
    rounded=finish.replace(minute=0,second=0,microsecond=0)
    if rounded<finish:rounded+=dt.timedelta(hours=1)
    hour=rounded.hour%12 or 12;period='AM' if rounded.hour<12 else 'PM'
    year=f', {rounded.year}' if rounded.year!=now.year else ''
    value=f'{rounded.strftime("%b")} {rounded.day}{year}, around {hour} {period}'
    return dict(result,state='estimated',finish=finish.isoformat(),scan_hours=seconds/3600,
                windows=windows,value=value,note=note,rate_MBps=rate,conditional=bool(paused))


def completion(status,now=None,stage=None):
    # Display calculations must never abort a content check. In particular a
    # tiny measured rate can project beyond datetime's supported calendar.
    try:
        return _completion(status,now,stage)
    except Exception:
        logging.getLogger(__name__).exception('Completion estimate unavailable')
        return dict(label='Estimated '+(stage or 'scan')+' completion',
                    state='unavailable',finish=None,scan_hours=None,windows=None,
                    stage=stage,value='Estimate unavailable',
                    note='The completion estimate could not be calculated. This does not stop integrity checks; storage health safeguards still apply.')


def completions(status,now=None):
    now=dt.datetime.now() if now is None else now
    return {stage:completion(status,now,stage) for stage in ('baseline','verification')}


CSS='''
body{font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;max-width:1040px;margin:40px auto;padding:0 24px;color:#20303b;background:#f3f6f9}
h1{font-size:32px;letter-spacing:-.8px;margin:0 0 6px}h2{font-size:21px;margin:0 0 12px}h3{font-size:17px;margin:0}
p{margin:10px 0 18px}.muted,small{color:#596a79}.eyebrow{font-size:12px;font-weight:700;letter-spacing:1.5px;text-transform:uppercase;color:#50677a;margin:0 0 8px}
.status-line{display:flex;gap:9px;align-items:center;font-size:15px;color:#40596b;margin:16px 0 22px}.dot{background:#6c8293;border-radius:50%;width:9px;height:9px;flex:0 0 auto}.active .dot{background:#178765}
.metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin:0 0 22px}.metric,.progress-card{background:#fff;border:1px solid #dce5ed;border-radius:14px;padding:22px 24px;box-shadow:0 2px 5px #17334d04}
.metric-label{font-size:13px;color:#506579}.metric-value{font-size:30px;font-weight:700;letter-spacing:-.7px;margin:7px 0 2px;font-variant-numeric:tabular-nums}.metric-note{font-size:12px;color:#596a79}
.completion{background:#eaf1fc;border:1px solid #ccdcef;border-radius:14px;padding:20px 24px;margin:0 0 22px}.completion h2{font-size:14px;font-weight:600;color:#405c7b;margin:0}.completion-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:24px;margin:14px 0}.completion h3{font-size:14px;color:#405c7b;font-weight:600}.completion-value{font-size:26px;font-weight:700;letter-spacing:-.5px;margin:5px 0}.completion p{font-size:13px;color:#405c7b;margin:5px 0 0}.progress-card .progress-etc{border-top:1px solid #e4ebf0;padding-top:10px;margin-top:12px;color:#284b75;font-size:14px}.progress-etc strong{font-weight:650}
.progress-card{margin-bottom:16px}.progress-heading,.progress-caption{display:flex;align-items:center;justify-content:space-between;gap:16px}.progress-heading strong{font-size:25px;letter-spacing:-.6px;font-variant-numeric:tabular-nums}.progress-caption{margin-top:10px;font-size:14px}.progress-caption span:last-child{color:#596a79;text-align:right}.progress-card p{font-size:13px;color:#596a79;margin:8px 0 0}
progress{display:block;appearance:none;-webkit-appearance:none;border:0;border-radius:99px;overflow:hidden;width:100%;height:15px;margin-top:15px;background:#e8eef4;color:#2866c5}progress::-webkit-progress-bar{background:#e8eef4;border-radius:99px}progress::-webkit-progress-value{background:#2866c5;border-radius:99px}progress::-moz-progress-bar{background:#2866c5;border-radius:99px}progress.baseline{color:#178765}progress.baseline::-webkit-progress-value{background:#178765}progress.baseline::-moz-progress-bar{background:#178765}
.coverage-note{font-size:13px;color:#596a79;margin:18px 0 26px}.health-row{padding:16px 20px;background:#eaf6f0;border:1px solid #c9e7d8;border-radius:12px;margin:22px 0}.health-row p{margin:0;font-size:14px}
details{background:#fff;border:1px solid #dce5ed;border-radius:12px;margin:16px 0;padding:16px 20px}summary{cursor:pointer;font-weight:650}details[open] summary{margin-bottom:16px}
table{border-collapse:collapse;width:100%;background:white;font-size:14px}th,td{text-align:left;padding:10px 8px;border-bottom:1px solid #e6ebf0;vertical-align:top;overflow-wrap:anywhere}th{width:47%;font-weight:500;color:#506579}
article{background:#fff5e7;border-left:4px solid #bd7415;padding:12px 20px;margin:16px 0}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit}li{padding:3px;overflow-wrap:anywhere}a{color:#14618b}.footer{font-size:12px;color:#596a79;margin:24px 0}
@media(max-width:650px){body{margin:24px auto;padding:0 16px}.metrics,.completion-grid{grid-template-columns:1fr}.completion-grid{gap:16px}.metric{padding:16px 20px}.metric-value{font-size:28px}.progress-card{padding:18px}.progress-heading{align-items:flex-start}.progress-heading h2{font-size:18px}.progress-heading strong{font-size:23px}.progress-caption{align-items:flex-start;flex-direction:column;gap:3px}.progress-caption span:last-child{text-align:left}th{width:46%}h1{font-size:28px}}
'''


def panel(status,now=None):
    data=summary(status);totals=status['totals'];esc=html.escape
    active=data['active'];rate=data['rate']
    rate_value=f'{rate:,.0f} MB/s' if rate>0 else ('Measuring…' if active else 'Not measured yet')
    remaining=data['verified']['remaining']
    remaining_value=amount(remaining) if data['verified']['basis']=='bytes' else f'{int(remaining):,} files'
    metrics=[(data['rate_label'],rate_value,'Read and checksum throughput'),
             (data['processed_label'],amount(data['processed']),'Includes baseline creation and verification'),
             ('Awaiting first verification',remaining_value,'Current file versions; repeat checks continue')]
    content='<div class="status-line'+(' active' if active else '')+'"><span class="dot"></span><span>'+esc(status['phase'])+'</span></div>'
    content+='<div class="metrics">'+''.join('<div class="metric"><div class="metric-label">'+esc(label)+
        '</div><div class="metric-value">'+esc(value)+'</div><div class="metric-note">'+esc(note)+'</div></div>'
        for label,value,note in metrics)+'</div>'
    estimates=completions(status,now)
    content+='<section class="completion" aria-labelledby="completion-title"><h2 id="completion-title">Estimated completion (ETC)</h2><div class="completion-grid">'
    for stage,title in (('baseline','Baseline ETC'),('verification','Verification ETC')):
        etc=estimates[stage]
        content+=('<div><h3>'+title+'</h3><div class="completion-value" data-completion="'+stage+'-card">'+esc(etc['value'])+
                  '</div><p>'+esc(etc['note'])+'</p></div>')
    content+='</div>'
    if any(etc['state']=='estimated' for etc in estimates.values()):
        content+='<p>Local time. Estimates refresh with measured speed and progress, using the nightly schedule. New data, files waiting to become stable, open files or interruptions can move either date.</p>'
    content+='</section>'
    for key,title,count,note in (
        ('baseline','Baseline recorded',totals['baseline_files'],'Saved checksums provide the reference for future comparisons.'),
        ('verified','Checked against saved checksums',totals['verified_files'],
         'Cumulative coverage of current file versions. Once checked, data stays in the nightly verification rotation.')):
        bar=data[key];known=bar['known'];pct=bar['percent']
        # Do not round an almost-finished bar up to a misleading 100% label.
        percent=('100%' if bar['done']==bar['total'] else f'{min(99.9,pct):.1f}%') if known else '—'
        detail=(amount(bar['done'])+' / '+amount(bar['total'])) if bar['basis']=='bytes' else f'{int(bar["done"]):,} / {int(bar["total"]):,} files'
        caption=f'{int(count):,} / {int(totals["files"]):,} files '+('baselined' if key=='baseline' else 'fully verified')
        if not known:detail='Waiting for file inventory';caption='No files counted yet'
        stage='baseline' if key=='baseline' else 'verification';etc=estimates[stage]
        content+=('<section class="progress-card" aria-labelledby="'+key+'-title"><div class="progress-heading"><h2 id="'+key+'-title">'+esc(title)+
            '</h2><strong>'+percent+'</strong></div><progress class="'+key+'" max="100" value="'+f'{pct:.6f}'+
            '" aria-labelledby="'+key+'-title" aria-valuetext="'+esc(detail,quote=True)+'">'+percent+'</progress><div class="progress-caption"><span>'+esc(detail)+
            '</span><span>'+esc(caption)+'</span></div><p class="progress-etc"><strong>ETC: <span data-completion="'+stage+'-bar">'+esc(etc['value'])+
            '</span></strong></p><p>'+esc(etc['note'])+'</p><p>'+esc(note)+'</p></section>')
    remaining_dirs=int(status.get('directories_remaining',0))
    content+='<p class="coverage-note">Progress covers currently inventoried files.'
    if remaining_dirs:content+=' Folder discovery is continuing ('+f'{remaining_dirs:,}'+' folders queued); totals can change.'
    content+=' Saved checksums do not prove that a file was correct before its baseline was created.</p>'
    if status.get('rolling'):
        complete=data['baseline']['remaining']==0 and data['verified']['remaining']==0
        content=content.replace('Checked against saved checksums','First checksum comparison')
        content='<details'+('' if complete else ' open')+'><summary>Initial coverage milestones'+(' · complete' if complete else ' · pending data')+'</summary>'+content+'</details>'
    return content
