"""Rolling coverage planning and byte-balanced work selection."""
import datetime as dt
import math,time,html

def coverage(audit,now=None):
    now=time.time() if now is None else now
    days=int(audit.cfg.get('verification_days',30));cutoff=now-days*86400
    band=min(7,days//3)
    row=audit.db.execute('SELECT COALESCE(SUM(size),0),COALESCE(SUM(CASE WHEN last_verified>=? THEN size ELSE 0 END),0),'
        'COALESCE(SUM(CASE WHEN last_verified>0 AND last_verified<? THEN size ELSE 0 END),0),'
        'COALESCE(SUM(CASE WHEN last_verified=0 THEN size ELSE 0 END),0),'
        'MIN(CASE WHEN last_verified>0 THEN last_verified END),'
        'SUM(CASE WHEN last_verified>0 AND last_verified<? THEN 1 ELSE 0 END),'
        'COALESCE(SUM(CASE WHEN last_verified>=? THEN size ELSE 0 END),0),'
        'COALESCE(SUM(CASE WHEN last_verified>=? AND last_verified<? THEN size ELSE 0 END),0),'
        'COALESCE(SUM(CASE WHEN last_verified>=? AND last_verified<? THEN size ELSE 0 END),0) FROM files WHERE active=1',
        (cutoff,cutoff,cutoff,now-band*86400,now-2*band*86400,now-band*86400,cutoff,now-2*band*86400)).fetchone()
    total,fresh,overdue,new,oldest,count,week1,week2,older=row
    return dict(days=days,total_bytes=total,fresh_bytes=fresh,overdue_bytes=overdue,new_bytes=new,
        percent=100*fresh/total if total else 100,oldest_utc=dt.datetime.fromtimestamp(oldest,dt.timezone.utc).isoformat() if oldest else None,
        oldest_age_days=(now-oldest)/86400 if oldest else None,overdue_files=count or 0,
        age_bands=[dict(label=f'Last {band} days',bytes=week1,color='#167a65'),
                   dict(label=f'{band}–{2*band} days ago',bytes=week2,color='#4a9fbb'),
                   dict(label=f'{2*band}–{days} days ago',bytes=older,color='#9abbd1'),
                   dict(label='Overdue',bytes=overdue,color='#bf643b'),
                   dict(label='Not yet verified',bytes=new,color='#8b8499')])

def plan(audit,now=None):
    day=dt.datetime.now().date().isoformat()
    previous_day=audit.get('rolling_day')
    if previous_day!=day:
        c=coverage(audit,now)
        # Spread ordinary reads over the configured interval, overdue catch-up over seven.
        old=math.ceil(c['total_bytes']/c['days']+c['overdue_bytes']/7)
        new=min(math.ceil(old/4),c['new_bytes']*2)
        with audit.db:
            # Archive the final counters before resetting them, even if no
            # dashboard was open or the worker was interrupted overnight.
            if previous_day and previous_day<day:
                audit.db.execute("""INSERT OR REPLACE INTO state(key,value)
                    SELECT ?,a.value||','||b.value FROM state a,state b
                    WHERE a.key='rolling_old_bytes' AND b.key='rolling_old_target'""",
                    ('nightly_repeat:'+previous_day,))
                cutoff=(dt.date.fromisoformat(day)-dt.timedelta(days=29)).isoformat()
                audit.db.execute("DELETE FROM state WHERE key GLOB 'nightly_repeat:*' AND key<?",
                                 ('nightly_repeat:'+cutoff,))
            for key,value in dict(rolling_day=day,rolling_old_target=old,rolling_new_target=new,
                                  rolling_old_bytes=0,rolling_new_bytes=0).items():
                audit.db.execute('INSERT OR REPLACE INTO state VALUES(?,?)',(key,str(value)))
    return {k:int(audit.get('rolling_'+k,0)) for k in ('old_target','new_target','old_bytes','new_bytes')}

def candidate(audit,now):
    p=plan(audit,now)
    if p['old_bytes']+p['new_bytes']>=p['old_target']+p['new_target']:return None
    # Byte-weighted 80/20 service. Each class can use spare capacity when the
    # other has no eligible files; existing partial-file cursors remain intact.
    preferred='new' if p['new_bytes']<p['new_target'] and p['new_bytes']*4<=p['old_bytes'] else 'old'
    order=(preferred,'old' if preferred=='new' else 'new')
    for kind,borrow in [(k,False) for k in order]+[(k,True) for k in order]:
        if not borrow and p[kind+'_bytes']>=p[kind+'_target']:continue
        clause='last_verified=0' if kind=='new' else 'last_verified>0'
        # Continue a file within its class to keep reads sequential.
        current=getattr(audit,'rolling_current_'+kind,None)
        row=audit.db.execute('SELECT * FROM files WHERE id=? AND active=1 AND next_due<=? AND '+clause,(current,now)).fetchone() if current else None
        if row is None:
            row=audit.db.execute('SELECT * FROM files WHERE active=1 AND next_due<=? AND '+clause+
                ' ORDER BY last_verified,complete,baseline_finished,id LIMIT 1',(now,)).fetchone()
        if row is not None:
            setattr(audit,'rolling_current_'+kind,row['id']);audit.rolling_kind=kind
            return row
    return None

def refresh_plan(audit):
    p=plan(audit);c=coverage(audit)
    old=max(p['old_target'],math.ceil(c['total_bytes']/c['days']+c['overdue_bytes']/7))
    new=max(p['new_target'],min(math.ceil(old/4),c['new_bytes']*2))
    with audit.db:
        for key,value in (('rolling_old_target',old),('rolling_new_target',new)):
            audit.db.execute('INSERT OR REPLACE INTO state VALUES(?,?)',(key,str(value)))

def checkpoint(audit,length):
    # Called inside the same transaction as checksum/cursor persistence.
    key='rolling_'+audit.rolling_kind+'_bytes'
    audit.db.execute('UPDATE state SET value=CAST(value AS INTEGER)+? WHERE key=?',(length,key))

def status(audit):
    c=coverage(audit);p=plan(audit)
    c['pending_bytes']=c.pop('new_bytes')
    c.update(p);c['day']=audit.get('rolling_day')
    c['target_bytes']=p['old_target']+p['new_target'];c['processed_bytes']=p['old_bytes']+p['new_bytes']
    c['repeat_history']={}
    for key,value in audit.db.execute("SELECT key,value FROM state WHERE key GLOB 'nightly_repeat:*'"):
        try:
            actual,goal=map(int,value.split(','))
            c['repeat_history'][key.split(':',1)[1]]=[actual,goal]
        except (TypeError,ValueError,AttributeError):continue
    return c

def target_cards(status,now=None):
    from progress import number
    c=status['rolling']
    policy=status['nightly_policy']
    now=now or dt.datetime.now().astimezone()
    sampled=dt.datetime.fromisoformat(status['updated_utc']).astimezone()
    start=dt.datetime.combine(dt.date.fromisoformat(c['day']),dt.time(int(policy['start_hour'])))
    end=start+dt.timedelta(hours=float(policy['hours']))
    seconds=end.timestamp()-start.timestamp()
    left=end.timestamp()-max(start.timestamp(),now.timestamp())
    active=status.get('current_run_active')
    live=active and number(status.get('current_run_seconds'))>=60 and number(status.get('current_run_MBps'))>0
    rate=number(status.get('current_run_MBps') if live else status.get('last_run_MBps'))
    label='Live average' if live else 'Last run'
    stale=active and now.timestamp()-sampled.timestamp()>300
    paused=(status.get('health') or {}).get('safe_to_scan') is False
    remaining=max(0,c['target_bytes']-c['processed_bytes'])
    cutoff=end.strftime('%I:%M %p').lstrip('0')
    needed=remaining/left/1e6 if left>0 else 0
    night='Measuring'
    detail='Waiting for a measured rate'
    if not c['target_bytes']:night,detail='Pending','Waiting for a daily target'
    elif not remaining:night,detail='Met','Daily read budget completed'
    elif left<=0:night,detail='Window closed','Daily target unfinished'
    elif rate:
        finish=max(start.timestamp(),sampled.timestamp() if live and not stale else now.timestamp())+remaining/(rate*1e6)
        delta=end.timestamp()-finish
        night='On track' if delta>=0 else 'At risk'
        clock=dt.datetime.fromtimestamp(finish).strftime('%I:%M %p').lstrip('0')
        mins=round(abs(delta)/60)
        detail=f'ETC {clock} · {mins//60}h {mins%60:02d}m '+('to spare' if delta>=0 else 'over cutoff')
        if not active or stale or paused:
            night='Paused'
            detail='If resumed now · '+detail
    if stale and remaining:night='Stale data'
    if paused and remaining:night='Health hold'
    required=c['total_bytes']/c['days']/seconds/1e6
    share=c['old_target']/max(1,c['target_bytes'])
    effective=rate*share
    cycle='On track' if effective>=required else 'At risk'
    if not rate or not required or c['oldest_age_days'] is None:cycle='Measuring'
    if stale:cycle='Stale data'
    if paused:cycle='Health hold'
    if c['overdue_files'] or c['overdue_bytes']:cycle='Overdue'
    age='No checks yet' if c['oldest_age_days'] is None else f"Oldest {c['oldest_age_days']:.1f} days"
    def card(title,state,primary,lines):
        color,bg=('#11634e','#edf8f3') if state in ('Met','On track') else (
            ('#9a3225','#fff1ed') if state in ('Overdue','At risk','Window closed') else ('#78500e','#fff7e5'))
        return (f'<section style="background:{bg};border:1px solid {color}40;border-radius:14px;padding:18px 20px">'
            f'<h2 style="font-size:14px;margin:0;color:{color}">{html.escape(title)}</h2>'
            f'<strong style="display:block;font-size:26px;color:{color};margin:6px 0">{state}</strong>'
            f'<b style="font-size:15px;color:#17334a">{html.escape(primary)}</b>'+
            ''.join('<div style="font-size:13px;color:#40566a;margin-top:7px">'+html.escape(line)+'</div>' for line in lines)+'</section>')
    return ('<div id="target-pace" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr));gap:14px;margin-bottom:20px">'+
        card(f"Nightly · {start.strftime('%b %d')} · {cutoff} cutoff",night,detail,[
            f"{c['processed_bytes']/1e12:.2f} / {c['target_bytes']/1e12:.2f} TB processed",
            f'{label} {rate:.1f} MB/s'+(f' · {needed:.1f} MB/s needed from now' if left>0 and remaining else '')])+
        card(f"{c['days']}-day verification · {c['total_bytes']/1e12:.2f} TB",cycle,
            f"{c['percent']:.2f}% in window · {c['overdue_files']:,} overdue files",[
            f'{age} · {required:.1f} MB/s required',
            f'Projected {effective:.1f} MB/s for repeat checks at {share:.0%} of read time'])+'</div>')

def panel(status):
    c=status.get('rolling')
    if not c:return ''
    esc=html.escape
    age='Not yet verified' if c['oldest_age_days'] is None else f"{c['oldest_age_days']:.1f} days ago"
    rate=float(status.get('last_run_MBps') or 0)*1e6
    hours=c['overdue_bytes']/rate/3600 if rate>0 else None
    estimate='No overdue data' if not c['overdue_bytes'] else (f'At least {hours:.1f} read hours at the last measured rate; new-data work and interruptions add time.' if hours is not None else 'Waiting for a measured rate')
    if c['overdue_bytes'] and rate>0:
        window=status.get('nightly_policy',{}).get('hours',8)*3600
        old_share=c['old_target']/max(1,c['target_bytes'])
        capacity=min(c['old_target'],rate*window*old_share)
        if capacity>0:
            nights=math.ceil(c['overdue_bytes']/capacity)
            estimate+=f' Approximately {nights} nightly runs if measured speed holds and health checks allow scanning.'
    pct=100 if c['fresh_bytes']==c['total_bytes'] else min(99.9,c['percent'])
    bands=c.get('age_bands',[]);total=c['total_bytes']
    timeline='<div style="display:flex;height:24px;overflow:hidden;border-radius:8px;background:#e3e9ef" role="img" aria-label="Data grouped by age of its last verification">'
    legend='<div style="display:flex;flex-wrap:wrap;gap:12px;margin:12px 0">'
    for band in bands:
        percent=100*band['bytes']/total if total else 0
        label=band['label']+f': {band["bytes"]/1e12:.2f} TB ({percent:.1f}%)'
        timeline+='<span title="'+esc(label,quote=True)+'" style="width:'+str(percent)+'%;background:'+band['color']+'"></span>'
        legend+='<span style="font-size:13px"><span aria-hidden="true" style="display:inline-block;width:10px;height:10px;background:'+band['color']+';margin-right:5px"></span>'+esc(label)+'</span>'
    timeline+='</div>';legend+='</div>'
    target=c['target_bytes'];done=c['processed_bytes'];remaining=max(0,target-done)
    nightly_pct=min(100,100*done/target) if target else 0
    live=bool(status.get('current_run_active'))
    use_live=live and float(status.get('current_run_seconds') or 0)>=60 and float(status.get('current_run_bytes') or 0)>=64*1024*1024
    measured=float(status.get('current_run_MBps') or 0) if use_live else 0
    if measured<=0:measured=float(status.get('last_run_MBps') or 0)
    etc='Measuring read speed'
    if remaining==0:etc='This daily target is met. Verification continues on the next scheduled run.'
    elif measured>0:
        from progress import scheduled_finish,event_hold
        now=dt.datetime.now();health=status.get('health') or {};hold=event_hold(health,now)
        start=status.get('nightly_policy',{}).get('start_hour',0);end=status.get('nightly_policy',{}).get('end_hour',8)
        forecast=hold or now
        if hold:
            forecast=hold.replace(hour=0,minute=0,second=0,microsecond=0)+dt.timedelta(hours=start)
            if forecast<hold:forecast+=dt.timedelta(days=1)
        finish,_=scheduled_finish(remaining/(measured*1e6),forecast,start,end,live and health.get('safe_to_scan') is True or bool(hold))
        etc='Estimated target completion: '+finish.strftime('%b %d, %I:%M %p')+'. Assumes the measured rate and healthy storage.'
    health_title='All inventoried data is within target' if total and c['fresh_bytes']==total else (f'{pct:.1f}% within target' if total else 'Awaiting inventory')
    try:cards=target_cards(status)
    except Exception:cards='<p>Target estimates temporarily unavailable.</p>'
    return cards+('<section class="completion" id="rolling-coverage"><h2>Ongoing protection · '+str(c['days'])+'-day target</h2>'
        '<div class="completion-value">'+esc(health_title)+'</div>'
        '<p>This is a continuous rotation, not a scan that finishes permanently. Colors show when data was last verified.</p>'+timeline+legend+
        '<p>Oldest verification: '+esc(age)+' · '+esc(c['oldest_utc'] or '—')+'</p>'
        '<p>Overdue: '+f'{c["overdue_bytes"]/1e12:.3f} TB ({c["overdue_files"]:,} files). '+esc(estimate)+'</p>'
        '<p>New data awaiting first verification: '+f'{c["pending_bytes"]/1e9:.2f} GB.</p>'
        '</section><section class="progress-card" id="nightly-progress"><h2>Daily read target · '+esc(c['day'])+'</h2>'
        '<p>'+esc(status.get('phase',''))+'</p>'
        '<progress max="100" value="'+str(nightly_pct)+'" aria-label="Daily read target progress"></progress>'
        '<p>'+f'{done/1e12:.2f} / {target/1e12:.2f} TB · {nightly_pct:.1f}% of this daily target</p>'
        '<p>'+('Current' if use_live else 'Last completed run')+f' average: {measured:.0f} MB/s. Includes baseline creation and verification reads.</p>'
        '<p>'+esc(etc)+'</p><p>This bar resets each day. Older data remains in rotation after the target is met.</p></section>')
