"""Loopback-only status and alert controls. No arbitrary files or commands."""
import argparse
import copy
from contextlib import closing
from http.server import BaseHTTPRequestHandler,HTTPServer
import json
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time

from notifications import Outbox,load_json,snapshot
from scanner import report_html as legacy_html


import html
import datetime as dt
import math
from progress import amount

def nightly_chart(s):
    c=s['rolling']
    today=dt.date.today()
    days=[today-dt.timedelta(days=i) for i in reversed(range(30))]
    history=dict(c.get('repeat_history',{}))
    history[c['day']]=[c['old_bytes'],c['old_target']]
    rows=[history.get(day.isoformat()) for day in days]
    ceiling=max(1,math.ceil(max((max(pair) for pair in rows if pair),default=0)/1e12))
    previous=[r for r in rows[:-1] if r and r[1]>0]
    summary=(f'{sum(x>=y for x,y in previous)} of {len(previous)} recorded prior nights met target'
             if previous else 'Collecting nightly history')
    bars=[];labels=[];ticks=[]
    for i in range(5):
        ticks.append(f'<div style="bottom:{25*i}%"><span>{ceiling*i/4:g}</span></div>')
    for i,(day,pair) in enumerate(zip(days,rows)):
        label=day.strftime('%b %d')
        if i in (0,7,14,21,29):
            labels.append(f'<span style="left:{(i+.5)*100/30:.3f}%">{label}</span>')
        kind='unknown';detail=label+' · No record';bar=''
        if pair:
            actual,goal=pair
            live=day==today and (s.get('current_run_active') or dt.datetime.now().hour<s['nightly_policy']['end_hour'])
            kind='live' if live else 'met' if actual>=goal else 'short'
            note='In progress' if live and s.get('current_run_active') else 'Window open' if live else 'Met' if actual>=goal else 'Below target'
            detail=f'{label} · {actual/1e12:.3f} TB / {goal/1e12:.3f} TB · {note}'
            bar=f'<i style="height:{100*actual/1e12/ceiling:.4f}%"></i><b style="bottom:{100*goal/1e12/ceiling:.4f}%"></b>'
        bars.append(f'<button type="button" class="night {kind}" aria-label="{html.escape(detail,quote=True)}">{bar}</button>')
    return f"""<section class="distribution trend"><div class="row"><h2>Nightly verification · 30 days</h2>
    <span>{summary}</span></div>
    <div class="legend"><span>Repeat checks in TB</span><span class="met">Met</span><span class="short">Below target</span>
    <span class="live">Open window</span><span class="unknown">No record</span><span class="goal">Target</span></div>
    <div class="chart"><div class="ticks">{''.join(ticks)}</div>{''.join(bars)}
    <div class="dates">{''.join(labels)}</div></div>
    <output id="night-value" aria-live="polite"></output></section>"""

def overview(s):
    esc=html.escape
    c=s['rolling']; t=s['totals']; h=s.get('health') or {}
    a=s['alerts']; issues=len(a['incidents'])
    target=c['target_bytes']; done=c['processed_bytes']
    pct=min(100,done*100/target) if target else 0
    def ring(n,label):
        n=min(100,max(0,n))
        text='100' if n==100 else f'{min(99.9,n):.1f}'
        return f'<div class="dial" style="--p:{n}%"><div><b>{text}%</b><small>{label}</small></div></div>'
    def tile(label,value,note,link):
        return f'<a class="tile" href="#{link}"><small>{esc(label)}</small><b>{esc(value)}</b><span>{esc(note)}</span></a>'
    safe=h.get('safe_to_scan')
    warning=issues or a.get('email_problem') or safe is not True
    phase=s['phase']
    tag='Scanning' if s.get('current_run_active') else ('Scheduled' if phase.startswith(('Waiting','Nightly','Current eligible')) else 'Check status')
    top=f"""<header><div class="brand"><svg width="42" height="42" viewBox="0 0 42 42" aria-hidden="true"><rect width="42" height="42" rx="12" fill="#0d7066"/><path d="M10 12h22v8H10zM10 23h22v8H10z" fill="none" stroke="white" stroke-width="2" stroke-linejoin="round"/><path stroke="#8af5cc" stroke-width="2" d="M14 16h5m-5 11h5"/></svg><div><h1>Bitrot Integrity</h1><span>{esc(s.get('scope','Volume'))} &nbsp; / &nbsp; {esc(h.get('storage_kind','Local storage'))}</span></div></div>
    <div class="clock">Updated <time datetime="{esc(s['updated_utc'])}">{esc(s['updated_utc'])}</time> · 60s refresh</div></header>
    <nav aria-label="Dashboard"><a href="#overview">Overview</a><a href="#coverage">Coverage</a><a href="#alerts">Alerts &amp; history <b>{issues}</b></a><a href="#details">Scan details</a></nav>"""
    notice=''
    if warning:
        why=[r['title'] for r in a['incidents'][:2]]
        if safe is not True:why.insert(0,'Storage health requires attention')
        if a.get('email_problem'):why.append('Email delivery needs attention')
        notice='<a class="notice" href="#alerts">'+esc(' · '.join(why))+' →</a>'
    age=c['age_bands']
    bar=''.join(f'<span style="width:{100*r["bytes"]/max(1,c["total_bytes"])}%;background:{esc(r["color"])}"></span>' for r in age)
    key=''.join(f'<div><i style="background:{esc(r["color"])}"></i>{esc(r["label"])}<b>{amount(r["bytes"])}</b></div>' for r in age)
    pending=t['files']-t['baseline_files']
    queue=s['directories_remaining']; gaps=s['unreadable_inventory_entries']
    inv='Incomplete' if gaps or s.get('inventory_failed_nights') else 'In progress' if queue or phase=='Discovering folders' else 'Current' if time.time()-float(s.get('last_complete_inventory') or 0)<129600 else 'Overdue'
    health='Healthy' if safe and h.get('pool_health')=='Healthy' else 'Review'
    try:trend=nightly_chart(s)
    except Exception:trend='<p>Nightly history temporarily unavailable.</p>'
    return top+f"""<div id="overview" class="view">{notice}
    <div class="run"><strong>{esc(tag)}</strong><span>{esc(phase) if phase!=tag else esc(s['nightly_policy']['label'])+' local time'}</span><a href="#alerts">{issues} active alerts ↗</a></div>
    <div id="dials">{ring(pct,'processed')}{ring(c['percent'],'verified')}</div>
    <div class="tiles">
    {tile('Storage health',health,str(h.get('pool_disks','—'))+' disks · '+str(h.get('storage_jobs','—'))+' storage jobs','alerts')}
    {tile('Inventory',inv,f"{queue:,} queued · {gaps:,} unresolved",'details')}
    {tile('Monitored data',amount(t['bytes']),f"{t['files']:,} files",'coverage')}
    {tile('Needs baseline',f'{pending:,} files',amount(max(0,t['bytes']-t['baseline_bytes']))+' remaining','coverage')}
    </div>
    {trend}<section class="distribution"><div class="row"><h2>Verification age</h2><a href="#coverage">View coverage →</a></div>
    <div class="bands">{bar}</div><div class="key">{key}</div></section></div>"""

LAYOUT="""
<style>
body.enhanced{max-width:1140px;margin:26px auto 50px;padding:0 26px;color:#162f43;background:#f4f7fa;font:15px/1.5 'Segoe UI',system-ui,sans-serif;font-variant-numeric:tabular-nums}
.enhanced *{box-sizing:border-box}
.enhanced header,.brand,.run,.row,.enhanced nav{display:flex;align-items:center;gap:14px}
.enhanced header,.row{justify-content:space-between}
.enhanced h1{font-size:23px;letter-spacing:-.7px;line-height:1.2;margin:0}
.brand span,.clock,.tile span,.run span,.key{color:#53697c;font-size:13px}
.enhanced nav{margin:18px 0 22px;border-bottom:1px solid #d4dfe7;gap:26px;overflow:auto}
.enhanced a{color:#09685f;text-decoration:none;font-weight:600;font-size:14px}
.enhanced nav a{padding:10px 0;color:#55697c;white-space:nowrap;border-bottom:3px solid transparent}
.enhanced nav a[aria-current]{border-color:#087e70;color:#07665d}
.enhanced nav b{padding:1px 7px;border-radius:8px;background:#dfe8ee;font-size:12px}
.run{margin-bottom:16px;flex-wrap:wrap;gap:10px}
.run strong{background:#e0edf9;padding:4px 12px;border-radius:16px;font-size:13px;color:#245886}
.run a{margin-left:auto}
.notice{display:block;background:#fff1dc;padding:13px 18px;border-left:4px solid #ce6819;margin-bottom:16px;color:#8b3913!important}
.enhanced #target-pace{grid-template-columns:1fr 1fr!important;margin:0!important}
.enhanced #target-pace section,.tile,.distribution,.plain{background:white!important;border:1px solid #dce5eb!important;border-radius:15px;box-shadow:0 3px 7px #123d5705;min-width:0}
.enhanced #target-pace section{padding:22px!important;position:relative}
.enhanced #target-pace h2{color:#425d73!important;font-weight:600;margin-right:92px!important}
.enhanced #target-pace strong{font-size:30px!important;letter-spacing:-1px;margin-bottom:14px!important;margin-right:96px!important}
.dial{position:absolute;right:20px;top:17px;border-radius:50%;width:92px;height:92px;background:conic-gradient(#3269b6 var(--p),#e9eff4 0);padding:8px}
#target-pace section+section .dial{background:conic-gradient(#0c8a76 var(--p),#e9eff4 0)}
.dial div{background:white;border-radius:50%;height:100%;display:grid;align-content:center;text-align:center}
.dial b{font-size:18px;letter-spacing:-.6px}.dial small{font-size:11px;color:#4b6378}
.tiles,.key{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:14px 0}
.tile,.distribution,.plain{padding:18px 20px}
.tile:hover{border-color:#0c8a76!important}
.tile>*{display:block}.tile small{color:#53697c;font-size:13px}.tile b{font-size:22px;letter-spacing:-.6px;margin:3px 0;color:#162f43}.tile span{font-weight:400}
.distribution h2{margin:0;font-size:17px}.bands{display:flex;height:14px;overflow:hidden;border-radius:5px;margin:18px 0}
.key{grid-template-columns:repeat(5,1fr);margin:0}.key i{display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:7px}.key b{display:block;color:#193449;margin-left:16px;font-size:15px}
.enhanced .plain{margin:14px 0}.plain h2{margin:0;font-size:18px}.enhanced .view{overflow-wrap:anywhere}
.enhanced .footer{display:none}.enhanced [hidden]{display:none!important}
@media(max-width:940px){.enhanced #target-pace{grid-template-columns:1fr!important}.tiles,.key{grid-template-columns:1fr 1fr}}
@media(max-width:580px){body.enhanced{padding:0 12px;margin-top:16px}.enhanced header{align-items:start;flex-direction:column;gap:8px}.enhanced nav{gap:15px;margin:8px 0 15px}.enhanced nav a{font-size:13px}.tile{padding:12px}.tile b{font-size:18px}.tiles{gap:8px}.dial{width:74px;height:74px;right:12px;padding:6px}.dial b{font-size:15px}.dial small{font-size:10px}.enhanced #target-pace section{padding:16px!important}.enhanced #target-pace strong{font-size:24px!important;margin-right:72px!important}.row a{font-size:12px}.run a{margin-left:0}.distribution{padding:14px}}
@media(max-width:420px){.enhanced nav{display:grid;grid-template-columns:1fr 1fr;gap:0 12px}.enhanced nav a{padding:7px 0}}
.trend{margin-bottom:14px;font-size:13px;color:#465e73}.trend h2{color:#162f43}
.trend .row,.legend{display:flex;flex-wrap:wrap;gap:5px 16px}.legend{margin:7px 0 20px}
.trend .met{--ink:#128579}.trend .short{--ink:#d77a36}.trend .live{--ink:#3976c6}.trend .unknown{--ink:#e4ebf1}
.legend span+span:before{content:'';display:inline-block;width:10px;height:10px;border-radius:2px;background:var(--ink);margin-right:5px}
.legend .goal:before{border-top:2px dashed #243c59;width:17px;height:3px}
.chart{position:relative;height:136px;margin:0 15px 30px 33px;display:flex;isolation:isolate}
.chart .night{position:relative;flex:1;min-width:0;border:none;padding:0;background:transparent;cursor:pointer;margin:0}
.chart .night i,.chart .unknown:before{content:'';position:absolute;bottom:0;left:13%;width:74%;background:var(--ink);min-height:3px;border-radius:4px 4px 0 0}
.chart .unknown:before{height:100%;background:repeating-linear-gradient(135deg,#edf2f6 0 3px,transparent 3px 6px)}
.night b{position:absolute;left:0;width:100%;border-top:2px dashed #243c59;box-shadow:0 1px #ffffffa6}
.chart .night:is(:hover,:focus-visible,.chosen){outline:2px solid #245ca1;outline-offset:0;background:#3269b60d;z-index:1}
.ticks div{position:absolute;left:0;right:0;border-top:1px solid #e1e8ee;z-index:-1}
.ticks span,.dates span{position:absolute;font-size:11px;white-space:nowrap}.ticks span{right:101%;transform:translateY(-55%)}.dates span{top:104%;transform:translateX(-50%)}
.trend output{font-weight:600;color:#183c57;display:block;min-height:20px}
</style>
<script>
(()=>{
const main=document.querySelector('main'),pace=main.querySelector('#target-pace'),tpl=document.querySelector('#overview-source');
if(!pace||!tpl||!main.querySelector('.alert-toolbar'))return;
const root=tpl.content,home=root.querySelector('#overview'),dials=root.querySelector('#dials');
const sections=pace.querySelectorAll('section');
if(sections.length!==2)return;
sections.forEach(s=>s.append(dials.firstElementChild));dials.replaceWith(pace);
const views=['coverage','alerts','details'].map(id=>{const el=document.createElement('div');el.className='view';el.id=id;root.append(el);return el});
let dest=views[0];
for(const el of [...main.children]){
 if(el.matches('.eyebrow,h1')){el.remove();continue}
 if(el.matches('.alert-toolbar'))dest=views[1];
 if(el.matches('details')&&el.querySelector('summary')?.textContent==='Scan details and history'){dest=views[2];el.open=true}
 if(el.matches('section:not([class])')){el.className='plain';views[2].prepend(el);continue}
 if(el.matches('p')&&dest===views[0]){views[2].append(el);continue}
 dest.append(el)
}
main.append(root);document.body.classList.add('enhanced');
const nights=home.querySelectorAll('.night');
function highlight(button){
 nights.forEach(n=>n.classList.toggle('chosen',n===button));
 home.querySelector('#night-value').textContent=button.getAttribute('aria-label')
}
nights.forEach(n=>['mouseenter','focus','click'].forEach(e=>n.addEventListener(e,()=>highlight(n))));
if(nights.length)highlight(nights[nights.length-1]);
main.querySelectorAll('.control-link').forEach(a=>a.hash='alerts');
main.querySelectorAll('.health-row p').forEach(p=>p.textContent=p.textContent.replace(' See the verification bar above for coverage.',''));
function show(){
 const id=['alerts','details','coverage','overview'].includes(location.hash.slice(1))?location.hash.slice(1):location.search?'alerts':'overview';
 for(const el of [home,...views])el.hidden=el.id!==id;
 main.querySelectorAll('nav a').forEach(a=>{if(a.hash==='#'+id)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')})
}
window.addEventListener('hashchange',()=>{show();scrollTo(0,0)});show()
})();
</script>"""

def report_html(status,*args,**kwargs):
    original=legacy_html(status,*args,**kwargs)
    try:
        extra='<template id="overview-source">'+overview(status)+'</template>'+LAYOUT
        return original.replace('</main>','</main>'+extra,1)
    except Exception:
        return original

class Dashboard:
    def __init__(self,root,runner=None):
        self.root=Path(root).resolve();self.token=secrets.token_urlsafe(32)
        self.guard=threading.Lock();self.runner=runner or self.run_monitor
        self.job=dict(running=False,message='');self.last_recheck=-1e9

    def status(self,archived=False):
        status=load_json(self.root/'Public/status.json')
        with closing(sqlite3.connect((self.root/'Private/notifications.sqlite').as_uri()+'?mode=ro',uri=True,timeout=5)) as db:
            db.row_factory=sqlite3.Row;db.execute('PRAGMA query_only=ON')
            status['alerts']=snapshot(db,archived)
        status['email_enabled']=(self.root/'Private/email.json').exists()
        return status

    def job_status(self):
        with self.guard:return copy.copy(self.job)

    def run_monitor(self):
        before=load_json(self.root/'Public/status.json')['updated_utc']
        command=[sys.executable,'-E','-s','-S','-B',str(self.root/'scanner.py'),'--root',str(self.root),'--mode','monitor']
        result=subprocess.run(command,cwd=self.root,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,timeout=240,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        if result.returncode:raise RuntimeError('Health worker did not complete')
        after=load_json(self.root/'Public/status.json')
        if after['updated_utc']==before:return 'A scan is already active. Its background health checks will update this page.'
        if (after.get('health') or {}).get('safe_to_scan'):
            return 'Health rechecked: checks passed. Resolved alerts have been updated.'
        return 'Health rechecked: scanning remains paused. Review the current issue below.'

    def recheck(self):
        with self.guard:
            if self.job['running']:return dict(message='A health check is already running.')
            if time.monotonic()-self.last_recheck<30:
                raise ValueError('Please wait 30 seconds before requesting another health check.')
            self.last_recheck=time.monotonic();self.job=dict(running=True,message='Rechecking storage health…')
        def work():
            try:message=self.runner()
            except Exception:message='The health recheck did not finish. The existing safety pause is unchanged; review the monitor status.'
            with self.guard:self.job=dict(running=False,message=message)
        threading.Thread(target=work,daemon=True).start()
        return dict(message='Rechecking storage health…')

    def action(self,payload):
        if not isinstance(payload,dict) or not isinstance(payload.get('action'),str):raise ValueError('Invalid action.')
        action=payload['action']
        if action in ('acknowledge','unacknowledge'):
            if set(payload)!={'action','occurrence','revision'} or not re.fullmatch('[0-9a-f]{32}',str(payload['occurrence'])) or not re.fullmatch('[0-9a-f]{64}',str(payload['revision'])):
                raise ValueError('Invalid alert identity.')
        elif action in ('clear_resolved','restore_history','recheck'):
            if set(payload)!={'action'}:raise ValueError('Unexpected action fields.')
        else:raise ValueError('Unknown action.')
        if action=='recheck':return 202,self.recheck()
        box=Outbox(self.root)
        try:
            if action in ('acknowledge','unacknowledge'):
                box.acknowledge(payload['occurrence'],payload['revision'],undo=action=='unacknowledge')
                message='Alert acknowledged. The storage safety checks are unchanged.' if action=='acknowledge' else 'Alert moved back to active alerts.'
            elif action=='clear_resolved':
                count=box.clear_resolved();message=f'Cleared {count} resolved '+('alert' if count==1 else 'alerts')+'. Saved history is still available.'
            else:
                count=box.restore_history();message=f'Restored {count} cleared '+('alert.' if count==1 else 'alerts.')
            box.publish()
        finally:box.close()
        return 200,dict(message=message)


class Server(HTTPServer):
    allow_reuse_address=False
    request_queue_size=8

    def server_bind(self):
        if hasattr(socket,'SO_EXCLUSIVEADDRUSE'):self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        super().server_bind()

    def get_request(self):
        connection,address=super().get_request();connection.settimeout(5)
        return connection,address


class Handler(BaseHTTPRequestHandler):
    server_version='BitrotIntegrity'
    sys_version=''

    def log_message(self,*args):pass

    def reply(self,code,body,kind='application/json; charset=utf-8'):
        data=body.encode('utf-8') if isinstance(body,str) else json.dumps(body).encode('utf-8')
        self.send_response(code)
        for key,value in {'Content-Type':kind,'Content-Length':str(len(data)),'Cache-Control':'no-store',
            'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY',
            'Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"}.items():self.send_header(key,value)
        self.end_headers()
        try:self.wfile.write(data)
        except (BrokenPipeError,ConnectionResetError):pass

    def trusted(self,write=False):
        expected='127.0.0.1:'+str(self.server.server_port)
        if self.client_address[0]!='127.0.0.1' or self.headers.get_all('Host')!=[expected]:return False
        if write:
            if self.headers.get_all('Origin')!=['http://'+expected]:return False
            tokens=self.headers.get_all('X-BitrotIntegrity-Token') or []
            if len(tokens)!=1 or not re.fullmatch('[A-Za-z0-9_-]{43}',tokens[0]) or not secrets.compare_digest(tokens[0],self.server.app.token):return False
            if self.headers.get('Sec-Fetch-Site') not in (None,'same-origin'):return False
        return True

    def do_GET(self):
        if not self.trusted():self.reply(403,dict(message='Use the local status-page address.'));return
        try:
            if self.path in ('/','/?history=all'):
                app=self.server.app
                self.reply(200,report_html(app.status(self.path.endswith('=all')),True,app.token,app.job_status()),'text/html; charset=utf-8')
            elif self.path=='/api/control-status':self.reply(200,self.server.app.job_status())
            else:self.reply(404,dict(message='Page not found.'))
        except Exception:self.reply(503,dict(message='The monitor status is temporarily unavailable. Please refresh.'))

    def do_POST(self):
        if not self.trusted(True):self.reply(403,dict(message='Refresh the local status page before making changes.'));return
        if self.path!='/api/actions':self.reply(404,dict(message='Unknown action endpoint.'));return
        lengths=self.headers.get_all('Content-Length') or []
        if self.headers.get('Transfer-Encoding') or len(lengths)!=1 or not lengths[0].isdigit() or not 0<int(lengths[0])<=4096:
            self.reply(400,dict(message='Invalid request size.'));return
        if self.headers.get('Content-Type')!='application/json':self.reply(415,dict(message='JSON is required.'));return
        try:
            raw=self.rfile.read(int(lengths[0]))
            if len(raw)!=int(lengths[0]):raise ValueError('Incomplete request.')
            code,result=self.server.app.action(json.loads(raw));self.reply(code,result)
        except (ValueError,UnicodeError):self.reply(409,dict(message='The request is invalid or the alert has changed. Refresh the page and try again.'))
        except sqlite3.OperationalError:self.reply(503,dict(message='The monitor is busy saving data. Your action was not confirmed; try again shortly.'))
        except Exception:self.reply(500,dict(message='The action could not be confirmed. Refresh the page before trying again.'))


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--root',required=True,type=Path)
    parser.add_argument('--port',type=int,default=None);args=parser.parse_args()
    if args.port is None:args.port=load_json(args.root/'config.json')['dashboard_port']
    # Migrate once at startup. GET requests subsequently use read-only access.
    box=Outbox(args.root);box.close()
    server=Server(('127.0.0.1',args.port),Handler);server.app=Dashboard(args.root)
    try:server.serve_forever(poll_interval=1)
    finally:server.server_close()


if __name__=='__main__':main()
