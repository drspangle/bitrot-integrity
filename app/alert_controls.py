"""Presentation for local alert controls; no scan or database mutations."""
import html

LOCAL_URL='http://127.0.0.1:8765/'
CSS='''
.alert-toolbar{background:white;border:1px solid #dce5ed;border-radius:14px;padding:18px 22px;margin:22px 0}.alert-toolbar h2{font-size:18px}.alert-toolbar p,.acknowledged p{font-size:13px}.control-buttons{display:flex;flex-wrap:wrap;align-items:center;gap:10px}.control-buttons button,.alert-button,.control-link{font:600 13px system-ui;border:1px solid #b9cbdc;border-radius:8px;padding:9px 13px;background:#fff;color:#245584;cursor:pointer;text-decoration:none}.control-buttons button:hover,.alert-button:hover,.control-link:hover{background:#edf4fc}button:disabled{opacity:.6;cursor:wait}.control-buttons button:focus-visible,.alert-button:focus-visible,.control-link:focus-visible{outline:3px solid #2866c5;outline-offset:3px}.control-message{min-height:20px;color:#245584;margin:12px 0 0!important}.control-message.error{color:#a32626}.acknowledged article{background:#f1f5f8;border-left-color:#7890a4}.pause-notice{border:1px solid #e8c893;background:#fff7e9;border-radius:10px;padding:14px 18px;margin:16px 0;font-size:14px}
'''


def button(action,label,row=None):
    attrs=' data-action="'+action+'"'
    if row:
        for key in ('occurrence','revision'):
            attrs+=' data-'+key+'="'+html.escape(str(row[key]),quote=True)+'"'
    return '<button type="button" class="alert-button"'+attrs+'>'+html.escape(label)+'</button>'


def toolbar(status,interactive=False,token='',recheck=None):
    if not interactive:
        return '<section class="alert-toolbar"><a class="control-link" href="'+status.get('dashboard_url',LOCAL_URL)+'">Open interactive status page</a><p>Acknowledge alerts, clear resolved alerts, or recheck health.</p></section>'
    alerts=status['alerts'];archived=alerts.get('archived_count',0);recheck=recheck or {}
    text='<section class="alert-toolbar" data-control-token="'+html.escape(token,quote=True)+'"><h2>Manage alerts</h2><div class="control-buttons">'
    text+=button('clear_resolved','Clear resolved alerts')+button('recheck','Recheck health')
    if alerts.get('showing_archived'):
        text+='<a class="control-link" href="/">Hide cleared alerts</a>'
        if archived:text+=button('restore_history','Restore cleared alerts')
    elif archived:text+='<a class="control-link" href="/?history=all">Show cleared alerts ('+str(archived)+')</a>'
    text+='</div><p>Clear removes resolved alerts from this view and keeps their history available. Acknowledge moves reviewed alerts below; it does not clear a storage fault or change saved checksums.</p>'
    message=recheck.get('message','')
    text+='<p id="control-message" class="control-message" role="status" aria-live="polite" data-running="'+('true' if recheck.get('running') else 'false')+'">'+html.escape(message)+'</p></section>'
    return text


def incidents(status,interactive=False):
    active=status['alerts']['incidents'];unread=[];reviewed=[]
    for row in active:
        acknowledged=row.get('acknowledged') is not None
        item='<article><h3>'+html.escape(row['title'])+'</h3><pre>'+html.escape(row['body'])+'</pre>'
        if acknowledged:item+='<p>Acknowledged. Recovery has not yet been confirmed.</p>'
        if interactive:item+=button('unacknowledge' if acknowledged else 'acknowledge','Move back to active alerts' if acknowledged else 'Acknowledge',row)
        item+='</article>'
        (reviewed if acknowledged else unread).append(item)
    result=''.join(unread)
    if not unread:
        label='No unacknowledged alerts.' if reviewed else 'No active alerts. See the verification bar above for coverage.'
        result='<div class="health-row"><p>'+label+'</p></div>'
    health=status.get('health') or {}
    if health.get('safe_to_scan') is False:
        result+='<p class="pause-notice"><strong>Scanning remains paused.</strong> Storage health checks must pass before scanning can resume.'
        if health.get('event_hold_until_utc'):
            when=html.escape(health['event_hold_until_utc'],quote=True)
            result+=' The current storage-warning hold lasts until at least <time datetime="'+when+'">'+when+'</time>, if no new warnings occur.'
        result+='</p>'
    if reviewed:result+='<details class="acknowledged"><summary>Acknowledged issues ('+str(len(reviewed))+')</summary>'+''.join(reviewed)+'</details>'
    return result


SCRIPT='''
<script>
(function(){
 const toolbar=document.querySelector('[data-control-token]');if(!toolbar)return;
 const message=document.getElementById('control-message');
 function say(text,error){message.textContent=text;message.classList.toggle('error',!!error);}
 let saved=sessionStorage.getItem('integrity-action-message');
 if(saved){say(saved,false);sessionStorage.removeItem('integrity-action-message');}
 async function poll(){
   const button=document.querySelector('[data-action="recheck"]');button.disabled=true;
   try{
     for(let i=0;i<90;i++){
       await new Promise(r=>setTimeout(r,2000));
       const response=await fetch('/api/control-status',{cache:'no-store'});
       if(!response.ok)throw Error('The status service could not be reached. Refresh to try again.');
       const state=await response.json();say(state.message,false);
       if(!state.running){sessionStorage.setItem('integrity-action-message',state.message);location.reload();return;}
     }
     say('The health check is still finishing. This page will refresh automatically.',false);
   }catch(error){say(error.message,true);button.disabled=false;}
 }
 document.querySelectorAll('button[data-action]').forEach(function(button){
   button.addEventListener('click',async function(){
     button.disabled=true;
     const body={action:button.dataset.action};
     if(button.dataset.occurrence){body.occurrence=button.dataset.occurrence;body.revision=button.dataset.revision;}
     try{
       const response=await fetch('/api/actions',{method:'POST',headers:{'Content-Type':'application/json','X-BitrotIntegrity-Token':toolbar.dataset.controlToken},body:JSON.stringify(body)});
       const result=await response.json();if(!response.ok)throw Error(result.message||'The action could not be completed.');
       say(result.message,false);
       if(response.status===202){poll();return;}
       sessionStorage.setItem('integrity-action-message',result.message);location.reload();
     }catch(error){say(error.message,true);button.disabled=false;}
   });
 });
 if(message.dataset.running==='true')poll();
})();
</script>
'''
