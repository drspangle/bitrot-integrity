"""Bounded retries for unavailable health queries; confirmed faults stay urgent."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

RETRY_DELAYS=(10,30)
MAX_SECONDS=150
ATTEMPT_TIMEOUT=90


def stamp():return dt.datetime.now(dt.timezone.utc).isoformat()


def failed(reason,kind):
    return dict(query_ok=False,safe_to_scan=False,confirmed_problems=[],
                problems=[reason],query_error_type=kind,checked_utc=stamp())


def query_once(root,timeout):
    ps=Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    try:
        completed=subprocess.run([str(ps),'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
            '-File',str(Path(root)/'Read-StorageHealth.ps1'),'-InstallRoot',str(root)],
            capture_output=True,timeout=timeout,creationflags=subprocess.CREATE_NO_WINDOW)
    except subprocess.TimeoutExpired:
        return failed('Windows storage health query timed out.','TimeoutExpired')
    except OSError as exc:
        return failed('Windows storage health query could not start: '+type(exc).__name__,type(exc).__name__)
    if completed.returncode:
        return failed('Windows storage health query exited with code '+str(completed.returncode)+'.','QueryProcessExit')
    try:return json.loads(completed.stdout.decode('utf-8-sig'))
    except (ValueError,UnicodeError):
        return failed('Windows storage health query returned an unreadable response.','InvalidResponse')


def validate(result):
    if (not isinstance(result,dict) or type(result.get('query_ok')) is not bool
            or type(result.get('safe_to_scan')) is not bool
            or not isinstance(result.get('problems'),list)
            or not all(isinstance(p,str) for p in result['problems'])
            or not isinstance(result.get('confirmed_problems',[]),list)
            or not all(isinstance(p,str) for p in result.get('confirmed_problems',[]))):
        return failed('Windows storage health query returned an incomplete response.','InvalidResponse')
    result=dict(result)
    if not result['query_ok'] or result['problems'] or result.get('confirmed_problems'):
        result['safe_to_scan']=False
    return result


def record_retry(root,result,attempts):
    # Retain a small local history without adding resolved incidents to the
    # email outbox. The worker mutex serializes these writes.
    path=Path(root)/'Private'/'health-retries.json'
    if path.exists():
        history=json.loads(path.read_text(encoding='utf-8-sig'))
        if not isinstance(history,list):raise ValueError('Health retry history is not a list')
    else:history=[]
    history.append(dict(checked_utc=result['checked_utc'],query_ok=result['query_ok'],
        safe_to_scan=result['safe_to_scan'],recovered_after_retry=result['recovered_after_retry'],
        recovered_utc=result['checked_utc'] if result['query_ok'] and result['safe_to_scan'] else None,
        elapsed_seconds=result['query_elapsed_seconds'],problems=result['problems'],attempts=attempts))
    temp=path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
    try:
        temp.write_text(json.dumps(history[-50:],indent=2),encoding='utf-8')
        temp.replace(path)
    finally:temp.unlink(missing_ok=True)


def record_recovery(root,result):
    if not result.get('query_ok') or not result.get('safe_to_scan'):return
    path=Path(root)/'Private'/'health-retries.json'
    if not path.exists():return
    history=json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(history,list):raise ValueError('Health retry history is not a list')
    changed=False
    for item in history:
        if (not item.get('recovered_utc') and not (item.get('query_ok') and item.get('safe_to_scan'))
                and dt.datetime.fromisoformat(item['checked_utc'])<dt.datetime.fromisoformat(result['checked_utc'])):
            item['recovered_utc']=result['checked_utc'];changed=True
    if not changed:return
    temp=path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
    try:
        temp.write_text(json.dumps(history[-50:],indent=2),encoding='utf-8');temp.replace(path)
    finally:temp.unlink(missing_ok=True)


def check(root,query=None,sleep=None,clock=None):
    query=query_once if query is None else query
    sleep=time.sleep if sleep is None else sleep
    clock=time.monotonic if clock is None else clock
    started=clock();deadline=started+MAX_SECONDS;attempts=[]
    result=failed('Windows storage health could not be verified.','NoResponse')
    for index in range(len(RETRY_DELAYS)+1):
        if index:
            delay=RETRY_DELAYS[index-1]
            if deadline-clock()<=delay:break
            sleep(delay)
        remaining=deadline-clock()
        if remaining<=0:break
        result=validate(query(root,min(ATTEMPT_TIMEOUT,remaining)))
        attempts.append(dict(attempt=index+1,checked_utc=result.get('checked_utc',stamp()),
            query_ok=result['query_ok'],safe_to_scan=result['safe_to_scan'],
            problems=list(result['problems']),query_error_type=result.get('query_error_type'),
            query_error_stage=result.get('query_error_stage')))
        # A completed query reporting an unhealthy pool/disk, wrong identity,
        # storage events or maintenance is authoritative. A partial query that
        # already found a real fault must also alert without waiting.
        if result['query_ok'] or result.get('confirmed_problems'):break
    elapsed=max(0,clock()-started)
    result.update(query_attempts=len(attempts),query_elapsed_seconds=round(elapsed,3),
        recovered_after_retry=len(attempts)>1 and result['query_ok'] and result['safe_to_scan'],
        retry_delays_seconds=list(RETRY_DELAYS),retry_max_seconds=MAX_SECONDS)
    result.setdefault('checked_utc',stamp())
    if not result['query_ok'] and not result.get('confirmed_problems'):
        result['problems']=result['problems']+[
            'Health verification remained unavailable after '+str(len(attempts))+
            ' attempts over '+str(round(elapsed))+' seconds. File scanning stays paused until a check succeeds.']
    if any(not attempt['query_ok'] for attempt in attempts):
        try:record_retry(root,result,attempts)
        except (OSError,ValueError) as exc:
            # Failure to write this supplemental history must not erase a
            # confirmed storage fault or change the safe-to-scan decision.
            result['retry_history_error']=type(exc).__name__
    if result['query_ok'] and result['safe_to_scan']:
        try:record_recovery(root,result)
        except (OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
            result['retry_history_error']=type(exc).__name__
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--root',type=Path,required=True)
    args=parser.parse_args();print(json.dumps(check(args.root)))
