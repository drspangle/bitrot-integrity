"""Quiet-period policy for ordinary and future-dated file versions."""
import datetime as dt
import time


def ready_at(row,quiet,now):
    modified=row['mtime']/1e9
    if modified<=now:return modified+quiet
    observed=float(row['observed_since'])
    # A future date cannot measure elapsed stability. Use the first observation
    # of this exact size/mtime version instead; source timestamps are untouched.
    return (observed if 0<observed<=now else now)+quiet


def migrate(db,quiet,now=None):
    now=time.time() if now is None else now
    with db:
        columns={row[1] for row in db.execute('PRAGMA table_info(files)')}
        if 'observed_since' not in columns:
            db.execute('ALTER TABLE files ADD COLUMN observed_since REAL NOT NULL DEFAULT 0')
        if db.execute("SELECT 1 FROM state WHERE key='stability_policy_v1'").fetchone():return
        finished=db.execute("SELECT value FROM state WHERE key='initial_finished_utc'").fetchone()
        state=db.execute("SELECT value FROM state WHERE key='initial_state'").fetchone()
        initial_finished=0
        if finished and state and state[0]=='complete':
            try:initial_finished=dt.datetime.fromisoformat(finished[0]).timestamp()
            except (ValueError,TypeError):pass
        future=db.execute('SELECT id,generation,mtime,next_due FROM files WHERE mtime>?',(int(now*1e9),)).fetchall()
        for row in future:
            observed=now
            changed=db.execute('SELECT changed FROM versions WHERE file_id=? AND generation=?',
                               (row['id'],row['generation']-1)).fetchone()
            if changed and 0<float(changed[0])<=now:
                observed=float(changed[0])
            elif row['generation']==1 and 0<initial_finished<=now and db.execute(
                    'SELECT 1 FROM initial_queue WHERE file_id=?',(row['id'],)).fetchone():
                # The completed cohort proves this unchanged generation was
                # inventoried no later than the initial pass's completion.
                observed=initial_finished
            due=observed+quiet
            next_due=due if row['next_due']>now+max(quiet,3600) else row['next_due']
            db.execute('UPDATE files SET observed_since=?,next_due=? WHERE id=?',
                       (observed,next_due,row['id']))
        db.execute("INSERT INTO state VALUES('stability_policy_v1','1')")
