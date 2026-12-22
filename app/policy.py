"""Validated nightly schedule shared by the scanner and installer helper."""
import datetime as dt


def nightly(cfg):
    start=int(cfg.get('scan_start_hour',3));end=int(cfg.get('scan_end_hour',5))
    rate=int(cfg.get('bytes_per_second',100_000_000))
    if not 0<=start<end<=24 or not 0<rate<=1_000_000_000:
        raise ValueError('Invalid nightly hours or read ceiling')
    return dict(start_hour=start,end_hour=end,hours=end-start,bytes_per_second=rate,
        background_io=bool(cfg.get('background_io',True)),
        pause_when_busy=bool(cfg.get('pause_when_busy',True)),
        label=f'{start:02d}:00–{end:02d}:00')


def window_end(policy,now):
    if not policy['start_hour']<=now.hour<policy['end_hour']:return None
    midnight=now.replace(hour=0,minute=0,second=0,microsecond=0)
    return midnight+dt.timedelta(hours=policy['end_hour'])


def recovery_deadline(policy,started):
    """Allow through the next full nightly window plus one monitor interval."""
    first_day=dt.datetime.fromtimestamp(started).replace(hour=0,minute=0,second=0,microsecond=0)
    return (first_day+dt.timedelta(days=1,hours=policy['end_hour'],minutes=15)).timestamp()
