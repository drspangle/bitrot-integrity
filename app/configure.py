"""Validate operator inputs and combine them with locally discovered identity."""
import datetime as dt
import os
from pathlib import Path
import re
import sys
import time

import native
from notifications import load_json, write_json
from policy import nightly


def local(value, directory=False):
    if not isinstance(value, str) or not re.match(r'^[a-zA-Z]:[\\/]', value):
        raise ValueError('Use an absolute, local drive path')
    if any(c in value[2:] for c in '*?:"<>|') or '..' in Path(value).parts:
        raise ValueError('Invalid path component')
    p = Path(value)
    for part in (p, *p.parents):
        if part.exists() and part.lstat().st_file_attributes & native.REPARSE:
            raise ValueError('Linked paths are not supported')
    if directory and not p.is_dir():
        raise ValueError('Directory must already exist')
    return p


def configure(cfg, identity, install):
    limits = dict(scan_start_hour=(0,22), scan_end_hour=(1,23),
                  verification_days=(3,365), bytes_per_second=(1,1_000_000_000),
                  inventory_workers=(1,16), initial_workers=(1,16),
                  quiet_seconds=(0,2592000), backup_keep=(1,365),
                  dashboard_port=(1024,65535))
    flags = {'background_io','pause_when_busy'}
    fields = set(limits) | flags | {'scan_root','exclude','exclude_extensions','independent_backup_dir'}
    if set(cfg) != fields:
        raise ValueError('Use the fields from settings.example.json')
    for k,(low,high) in limits.items():
        if type(cfg[k]) is not int or not low <= cfg[k] <= high:
            raise ValueError(f'{k} must be an integer between {low} and {high}')
    if any(type(cfg[k]) is not bool for k in flags):
        raise ValueError('Use true/false for scheduling flags')
    nightly(cfg)
    base=local(cfg['scan_root'],True)
    if base.drive.lower()==os.environ['SystemDrive'].lower() and base==Path(base.anchor):
        raise ValueError('Choose a data folder instead of the full system drive')
    if native.within(install,base) or native.within(base,install):
        raise ValueError('Keep program state separate from monitored files')
    if not isinstance(cfg['exclude'],list) or not isinstance(cfg['exclude_extensions'],list):
        raise ValueError('Exclusions must be lists')
    if any(not re.fullmatch(r'\.[^\\/.*?\s]+',item) for item in cfg['exclude_extensions']):
        raise ValueError('Every extension needs a leading dot and no wildcard')
    excluded=[]
    for value in cfg['exclude']:
        item=local(value)
        if not native.within(item,base) or item==base:
            raise ValueError('Exclusions must be strictly inside the monitored path')
        excluded.append(str(item))
    if base==Path(base.anchor):
        excluded.extend(str(base/name) for name in ('$RECYCLE.BIN','System Volume Information'))
    if cfg['independent_backup_dir'] is not None:
        dest=local(cfg['independent_backup_dir'],True)
        if dest==Path(dest.anchor) or native.within(base,dest) or native.within(dest,install):
            raise ValueError('Choose a dedicated backup subfolder outside the app')
        if native.within(dest,base):
            excluded.append(str(dest))
        cfg.update(backup_serial=dest.stat().st_dev,independent_backup_dir=str(dest))
    now=time.time()
    cfg.update(identity)
    cfg.update(scan_root=str(base),exclude=sorted(set(excluded)),volume_serial=base.stat().st_dev,
               block_bytes=64*1024*1024,installed_epoch=now,
               installed_utc=dt.datetime.fromtimestamp(now,dt.timezone.utc).isoformat())
    return cfg


if __name__=='__main__':
    if sys.version_info < (3,12) or sys.maxsize<=2**32:
        raise SystemExit('Requires 64-bit CPython 3.12 or later')
    settings,metadata,target=map(Path,sys.argv[1:])
    cfg=configure(load_json(settings),load_json(metadata),target)
    if (target/'config.json').exists():
        raise SystemExit('Refusing to replace an existing configuration')
    write_json(target/'config.json',cfg)
