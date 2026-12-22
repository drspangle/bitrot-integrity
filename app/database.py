"""Serialize local SQLite writers without serializing file reads or hashing.

Each worker retains its own connection. A lock shared by connections to the
same database covers only a transaction (including its commit), so worker
threads do not compete against SQLite's busy timeout. Separate databases have
separate locks. The existing process mutex still excludes overlapping tasks.
"""
import os
import sqlite3
import threading

_registry_guard=threading.Lock()
_writers={}


def writer_lock(path):
    key=os.path.normcase(os.path.abspath(path))
    with _registry_guard:
        return _writers.setdefault(key,threading.RLock())


class Connection(sqlite3.Connection):
    def __enter__(self):
        self.writer.acquire()
        try:
            if self.in_transaction:
                raise RuntimeError('Unexpected nested or uncommitted database transaction')
            # Reserve the writer before transactional reads, avoiding a stale
            # read snapshot being upgraded after another connection commits.
            self.execute('BEGIN IMMEDIATE')
            return self
        except BaseException:
            self.writer.release()
            raise

    def __exit__(self,*args):
        try:
            return super().__exit__(*args)
        finally:
            self.writer.release()

    def executescript(self,script):
        with self.writer:
            return super().executescript(script)


def connect(path):
    lock=writer_lock(path)
    with lock:
        db=sqlite3.connect(path,timeout=30,factory=Connection)
        db.writer=lock
        try:
            db.row_factory=sqlite3.Row
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA foreign_keys=ON')
            return db
        except BaseException:
            db.close()
            raise
