"""Read-only Windows I/O helpers. No directory enumeration or raw disk reads."""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import msvcrt
import os
from pathlib import Path
import time

K = C.WinDLL('kernel32', use_last_error=True)
K.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, C.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
K.CreateFileW.restype = W.HANDLE
K.CloseHandle.argtypes = [W.HANDLE]
K.GetFinalPathNameByHandleW.argtypes = [W.HANDLE, W.LPWSTR, W.DWORD, W.DWORD]
K.GetFinalPathNameByHandleW.restype = W.DWORD
K.SetFilePointerEx.argtypes = [W.HANDLE, C.c_longlong, C.c_void_p, W.DWORD]
K.SetFilePointerEx.restype = W.BOOL
K.ReadFile.argtypes = [W.HANDLE, C.c_void_p, W.DWORD, C.POINTER(W.DWORD), C.c_void_p]
K.ReadFile.restype = W.BOOL
K.VirtualAlloc.argtypes = [C.c_void_p, C.c_size_t, W.DWORD, W.DWORD]
K.VirtualAlloc.restype = C.c_void_p
K.VirtualFree.argtypes = [C.c_void_p, C.c_size_t, W.DWORD]
K.GetCurrentProcess.restype = W.HANDLE
K.SetPriorityClass.argtypes = [W.HANDLE, W.DWORD]
K.CreateMutexW.argtypes = [C.c_void_p, W.BOOL, W.LPCWSTR]
K.CreateMutexW.restype = W.HANDLE
K.ReleaseMutex.argtypes = [W.HANDLE]
BAD_HANDLE = C.c_void_p(-1).value
REPARSE = 0x400
ALIGNMENT = 65536
READ_SIZE = 1024 * 1024


class BudgetExpired(Exception):
    pass


class ExcludedPath(Exception):
    pass


class FileBusy(Exception):
    pass


def key(st):
    return '%x:%x:%x' % (st.st_dev, st.st_ino, st.st_birthtime_ns)


def version(st):
    return (st.st_size, st.st_mtime_ns)


def canonical(path):
    return os.path.normcase(os.path.abspath(path)).rstrip('\\/')


def within(path, parent):
    path, parent = canonical(path), canonical(parent)
    return path == parent or path.startswith(parent + os.sep)


def background_mode():
    return bool(K.SetPriorityClass(K.GetCurrentProcess(), 0x00100000))


class SingleInstance:
    def __init__(self, name):
        self.handle = K.CreateMutexW(None, True, name)
        if not self.handle:
            raise C.WinError(C.get_last_error())
        self.acquired = C.get_last_error() != 183
    def close(self):
        if self.acquired:
            K.ReleaseMutex(self.handle)
        K.CloseHandle(self.handle)


def scope(cfg):
    import json
    value=[canonical(cfg['scan_root']),sorted(map(canonical,cfg['exclude']))]
    extensions=sorted(set(x.casefold() for x in cfg.get('exclude_extensions',[])))
    if extensions:value.append(extensions)
    return json.dumps(value)


class Policy:
    def __init__(self, root, excludes, extensions=()):
        self.root = os.path.abspath(root)
        self.excludes = [os.path.abspath(p) for p in excludes]
        self.extensions=set(x.casefold() for x in extensions)
    def allowed(self, path):
        return within(path, self.root) and not any(within(path, p) for p in self.excludes)
    def allowed_file(self, path):
        return self.allowed(path) and os.path.splitext(path)[1].casefold() not in self.extensions
    def check(self, path, directory=False):
        if not (self.allowed(path) if directory else self.allowed_file(path)):
            raise ExcludedPath('Outside the requested scan scope')


class Reader:
    """Locks out writers for one block; bypasses Windows' file-data cache.

    The final opened path is checked before any data read. This also rejects
    an ancestor junction redirected into an excluded folder after discovery.
    """
    def __init__(self, path, policy, directory=False):
        self.fd = None
        self.buffer = None
        self.handle = None
        policy.check(path,directory=directory)
        flags = 0x00200000 | (0x02000000 if directory else 0x28000000)
        share = 3 if directory else 1
        access = 0 if directory else 0x80000000
        extended = '\\\\?\\' + os.path.abspath(path)
        h = K.CreateFileW(extended, access, share, None, 3, flags, None)
        if h == BAD_HANDLE:
            err = C.get_last_error()
            if err in (32, 33):
                raise FileBusy('A writer is using this file')
            raise C.WinError(err)
        self.handle = h
        try:
            self.fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
            self.stat = os.fstat(self.fd)
            if self.stat.st_file_attributes & REPARSE:
                raise ExcludedPath('Reparse points are not scanned')
            buf = C.create_unicode_buffer(32768)
            length = K.GetFinalPathNameByHandleW(h, buf, len(buf), 0)
            if not length or length >= len(buf):
                raise OSError('Could not verify the opened file path')
            final = buf.value
            if final.startswith('\\\\?\\'):
                final = final[4:]
            policy.check(final,directory=directory)
            self.final_path = final
            if not directory:
                self.buffer = K.VirtualAlloc(None, READ_SIZE, 0x3000, 4)
                if not self.buffer:
                    raise MemoryError('Could not allocate an aligned read buffer')
        except BaseException:
            self.close()
            raise
    def close(self):
        if self.buffer:
            K.VirtualFree(self.buffer, 0, 0x8000)
            self.buffer = None
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        elif self.handle:
            K.CloseHandle(self.handle)
        self.handle = None
    def __enter__(self): return self
    def __exit__(self, *args): self.close()
    def digest(self, offset, length, budget):
        if offset % ALIGNMENT:
            raise ValueError('Unaligned block offset')
        if not K.SetFilePointerEx(self.handle, offset, None, 0):
            raise C.WinError(C.get_last_error())
        result = hashlib.sha256()
        remaining = length
        while remaining:
            budget.check()
            request = min(READ_SIZE, ((remaining + ALIGNMENT - 1) // ALIGNMENT) * ALIGNMENT)
            read = W.DWORD()
            if not K.ReadFile(self.handle, self.buffer, request, C.byref(read), None):
                raise C.WinError(C.get_last_error())
            count = min(read.value, remaining)
            if not count:
                raise OSError('Unexpected end of file during verification')
            result.update(C.string_at(self.buffer, count))
            remaining -= count
            budget.account(read.value)
        if key(os.fstat(self.fd)) != key(self.stat) or version(os.fstat(self.fd)) != version(self.stat):
            raise FileBusy('File changed during the read')
        return result.hexdigest()


class LoadGate:
    """Optional low-cost PDH sampling. Slow/queued disk I/O pauses this reader."""
    def __init__(self, drive):
        self.available = False
        self.query = W.HANDLE()
        self.handles = []
        self.last = 0.0
        self.busy = False
        try:
            self.pdh = C.WinDLL('pdh')
            self.pdh.PdhOpenQueryW.argtypes = [W.LPCWSTR, C.c_size_t, C.POINTER(W.HANDLE)]
            self.pdh.PdhAddEnglishCounterW.argtypes = [W.HANDLE, W.LPCWSTR, C.c_size_t, C.POINTER(W.HANDLE)]
            self.pdh.PdhCollectQueryData.argtypes = [W.HANDLE]
            self.pdh.PdhCloseQuery.argtypes = [W.HANDLE]
            if self.pdh.PdhOpenQueryW(None, 0, C.byref(self.query)):
                return
            for counter in ('Avg. Disk sec/Transfer', 'Current Disk Queue Length'):
                handle = W.HANDLE()
                path = '\\LogicalDisk(' + drive + ')\\' + counter
                if self.pdh.PdhAddEnglishCounterW(self.query, path, 0, C.byref(handle)):
                    return
                self.handles.append(handle)
            self.available = self.pdh.PdhCollectQueryData(self.query) == 0
        except OSError:
            pass
    def is_busy(self):
        if not self.available:
            return False
        if time.monotonic() - self.last < 2:
            return self.busy
        self.last = time.monotonic()
        class Value(C.Structure):
            _fields_ = [('status', W.DWORD), ('value', C.c_double)]
        try:
            if self.pdh.PdhCollectQueryData(self.query):
                return False
            values = []
            self.pdh.PdhGetFormattedCounterValue.argtypes = [W.HANDLE, W.DWORD, C.c_void_p, C.POINTER(Value)]
            for handle in self.handles:
                value = Value()
                rc = self.pdh.PdhGetFormattedCounterValue(handle, 0x200, None, C.byref(value))
                if rc or value.status not in (0, 1):
                    return False
                values.append(value.value)
            self.busy = values[0] > 0.050 and values[1] >= 4
            return self.busy
        except OSError:
            return False
    def close(self):
        if self.query:
            self.pdh.PdhCloseQuery(self.query)


class Budget:
    def __init__(self, seconds, bytes_per_second=100_000_000, gate=None, stop_check=None):
        self.deadline = time.monotonic() + seconds
        self.rate = bytes_per_second
        self.gate = gate
        self.bytes = 0
        self.next_read = time.monotonic()
        self.paused = 0.0
        self.stop_check = stop_check
    def check(self):
        while True:
            now = time.monotonic()
            if now >= self.deadline or (self.stop_check and self.stop_check()):
                raise BudgetExpired()
            if not self.gate or not self.gate.is_busy():
                return
            delay = min(1.0, self.deadline - now)
            time.sleep(delay)
            self.paused += delay
    def account(self, count):
        self.bytes += count
        if self.rate:
            # Include time already spent reading/hashing in the rate budget.
            # The old formula added the full transfer allowance after I/O.
            self.next_read = max(self.next_read + count / self.rate, time.monotonic())
            delay = self.next_read - time.monotonic()
            if time.monotonic() + delay >= self.deadline:
                raise BudgetExpired()
            if delay > 0:
                time.sleep(delay)
        self.check()


if __name__ == '__main__':
    import sys
    if len(sys.argv) == 3 and sys.argv[1] == '--volume-serial':
        print(os.stat(sys.argv[2]).st_dev)
    else:
        raise SystemExit('Expected --volume-serial followed by a drive root')
