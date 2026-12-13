"""Customer opt-in, macOS only. Read executable identity, never command lines or secrets."""
import asyncio
import ctypes as ct
import os
from pathlib import Path
import signal
import sys
import time


class BSDInfo(ct.Structure):
    # XNU bsd/sys/proc_info.h, PROC_PIDTBSDINFO. Reject unknown layouts.
    _fields_ = [('flags',ct.c_uint32*3), ('pid',ct.c_uint32), ('ppid',ct.c_uint32),
                ('uid',ct.c_uint32), ('gid',ct.c_uint32), ('ruid',ct.c_uint32),
                ('rest',ct.c_uint32*4), ('names',ct.c_char*48), ('fields',ct.c_uint32*6),
                ('start',ct.c_uint64), ('usec',ct.c_uint64)]


class MacProcesses:
    def __init__(self):
        if sys.platform != 'darwin' or os.getuid() == 0 or os.geteuid() != os.getuid():
            raise OSError('standard macOS account required')
        self.uid = os.getuid()
        self.lib = ct.CDLL('/usr/lib/libproc.dylib')
        self.lib.proc_listpids.argtypes = [ct.c_uint32,ct.c_uint32,ct.c_void_p,ct.c_int]
        self.lib.proc_pidinfo.argtypes = [ct.c_int,ct.c_int,ct.c_uint64,ct.c_void_p,ct.c_int]
        self.lib.proc_pidpath.argtypes = [ct.c_int,ct.c_void_p,ct.c_uint32]
        if not self.identity(os.getpid()):
            raise OSError('unrecognized process metadata')

    def pids(self):
        # PROC_UID_ONLY. Never scan another user's arguments, environment or open files.
        size = 2048
        while size <= 131072:
            buf = (ct.c_int * size)()
            count = self.lib.proc_listpids(4,self.uid,buf,ct.sizeof(buf))
            if count <= 0 or count % ct.sizeof(ct.c_int):
                raise OSError('process inventory unavailable')
            if count < ct.sizeof(buf):
                return [p for p in buf[:count//ct.sizeof(ct.c_int)] if p>1 and p!=os.getpid()]
            size *= 2
        raise OSError('process inventory too large')

    def identity(self, pid):
        info = BSDInfo()
        if self.lib.proc_pidinfo(pid,3,0,ct.byref(info),ct.sizeof(info)) != ct.sizeof(info):
            return None
        if info.pid != pid or info.uid != self.uid or info.ruid != self.uid or not info.start:
            return None
        return (pid, info.start, info.usec)

    def path(self, pid):
        buf = ct.create_string_buffer(4096)
        if self.lib.proc_pidpath(pid,buf,ct.sizeof(buf)) <= 0:
            return None
        return os.fsdecode(buf.value)

    def terminate(self, pid):
        if pid > 1 and pid != os.getpid():
            os.kill(pid, signal.SIGTERM)


def clash_path(c, value):
    p = Path(value)
    c.require(p.is_absolute() and p.is_file(), 'MAC_WATCH_NEEDS_CLASH_APP_EXECUTABLE')
    p = p.resolve(strict=True)
    c.require(p.parts[-3:-1] == ('Contents','MacOS') and len(p.parts) >= 5
              and p.parts[-4].lower().endswith('.app')
              and any(x in p.parts[-4].lower() for x in ('clash','mihomo')),
              'MAC_WATCH_NEEDS_CLASH_APP_EXECUTABLE')
    return str(p)


class Watch:
    def __init__(self, processes, guard, digest):
        self.ps = processes
        self.guard = guard
        self.digest = digest
        self.gui = guard.plan['mac_clash']
        self.cached = None
        self.approved = {a['path']:a for a in guard.plan['apps']}
        self.verified = {}
        self.last_request = {}

    def inspect(self):
        if self.cached and self.ps.identity(self.cached[0]) == self.cached and self.ps.path(self.cached[0]) == self.gui:
            if not self.guard.blocked:
                return True, []
        self.cached = None
        candidates = []
        for pid in self.ps.pids():
            path = self.ps.path(pid)
            if path != self.gui and path not in self.approved:
                continue
            identity = self.ps.identity(pid)
            if not identity or self.ps.path(pid) != path:
                continue
            if path == self.gui:
                self.cached = identity
            else:
                candidates.append((identity,path))
        return bool(self.cached), candidates

    def close(self, candidates):
        now = time.monotonic()
        self.last_request = {k:v for k,v in self.last_request.items() if now-v < 4}
        for identity, path in candidates:
            if not self.guard.blocked:
                return
            app = self.approved.get(path)
            if app is None or path == self.gui or identity in self.last_request:
                continue
            try:
                p = Path(path)
                stat = p.stat()
                key = (stat.st_dev,stat.st_ino,stat.st_size,stat.st_mtime_ns,stat.st_ctime_ns)
                if self.verified.get(path) != key:
                    if self.digest(p) != app['sha256']:
                        continue
                    self.verified[path] = key
                pid = identity[0]
                if (self.ps.path(pid)==path and self.ps.identity(pid)==identity and self.guard.blocked):
                    self.ps.terminate(pid)
                    self.last_request[identity] = now
            except OSError:
                continue

    async def run(self):
        while True:
            previous = self.cached
            try:
                alive, candidates = await asyncio.to_thread(self.inspect)
            except OSError:
                alive, candidates = False, []
            if previous and alive and self.cached != previous:
                # Rapid replacement still needs a fresh exit verification.
                self.guard.set_clash(False)
            self.guard.set_clash(alive)
            if self.guard.blocked and candidates:
                await asyncio.to_thread(self.close,candidates)
            await asyncio.sleep(1)
