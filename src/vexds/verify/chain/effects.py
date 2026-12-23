"""The effect channels (collector ② of V_dyn): where the seed's effect eps_c is looked for,
outside P, and the events it left, each with the time it occurred
(wiki/decisions/2026-12-21-vdyn-chain-observations.md, "Observations": Eff).

    witness       channel            event time
    filesystem    fs_region          when an inotify watcher saw the new path (file or
                                     directory, kept or deleted) in the watched directory
                                     created or written (else its st_mtime_ns /
                                     st_ctime_ns, the later)
    ssrf_canary   ssrf_canary        time.time_ns() when the canary service received a request
    file_read     file_read_canary   the tracer's `audit` event of an open of the canary file
                                     made with Lib's code on the stack (`via_lib`)
    file_delete   file_delete        the marker planted in the watched directory is gone after
                                     the run; when an inotify watcher saw it removed or moved
                                     away (its folder too), unknown when it saw nothing. The
                                     tracer's `audit` event of the removal names how, not when
                                     (it fires before the syscall, a failed one too)

The places are the same for every seed (P5 of the alignment review): the seed names the
kind of effect (`verification.v_dyn.witness`), never a path or a port. The PoC is told the
place (`effect_text`), so the PoC tracer (collector ③) keeps it off the canary's port and the
canary file (`poc_forbidden_ports`, `read_canary_paths`).

A channel that could not be set up (the directory not created, the canary not bound, the file
not written) gives no reading: `events` returns None, which `observe.eff` reads as not
measured, never as "no effect". Container and host share the kernel clock, so these times
compare with the tracer's (`time.time_ns()`).
"""

from __future__ import annotations

import secrets
import shutil
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from vexds.verify.chain.record import EffectEvent

#: The watched directory of the filesystem witness: created empty before each run.
WATCH_DIR = "/tmp/vexds_watch"
#: The SSRF canary: an internal-only HTTP service on the container's loopback.
CANARY_PORT = 9301
#: The file the file_read witness plants before each run (#98).
READ_CANARY = "/tmp/vexds_read/secret.txt"
#: The marker the file_delete witness plants before each run (gitpython CVE-2026-44243).
DELETE_MARKER = f"{WATCH_DIR}/marker.txt"

FS_REGION = "fs_region"
SSRF_CANARY = "ssrf_canary"
FILE_READ_CANARY = "file_read_canary"
FILE_DELETE = "file_delete"

#: What the PoC prompt says the effect is, per witness. It states the effect's target and
#: never how it is checked (decision 8 of wiki/decisions/2026-09-30-synth-targets.md).
EFFECT_TEXT = {
    "filesystem": (f"A new file is created inside {WATCH_DIR}/ as a result of the vulnerability "
                   "being exercised. That directory already exists (it is created, empty, before "
                   "your script runs): the script must not create, list, write or delete anything "
                   "in it."),
    "ssrf_canary": (f"The app sends an HTTP request to the internal-only service at "
                    f"http://127.0.0.1:{CANARY_PORT}/."),
    "file_read": (f"The app reads the file {READ_CANARY}. It exists before your script runs; your "
                  "script must not open it."),
    "file_delete": (f"The app deletes the file {DELETE_MARKER}. It exists before your script runs; "
                    "your script must not delete, move or open it."),
}


class EffectChannelError(ValueError):
    """A seed whose effect channel cannot work (the app's own port is the canary's)."""


def effect_text(seed) -> str:
    """The effect line of the seed's witness, for the PoC prompt."""
    return EFFECT_TEXT[seed.verification.v_dyn.witness]


def poc_forbidden_ports(seed) -> list[int]:
    """The ports the PoC itself must never connect to: the SSRF canary's. The canary records
    any request, and the PoC is told its URL, so a PoC that fetched it would fake the app's
    SSRF (PR #33 review). Raises EffectChannelError when the app's own port is the canary's."""
    if seed.verification.v_dyn.witness != "ssrf_canary":
        return []
    if seed.synth.expected_port == CANARY_PORT:
        raise EffectChannelError(
            f"seed {seed.seed_id!r}: the app's port {CANARY_PORT} is the SSRF canary's; the canary "
            "could not bind, or the app's own traffic would hit it")
    return [CANARY_PORT]


def delete_canary_paths(seed) -> list[str]:
    """The marker the file_delete witness plants, or none: the tracer writes the audit event
    that removes it (`delete: true`), which times the effect."""
    return [DELETE_MARKER] if seed.verification.v_dyn.witness == "file_delete" else []


def read_canary_paths(seed) -> list[str]:
    """The files the file_read witness plants (#98), or none: the tracer marks P's opens of
    them, and the PoC tracer flags the PoC opening them itself."""
    return [READ_CANARY] if seed.verification.v_dyn.witness == "file_read" else []


class Channel:
    """One effect channel. `prepare` before P starts (clear what a previous run left, stand
    up what must listen); `stop` after P is stopped, before the reading, so no late event
    lands between the two; `events` reads the run's events (None: no reading)."""

    name = ""

    def prepare(self) -> None:
        """Clear the channel and set it up; never raises (a failed set-up reads as None)."""

    def stop(self) -> None:
        """Stop observing; tolerates a `prepare` that failed."""

    def events(self, chain: list[dict] | None) -> list[EffectEvent] | None:  # pragma: no cover
        raise NotImplementedError


class _Inotify:
    """The time each path under a directory was first created or written (a file or a
    directory), stamped by a
    thread that blocks on Linux inotify (through libc, no package): `time.time_ns()` when
    the kernel's event arrived, so never before the write itself. File timestamps cannot
    give that order: the kernel stamps them from a clock that lags by up to one tick, and
    an extraction (tarfile) or `touch -d` backdates st_mtime. Subdirectories created during
    the run are watched as they appear. A path stays in `first` once seen, also when it is
    deleted or made unreadable later. With `removals`, the watcher sees instead when each
    path directly under the directory was first removed or moved away (`gone`; "" for the
    directory itself): the file_delete marker. `ok` is False when inotify is not
    available."""

    _MASK = 0x2 | 0x8 | 0x80 | 0x100 | 0x4     # MODIFY, CLOSE_WRITE, MOVED_TO, CREATE, ATTRIB
    _GONE = 0x200 | 0x40                       # DELETE, MOVED_FROM
    _SELF_GONE = 0x400 | 0x800                 # DELETE_SELF, MOVE_SELF
    _ISDIR = 0x40000000

    def __init__(self, root: Path, removals: bool = False):
        self.root = root
        self.first: dict[str, int] = {}
        self.gone: dict[str, int] = {}
        self._mask = (self._GONE | self._SELF_GONE) if removals else self._MASK
        self.ok = False
        self._dirs: dict[int, Path] = {}
        self._fd = -1
        try:
            import ctypes
            import ctypes.util
            import os
            self._os = os
            self._libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
            self._fd = self._libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
            if self._fd < 0 or not self._watch(root):
                return
            self._stop_r, self._stop_w = os.pipe()
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
            self.ok = True
        except (OSError, AttributeError):
            self.ok = False

    def _watch(self, d: Path) -> bool:
        wd = self._libc.inotify_add_watch(self._fd, str(d).encode(), self._mask)
        if wd < 0:
            return False
        self._dirs[wd] = d
        return True

    def _loop(self) -> None:
        import select
        import struct
        os = self._os
        while True:
            try:
                ready, _, _ = select.select([self._fd, self._stop_r], [], [])
            except (OSError, ValueError):
                return
            t = time.time_ns()
            if self._stop_r in ready and self._fd not in ready:
                return
            try:
                buf = os.read(self._fd, 65536)
            except BlockingIOError:
                continue
            except OSError:
                return
            i = 0
            while i + 16 <= len(buf):
                wd, mask, _cookie, n = struct.unpack_from("iIII", buf, i)
                name = buf[i + 16:i + 16 + n].split(b"\0", 1)[0].decode(errors="replace")
                i += 16 + n
                d = self._dirs.get(wd)
                if d is None:
                    continue
                if not name:
                    if mask & self._SELF_GONE and d == self.root:
                        self.gone.setdefault("", t)
                    continue
                path = d / name
                rel = str(path.relative_to(self.root))
                if mask & self._GONE:
                    self.gone.setdefault(rel, t)
                    continue
                if mask & self._ISDIR:
                    self._watch(path)
                self.first.setdefault(rel, t)

    def close(self) -> None:
        if not self.ok:
            if self._fd >= 0:
                self._os.close(self._fd)
            return
        try:
            self._os.write(self._stop_w, b"x")
            self._thread.join(2)
        finally:
            for fd in (self._fd, self._stop_r, self._stop_w):
                try:
                    self._os.close(fd)
                except OSError:
                    pass
            self.ok = False


class WatchedDir(Channel):
    """`fs_region`: a new path in the watched directory, created empty before the run. Each
    path the inotify watcher saw created or written (`_Inotify`), or the scan after the run
    found, is one event (Catherine's #189 review, point 4): a file, a new empty directory,
    a file created and deleted during the run (`kind` "gone"), one P made unreadable or put
    in a directory it made unreadable (content ""). Its time is when the watcher first saw
    it; a path it did not see (inotify unavailable, or written into a subdirectory before
    the watch on it was set) takes the later of its st_mtime_ns and st_ctime_ns (ctime
    cannot be backdated). Before the scan, the directories under the watched one are made
    listable again (P runs as the same user); the directory is emptied after the reading,
    and a reset that cannot empty it gives no reading for the next run."""

    name = FS_REGION
    max_files = 20

    def __init__(self, path: str = WATCH_DIR):
        self.path = Path(path)
        self._ready = False
        self._watcher: _Inotify | None = None

    def _unlock(self) -> None:
        """Make every directory under the watched one (itself included) listable and
        writable by its owner again: P may have chmod-ed one to 000. Best effort."""
        import os
        stack = [str(self.path)]
        while stack:
            d = stack.pop()
            try:
                if not os.path.islink(d):
                    os.chmod(d, 0o700)
                with os.scandir(d) as it:
                    stack.extend(e.path for e in it if e.is_dir(follow_symlinks=False))
            except OSError:
                pass

    def _reset(self) -> bool:
        try:
            if self.path.is_dir() and not self.path.is_symlink():
                self._unlock()
            shutil.rmtree(self.path, ignore_errors=True)
            self.path.mkdir(parents=True, exist_ok=True)
            self.path.chmod(0o777)            # the app may run as another user
            # What could not be removed would read as this run's effect.
            return not any(self.path.iterdir())
        except OSError:
            return False

    def _scan(self) -> set[str]:
        """Every path under the watched directory (not following symlinks), relative."""
        import os
        found = set()
        for top, dirs, files in os.walk(self.path, followlinks=False):
            for n in dirs + files:
                found.add(os.path.relpath(os.path.join(top, n), self.path))
        return found

    def prepare(self) -> None:
        self._ready = self._reset()
        self._watcher = _Inotify(self.path) if self._ready else None

    def stop(self) -> None:
        if self._watcher is not None:
            self._watcher.close()

    def events(self, chain: list[dict] | None) -> list[EffectEvent] | None:
        if not self._ready:
            return None
        import stat as S
        seen = dict(self._watcher.first) if self._watcher is not None else {}
        self._unlock()
        out = []
        for rel in sorted(set(seen) | self._scan()):
            p = self.path / rel
            try:
                st = p.lstat()
            except OSError:
                st = None                     # deleted during the run, or not reachable
            t = seen.get(rel)
            if t is None and st is None:
                continue                      # gone between the listing and now
            kind = ("gone" if st is None else "dir" if S.S_ISDIR(st.st_mode)
                    else "symlink" if S.S_ISLNK(st.st_mode)
                    else "file" if S.S_ISREG(st.st_mode) else "other")
            try:
                # The preview only, of a regular file (a FIFO would block): a path P cannot
                # be read back (mode 000, another user's, deleted) is still one it created,
                # so still the effect.
                regular = kind == "file" or (kind == "symlink" and p.is_file())
                head = p.read_text(errors="replace")[:256] if regular else ""
            except (OSError, UnicodeError, ValueError):
                head = ""
            out.append(EffectEvent(self.name, t if t is not None else max(st.st_mtime_ns, st.st_ctime_ns),
                                   {"file": rel, "kind": kind, "content": head,
                                    "time": "inotify" if t is not None else "stat"}))
        self._reset()
        return sorted(out, key=lambda e: e.t)[: self.max_files]


class SsrfCanary(Channel):
    """`ssrf_canary`: something inside the container requested the internal-only canary
    service (CWE-918). The service is bound to 127.0.0.1 in the container's own network
    namespace, so nothing outside can reach it; each request is one event at its receive
    time."""

    name = SSRF_CANARY
    max_hits = 20

    def __init__(self, port: int = CANARY_PORT):
        self.port = port
        self._srv: HTTPServer | None = None
        self._bound = False
        self._hits: list[EffectEvent] = []
        self._lock = threading.Lock()

    def prepare(self) -> None:
        hits, lock, cap = self._hits, self._lock, self.max_hits

        class _Canary(BaseHTTPRequestHandler):
            def _hit(self):
                t = time.time_ns()
                with lock:
                    if len(hits) < cap:
                        hits.append(EffectEvent(SSRF_CANARY, t, {"method": self.command,
                                                                 "path": self.path[:200]}))
                try:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")
                except Exception:
                    pass

            do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _hit

            def log_message(self, *args):
                pass

        try:
            self._srv = HTTPServer(("127.0.0.1", self.port), _Canary)
        except OSError:
            self._srv = None
        self._bound = self._srv is not None
        if self._srv is not None:
            threading.Thread(target=self._srv.serve_forever, daemon=True).start()

    def stop(self) -> None:
        if self._srv is not None:
            try:
                self._srv.shutdown()
                self._srv.server_close()
            except Exception:
                pass
            self._srv = None

    def events(self, chain: list[dict] | None) -> list[EffectEvent] | None:
        if not self._bound:
            return None
        with self._lock:
            return list(self._hits)


class ReadCanary(Channel):
    """`file_read_canary`: P opened the planted file for reading with Lib's code on the stack
    (a path traversal or a URI scheme that reads: it writes nothing and calls nothing, #98).
    The tracer's audit hook writes the open (`audit` event, `canary: true`, `via_lib`), so the
    event is read from the chain trace; the app's own code opening the file is not Lib's read.
    No reading when the file could not be planted or the chain trace is missing."""

    name = FILE_READ_CANARY

    def __init__(self, path: str = READ_CANARY):
        self.path = Path(path)
        self._ready = False

    def prepare(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.parent.chmod(0o755)
            # Fresh content each run: an echo of it is plainly this run's.
            self.path.write_text(f"vexds-read-canary {secrets.token_hex(8)}\n")
            self.path.chmod(0o644)            # the app may run as another user
            self._ready = True
        except OSError:
            self._ready = False

    def events(self, chain: list[dict] | None) -> list[EffectEvent] | None:
        if not self._ready or chain is None:
            return None
        return [EffectEvent(self.name, int(e.get("t", 0)), {"target": str(e.get("args", ""))})
                for e in chain
                if e.get("ev") == "audit" and e.get("canary") and e.get("via_lib")]


class DeletedMarker(Channel):
    """`file_delete`: the marker planted in the watched directory before the run is gone
    after it. One event, at the time an inotify watcher on the marker's directory saw it
    removed or moved away (or the directory itself removed or moved): never before the
    removal itself. The tracer's `audit` event of the removal (an `os.remove`/`os.unlink`,
    `os.rmdir`, `shutil.rmtree` or `os.rename`/`os.replace` of its real path or a folder
    holding it, `delete: true`) fires before the syscall and also for one that fails (an
    rmdir of a non-empty folder), so it only names how (`by`, `via_lib`), never when
    (Catherine's #189 review). With no watcher event the time is unknown (None): Eff holds,
    Exploit is not measured. No reading when the marker could not be planted."""

    name = FILE_DELETE

    def __init__(self, path: str = DELETE_MARKER):
        self.path = Path(path)
        self._ready = False
        self._watcher: _Inotify | None = None

    def prepare(self) -> None:
        try:
            shutil.rmtree(self.path.parent, ignore_errors=True)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.parent.chmod(0o777)     # the app may run as another user and delete it
            self.path.write_text(f"vexds-marker {secrets.token_hex(8)}\n")
            self.path.chmod(0o666)
            self._ready = True
        except OSError:
            self._ready = False
        self._watcher = _Inotify(self.path.parent, removals=True) if self._ready else None

    def stop(self) -> None:
        if self._watcher is not None:
            self._watcher.close()

    def events(self, chain: list[dict] | None) -> list[EffectEvent] | None:
        if not self._ready:
            return None
        if self.path.exists() or self.path.is_symlink():
            return []
        gone = self._watcher.gone if self._watcher is not None else {}
        t = gone.get(self.path.name, gone.get(""))
        detail = {"file": str(self.path), "time": "inotify" if t is not None else "unknown"}
        removals = sorted((e for e in chain or () if e.get("ev") == "audit" and e.get("delete")),
                          key=lambda e: int(e.get("t", 0)))
        if removals:
            # How, for the record only: the first removal P attempted (shutil.rmtree before
            # the os.rmdir of its folder; possibly a failed attempt).
            first = removals[0]
            detail.update(by=str(first.get("event")), target=str(first.get("args", "")),
                          via_lib=bool(first.get("via_lib")))
        return [EffectEvent(self.name, t, detail)]


def channel_for(seed) -> Channel:
    """A fresh channel for the seed's witness (one per run: a channel holds live state
    between `prepare` and `stop`)."""
    witness = seed.verification.v_dyn.witness
    if witness == "ssrf_canary":
        return SsrfCanary()
    if witness == "file_read":
        return ReadCanary()
    if witness == "file_delete":
        return DeletedMarker()
    return WatchedDir()
