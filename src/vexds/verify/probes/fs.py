"""Filesystem probes: the exploit's effect is a file that was not there before,
or a file the app should not have read."""

from __future__ import annotations

import json
import secrets
import shutil
from pathlib import Path

from vexds.verify.probes.base import Probe, ProbeContext, ProbeResult
from vexds.verify.probes.generic import APP_AUDIT_FILE


class FileExistsProbe(Probe):
    """A named file exists after the run: the base of `ssrf_canary_hit`, whose
    canary server writes one when it is hit.

    `prepare` deletes a stale file (a previous verify in the same sandbox, or an
    orphaned child of an earlier run that landed late); `check` observes it and
    deletes it again so the next program in the same sandbox starts clean.

    The path is the catalogue entry's `path` (a subclass may override `_path`).
    The old `fs_marker` probe, which read the seed's `side_effect_path`, is
    retired (P5 of the alignment review): new PoCs write into the watched
    directory, never to that file.
    """

    check_key = "file_exists"

    def _path(self, ctx: ProbeContext) -> Path:
        return Path(self.params["path"])

    def _unlink(self, ctx: ProbeContext) -> None:
        try:
            self._path(ctx).unlink(missing_ok=True)
        except OSError:
            pass

    def prepare(self, ctx: ProbeContext) -> None:
        self._unlink(ctx)

    def check(self, ctx: ProbeContext) -> ProbeResult:
        path = self._path(ctx)
        exists = path.exists()
        content = ""
        if exists:
            try:
                # Small cap: the marker is a breadcrumb, not a payload, and this
                # crosses the container hop inside the probe's evidence. Catch
                # everything -- a marker written as binary raises UnicodeDecodeError,
                # which is not an OSError, and a probe must never take the run down.
                content = path.read_text(errors="replace")[:256]
            except Exception:
                content = ""
            try:
                path.unlink()
            except OSError:
                pass
        return self.result(exists, path=str(path), content=content)


class DirNewFileProbe(Probe):
    """`fs_region`: a new file appeared in the watched directory.

    The synth prompt names this directory (the effect's target) but never a
    file name, so the PoC is not handed the exact observable it is graded on
    (wiki/decisions/2026-09-30-synth-targets.md, decisions 5 and 8). The
    directory is dedicated rather than all of /tmp: an app that writes its
    input to a temp file before calling the sink does so on a correctly
    not_affected mutant too, and a /tmp-wide watch would reject that mutant.

    `prepare` recreates the directory empty, so anything found by `check` was
    written during this run; `check` records what it found and empties it again
    so the next program in the same sandbox starts clean.
    """

    check_key = "dir_new_file"

    #: Used when the catalogue entry gives no `watch_dir`.
    default_dir = "/tmp/vexds_watch"
    #: Evidence caps: names are listed, one file's head is kept as a breadcrumb.
    max_names = 20
    max_content = 256

    def _dir(self) -> Path:
        return Path(str(self.params.get("watch_dir") or self.default_dir))

    def _reset(self) -> bool:
        d = self._dir()
        try:
            shutil.rmtree(d, ignore_errors=True)
            d.mkdir(parents=True, exist_ok=True)
            return True
        except OSError:
            return False

    def prepare(self, ctx: ProbeContext) -> None:
        self._ready = self._reset()

    def check(self, ctx: ProbeContext) -> ProbeResult:
        d = self._dir()
        if not getattr(self, "_ready", False):
            # The directory could not be created, so an empty reading is not an
            # observation. Report unmeasured, never a clean negative.
            return self.result(False, measured=False, watch_dir=str(d))
        try:
            found = sorted(p for p in d.rglob("*") if p.is_file())
        except OSError:
            found = []
        content = ""
        if found:
            try:
                content = found[0].read_text(errors="replace")[: self.max_content]
            except Exception:
                content = ""
        names = [str(p.relative_to(d)) for p in found[: self.max_names]]
        self._reset()
        return self.result(
            bool(found), watch_dir=str(d), files=names, n_files=len(found),
            content=content,
        )


class FileReadCanaryProbe(Probe):
    """`file_read_canary`: the app opened a file it should not read, from inside
    the seed library (#98).

    A path traversal or a URI scheme that READS writes nothing and calls nothing,
    so no other witness sees it. `prepare` creates the catalogue's file (it must
    exist: urllib's file handler stats it before opening it); the app's audit hook
    in the coverage runner (`verify/dyn.py`, `VEXDS_APP_READ_CANARY`) writes one
    record per `open` of that path, marked `via_lib` when a frame of the seed
    library's own files is on the stack. `check` fires on such a record only: the
    app's own code opening the file is not the library's read.

    Only the open is read, never the app's answer: pyjwt 2.12.1 opens a file://
    JWKS URI and then fails to parse it, so the content never leaves the app.
    measured=False when the file could not be created or the runner left no
    record. A runner that found none of the seed library's files (a CNP mutant
    uninstalls it) still measures: an absent library reads nothing, so a clean
    reading there is honest. A wrong distribution name can only make the parent
    miss its effect, never admit it; `seed_files` is kept as evidence.
    """

    check_key = "file_read"

    def _path(self) -> Path:
        return Path(str(self.params["path"]))

    def prepare(self, ctx: ProbeContext) -> None:
        path = self._path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.parent.chmod(0o755)
            # Fresh content each run: nothing is graded on it, but a reader that
            # echoes it is then plainly this run's.
            path.write_text(f"vexds-read-canary {secrets.token_hex(8)}\n")
            path.chmod(0o644)       # the app may run as another user
            self._ready = True
        except OSError:
            self._ready = False

    def check(self, ctx: ProbeContext) -> ProbeResult:
        path = str(self._path())
        started = False
        seed_files = 0
        opens: list[dict] = []
        for line in ctx.workdir_text(APP_AUDIT_FILE).splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            started = started or bool(rec.get("started"))
            if rec.get("read_canary") == path:
                seed_files = int(rec.get("seed_files") or 0)
            if rec.get("event") == "open" and rec.get("read_canary_hit"):
                opens.append({"target": rec.get("target", ""), "via_lib": bool(rec.get("via_lib"))})
        measured = getattr(self, "_ready", False) and started
        via_lib = [o for o in opens if o["via_lib"]]
        return self.result(
            bool(via_lib), measured=measured, path=path, opens=opens[:5],
            opens_via_lib=len(via_lib), opens_elsewhere=len(opens) - len(via_lib),
            seed_files=seed_files,
        )
