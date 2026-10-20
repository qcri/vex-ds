"""Filesystem probes: the exploit's effect is a file that was not there before."""

from __future__ import annotations

import shutil
from pathlib import Path

from vexds.verify.probes.base import Probe, ProbeContext, ProbeResult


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
