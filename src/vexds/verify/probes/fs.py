"""Filesystem probes: the exploit's effect is a file that was not there before."""

from __future__ import annotations

from pathlib import Path

from vexds.verify.probes.base import Probe, ProbeContext, ProbeResult


class FileExistsProbe(Probe):
    """`fs_marker`: the canonical side-effect marker exists after the run.

    This is V_dyn's original -- and until now only -- observable. `prepare`
    deletes any stale marker (a previous verify in the same sandbox, or an
    orphaned child of an earlier run that landed late); `check` observes it and
    deletes it again so the next program in the same sandbox starts clean.

    The path comes from the seed (`verification.v_dyn.side_effect_path`) rather
    than from the catalogue, because it is also baked into the synth contract
    and the canonical payload -- see wiki/concepts/vdyn-flow.md §1.
    """

    check_key = "file_exists"

    def _path(self, ctx: ProbeContext) -> Path:
        return Path(ctx.spec.side_effect_path)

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
