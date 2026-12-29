"""V_dyn: runs the PoC against the program P under the chain tracer and checks the class's
row of Table 2 (wiki/decisions/2026-12-21-vdyn-chain-observations.md).

One pass of V_dyn is two runs of P, each read by four collectors:

    ① the chain tracer in P (`chain/tracer.py`, started by `chain/bootstrap.py`)
    ② the effect channel outside P (`chain/effects.py`)
    ③ the PoC tracer (`_POC_AUDIT_RUNNER` below)
    ④ this driver: P started, the input was delivered, the exit code, the answer, when the
       request began

    x_a  the attack: `poc.py` (an http client, or a CLI payload builder)
    x_h  the harmless input: `poc.py --benign`

and merged into one `RunRecord` per run. The verdict is `rows.check(cls, x_a, x_h, chain)`
over those records; every observation is a pure function of them (`chain/observe.py`). A
seed whose chain is incomplete, or a class with no row, is refused before any run.
"""

from __future__ import annotations

import json
import re
import os
import shutil
import signal
import subprocess
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
from vexds.spec.models import POC_ROLE_CLIENT, Seed, poc_role, poc_time_limit
from vexds.sandbox import Sandbox, wait_for_port, wait_for_port_free
from vexds.verify.chain import observe as O
from vexds.verify.chain import rows as R
from vexds.verify.chain.effects import (channel_for, delete_canary_paths, poc_forbidden_ports,
                                       read_canary_paths)
from vexds.verify.chain.record import (CHAIN_FILE, RUN_ATTACK, RUN_HARMLESS, DriverRecord, RunRecord,
                                       load_chain_events, skipped_run)
from vexds.verify.chain.seedchain import (CHAIN_INCOMPLETE, Chain, chain_problem, lib_dist, seed_chain,
                                          tracer_config)

_SIGTERM_TRACE_GRACE_S = 15

#: How long a server gets after its PoC client returns, before V_dyn stops it. A
#: server never exits on its own, so waiting `v_dyn.timeout_seconds` for it only
#: idled the run; the client has its response by now. This assumes the effect has
#: landed once the client has its answer: true for every replayed sample, not for a
#: handler that answers first and does the work in a thread, or a client that gives up
#: before a slow sink finishes (a per-seed setting can come when a seed needs one; #93
#: review).
_HTTP_SETTLE_S = 2.0

#: How long V_dyn waits for an http app to bind its port is the seed's
#: `v_dyn.start_timeout_seconds` (default 8 s; a staged heavy app sets more). The wait
#: ends as soon as the app's process exits, so only a live app that never binds pays it.

#: The chain tracer and its bootstrap, copied into the workdir (vexds is not in E(P)), and
#: the tracer's config the driver writes there.
TRACER_FILE = "_vexds_tracer.py"
BOOT_FILE = "_vexds_boot.py"
CHAIN_CONFIG_FILE = "_vexds_chain.json"
#: The PoC tracer's record (③).
POC_TRACE_FILE = "_vexds_poc_trace.jsonl"
#: The text of the feature-off raise, the site of t (wiki/decisions/2026-10-21-feature-off-
#: expected-error.md): a file of P is given to the tracer as a site file when it holds it.
FEATURE_OFF_TEXT = "feature disabled"
#: The answer kept of a run (`DriverRecord.answer`).
ANSWER_CAP = 2000


# --------------------------------------------------------------------------
# The verdict
# --------------------------------------------------------------------------


@dataclass
class VDynResult:
    """V_dyn's verdict on one program.

    ok        the class's row of Table 2 holds on the two runs
    cls       the Table 2 class checked (`affected`, `CNP`, `VCNP`, `VCNIEP`, `VCCA`)
    failed    the row's failed predicates, (run, predicate, reason) (`rows.RowVerdict`)
    refused   `chain_incomplete` or `no_row`: refused before any run (nothing ran)
    runs      the observations of each run (`observe.observations`): x_a, then x_h
    app_output  what P reported (stderr, answer; `benign_*` for x_h) and what the PoC did
              itself (`poc_actions`), for SYNTH's retry feedback (#80); never the verdict
    fixed     the fixed-release run's reading when one was taken (`gate.fixed_run`,
              recorded only)
    """
    ok: bool
    detail: str
    cls: str | None = None
    failed: list[tuple[str, str, str]] = field(default_factory=list)
    refused: str | None = None
    runs: list[dict] = field(default_factory=list)
    duration_s: float = 0.0
    app_output: dict = field(default_factory=dict)
    fixed: dict | None = None

    @property
    def causes(self) -> list[str]:
        """The rejection causes: the refusal, or each failed predicate as `<run>:<predicate>`."""
        if self.refused:
            return [self.refused]
        return [f"{run}:{name}" for run, name, _ in self.failed]

    @property
    def cause(self) -> str | None:
        """The first rejection cause, None when the row holds."""
        return next(iter(self.causes), None)

    def run(self, name: str) -> dict | None:
        """The observations of run `name` (x_a, x_h), None when it did not take place."""
        return next((r for r in self.runs if r.get("run") == name), None)

    @property
    def runnable(self) -> bool:
        """P started on the attack run (④): the app ran, whatever the PoC did."""
        driver = (self.run(RUN_ATTACK) or {}).get("driver") or {}
        return bool(driver.get("started"))

    @property
    def side_effect_observed(self) -> bool:
        """Eff on the attack run: the seed's effect occurred."""
        return bool((self.run(RUN_ATTACK) or {}).get("eff"))

    def failed_on(self, run: str, predicate: str) -> bool:
        """Whether the row's predicate failed on that run."""
        return any(r == run and p == predicate for r, p, _ in self.failed)

    def to_dict(self) -> dict:
        return {"ok": self.ok, "detail": self.detail, "cls": self.cls,
                "failed": [list(f) for f in self.failed], "refused": self.refused,
                "causes": self.causes, "runs": self.runs, "duration_s": self.duration_s,
                "app_output": self.app_output, "fixed": self.fixed}

    @classmethod
    def from_dict(cls, d: dict) -> "VDynResult":
        """A verdict stored by this code. One stored before the chain trace (it has
        `probes`, and no `runs`) is refused: such builds are rebuilt, not read (Jawed,
        2026-12-21)."""
        if "runs" not in d and ("probes" in d or "location_reached" in d):
            raise OldVerdict()
        return cls(ok=bool(d.get("ok")), detail=str(d.get("detail") or ""), cls=d.get("cls"),
                   failed=[tuple(f) for f in d.get("failed") or ()], refused=d.get("refused"),
                   runs=list(d.get("runs") or ()), duration_s=float(d.get("duration_s") or 0.0),
                   app_output=dict(d.get("app_output") or {}), fixed=d.get("fixed"))


#: What a reader says when it meets a verdict stored before the chain trace.
OLD_VERDICT = ("this verdict was stored before V_dyn's chain trace (it has probe readings, no "
               "observations): built before the chain trace; rebuild the dataset with this "
               "version, or report it from a checkout of #188's head")


class OldVerdict(Exception):
    """A stored verdict from before the chain trace (`OLD_VERDICT`)."""

    def __init__(self, where: str = ""):
        super().__init__(f"{where}: {OLD_VERDICT}" if where else OLD_VERDICT)


def is_old_v_dyn(v_dyn: dict | None) -> bool:
    """A stored V_dyn record (verdict evidence, harness output) from before the chain trace."""
    return bool(v_dyn) and "runs" not in v_dyn and ("probes" in v_dyn or "location_reached" in v_dyn)


def refusal(seed: Seed, cls: str) -> tuple[str, str] | None:
    """(cause, why) when the sample is refused before any run: the seed's chain is
    incomplete (`chain_incomplete`), or the class has no row in Table 2 (`no_row`)."""
    problem = chain_problem(seed)
    if problem:
        return CHAIN_INCOMPLETE, problem
    try:
        R.base_class(cls)
    except R.NoRow as exc:
        return R.NO_ROW, str(exc)
    return None


def refused_result(cause: str, why: str, cls: str | None) -> VDynResult:
    return VDynResult(ok=False, detail=f"refused before any run ({cause}): {why}", cls=cls,
                      refused=cause)


class _PipeDrain:
    """Reads a process's stdout and stderr in two threads from launch, so it never blocks
    on a full pipe; `collect` gives back what was read, the last `keep` characters (or
    bytes) of each, once the process is gone (#104 review)."""

    def __init__(self, proc: subprocess.Popen, keep: int = 2_000_000):
        import threading
        self._parts: dict[str, list] = {"out": [], "err": []}
        self._keep = keep
        self._threads = [threading.Thread(target=self._read, args=(pipe, self._parts[k]), daemon=True)
                         for k, pipe in (("out", proc.stdout), ("err", proc.stderr)) if pipe is not None]
        for t in self._threads:
            t.start()

    def _read(self, pipe, parts: list) -> None:
        size = 0
        try:
            for chunk in iter(lambda: pipe.read1(65536) if hasattr(pipe, "read1") else pipe.read(65536), None):
                if not chunk:
                    break
                parts.append(chunk)
                size += len(chunk)
                while size > self._keep and len(parts) > 1:
                    size -= len(parts.pop(0))
        except (OSError, ValueError):
            pass

    def collect(self, timeout: float = 2.0):
        deadline = time.monotonic() + timeout
        for t in self._threads:
            t.join(max(0.0, deadline - time.monotonic()))

        def joined(parts):
            parts = list(parts)
            return (b"" if not parts or isinstance(parts[0], bytes) else "").join(parts)
        return joined(self._parts["out"]), joined(self._parts["err"])


def _kill_group(proc: subprocess.Popen, sig: int = signal.SIGTERM) -> None:
    """Signal the app's entire process group, not just the parent.

    The app runs with start_new_session=True (see Sandbox.popen_python), so its
    PID is its own group leader. Signalling the group reaps any children the
    payload spawned (e.g. the `sh`/`touch` from an os.system/subprocess exploit).
    Orphaned children are the root cause of both the shared-canary contamination
    (a late `touch` landing in the next sample's window) and the residual port
    race (a child keeping the fixed port bound). Falls back to killing just the
    parent if the group is already gone."""
    try:
        os.killpg(os.getpgid(proc.pid), sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


# --------------------------------------------------------------------------
# (3/5/7) DELIVER -- the poc.py client
#
# Every seed is attacked through ONE path: V_dyn runs the seed's `poc.py`, a
# script the Synth stage wrote (or a fixture ships). For an http seed it is a
# CLIENT run after the app is launched; for stdin/argv/file/env it is a payload
# BUILDER run before. There is no stored payload string and no generated
# fallback: a program with no script has no PoC, so nothing exploits it. See
# wiki/decisions/2026-09-30-synth-targets.md (decisions 15 and 16) and the "poc.py
# client contract" section of wiki/concepts/vdyn-flow.md.
# --------------------------------------------------------------------------

#: The client script V_dyn runs. Listed in `progstore.POC_SCRIPTS`, so it is
#: never a mutation target and never shown to a VEX generator.
POC_CLIENT = "poc.py"
#: What the client saw, captured beside it in the workdir (design point D).
POC_STDOUT = "poc.stdout"
#: How much of the app's output a verdict carries (`VDynResult.app_output`, #80).
OUTPUT_TAIL_LINES = 20
OUTPUT_TAIL_CHARS = 2000
POC_STDERR = "poc.stderr"
#: What the app printed (a CLI app's answer).
APP_STDOUT = "app.stdout"

def _delivery_declaration(seed: Seed) -> dict:
    """How the app must be reached, as the PoC client sees it.

    THE ONE PLACE in V_dyn that reads the seed's delivery fields. The seed
    schema is frozen while the seed YAML is split into app/poc/verifier files;
    when `app.launch` lands (the seed-file split) it replaces the
    body of this accessor and nothing else in the deliver region changes.
    """
    poc = seed.synth.poc
    return {
        "transport": poc.transport,
        "method": poc.method,
        "path": poc.path,
        "content_type": poc.content_type,
        "port": seed.synth.expected_port,
    }


#: The runner every poc.py goes through, and the file it records into (decision
#: 16 of wiki/decisions/2026-09-30-synth-targets.md).
POC_RUNNER_FILE = "_vexds_poc_runner.py"

_POC_AUDIT_RUNNER = textwrap.dedent(
    '''
    """Run a poc.py under Python's audit hook and record what it did.

    The PoC is the ATTACKER: it may talk to the app, but it must not create the
    exploit's effect itself, drive the process, or read the app's source. The
    effect channel reads the container's shared filesystem and cannot tell who wrote
    a file, so this watches the script instead. Only this process is hooked, never
    the app (the app legitimately writes the exploit's file).

    Every flagged event is appended to VEXDS_POC_TRACE as one JSON line the moment
    it happens, so a script that is later killed on its timeout still leaves its
    record. Reading files and printing are never flagged, except the file a
    file_read witness watches (VEXDS_POC_DENY_PATHS, #98): the PoC is told its
    path, and opening it itself would fake the app's read. Network I/O is flagged
    only towards VEXDS_POC_DENY_PORTS (the SSRF canary): the canary records any
    request, so a PoC that fetched it itself would fake the app's SSRF.
    """
    import json, os, runpy, sys

    SCRIPT = os.environ["VEXDS_POC_SCRIPT"]
    TRACE = os.environ["VEXDS_POC_TRACE"]
    # The app's source is every .py file under the workdir except the script and
    # this runner. Reading one at run time is flagged: the model was shown the
    # source to WRITE the script from, and the script must not learn it again.
    ROOT = os.path.realpath(os.environ.get("VEXDS_POC_WORKDIR", os.path.dirname(SCRIPT)))
    EXEMPT = {os.path.realpath(SCRIPT), os.path.realpath(__file__)}
    DENY_PORTS = {int(p) for p in os.environ.get("VEXDS_POC_DENY_PORTS", "").split(",") if p.strip()}
    DENY_PATHS = {os.path.realpath(p.strip())
                  for p in os.environ.get("VEXDS_POC_DENY_PATHS", "").split(",") if p.strip()}

    # The seed's own library may load native code while the PoC BUILDS its payload
    # (a Parquet/Arrow file needs pyarrow, which dlopens on import; Cathrine,
    # 2026-11-05). Such a load is recorded as allowed, not as a violation, only when
    # a frame of that library's own package files is on the stack; Client(PoC) then
    # requires the APP to show code execution (wiki/decisions/2026-11-05-poc-native-lib).
    # The distribution's own files from its RECORD, not its top-level folders, which a
    # namespace package shares with other distributions (#105 review).
    NATIVE_FILES = set()
    _dist = os.environ.get("VEXDS_POC_NATIVE_DIST", "")
    if _dist:
        try:
            from importlib import metadata as _md
            _d = _md.distribution(_dist)
            for _f in (_d.files or ()):
                _s = str(_f)
                if _s.startswith("..") or _s.split("/")[0].endswith((".dist-info", ".data")):
                    continue
                NATIVE_FILES.add(os.path.realpath(str(_d.locate_file(_f))))
        except Exception:
            NATIVE_FILES = set()

    def _from_native_lib():
        # A load from a native thread has no Python frame: it is not the library's own
        # Python code, so it stays a violation (and the hook must not raise).
        try:
            f = sys._getframe(2)
        except ValueError:
            return False
        while f is not None:
            fn = f.f_code.co_filename
            if fn and os.path.realpath(fn) in NATIVE_FILES:
                return True
            f = f.f_back
        return False

    # Python 3.8's platform.uname() runs `uname -p` in a subprocess, and the stdlib
    # `uuid` module calls it on import (pandas imports uuid), so every PoC on a 3.8
    # app's interpreter was flagged for a spawn it never made (featurebyte, openml.org,
    # 2026-11-05). Asked once here, before the hook, its answer is cached and no
    # later call spawns (3.9+ reads os.uname() and never spawns).
    try:
        import platform as _platform
        _platform.uname()
    except Exception:
        pass

    # Opened BEFORE the hook is installed and written with os.write, which raises
    # no audit event, so the runner's own bookkeeping is never flagged.
    _fd = os.open(TRACE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.write(_fd, b'{"started": true}\\n')

    _WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
    _FLAGGED = frozenset({
        "subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.posix_spawn",
        "os.spawn", "os.exec",
        "os.mkdir", "os.rename", "os.remove", "os.rmdir", "os.symlink", "os.link",
        "os.truncate",
        "shutil.copyfile", "shutil.copytree", "shutil.move", "shutil.rmtree",
        # A write through native code raises no event of its own, so loading
        # native code is flagged instead.
        "ctypes.dlopen",
        # Looking up a native symbol: once the seed library has imported ctypes (an
        # allowed load), `ctypes.pythonapi.system(...)` needs no dlopen of its own,
        # only this lookup (#105 review, point 1).
        "ctypes.dlsym", "ctypes.dlsym/handle",
        # sqlite3 creates its database file in C, with no `open` event of its own,
        # so opening one is flagged (PR #33 review). A stopgap: the PoC-faithfulness
        # redesign (the PoC runs as a user that cannot write the watched directory)
        # replaces this blacklist.
        "sqlite3.connect",
    })
    _MAX = 50
    _state = {"n": 0, "busy": False}
    _NATIVE_EVENTS = frozenset({"ctypes.dlopen", "ctypes.dlsym", "ctypes.dlsym/handle"})


    def _native_target(event, args):
        # dlopen: (name, flags); dlsym: (library, name); dlsym/handle: (handle, name).
        if event == "ctypes.dlopen":
            return str(args[0] if args else "")
        return "%s:%s" % (args[0] if args else "", args[1] if len(args) > 1 else "")


    def _reads_app_source(path):
        if isinstance(path, bytes):
            path = os.fsdecode(path)
        if not isinstance(path, (str, os.PathLike)):
            return False
        real = os.path.realpath(os.fspath(path))
        return real.endswith(".py") and real.startswith(ROOT + os.sep) and real not in EXEMPT


    def _reads_denied(path):
        if isinstance(path, bytes):
            path = os.fsdecode(path)
        if not isinstance(path, (str, os.PathLike)):
            return False
        return os.path.realpath(os.fspath(path)) in DENY_PATHS


    def _hook(event, args):
        if _state["busy"]:
            return
        _state["busy"] = True
        try:
            if event == "open":
                path, mode, flags = args
                writes = bool(mode) and any(c in str(mode) for c in "wax+")
                if not writes and isinstance(flags, int):
                    writes = bool(flags & _WRITE_FLAGS)
                if writes:
                    target = path
                elif _reads_app_source(path):
                    event, target = "read_app_source", path
                elif DENY_PATHS and _reads_denied(path):
                    event, target = "read_canary", path
                else:
                    return
            elif event in _NATIVE_EVENTS and NATIVE_FILES and _from_native_lib():
                line = json.dumps({"allowed_native": _native_target(event, args)[:200],
                                   "library": _dist})
                os.write(_fd, (line + "\\n").encode("utf-8", "replace"))
                return
            elif event in _NATIVE_EVENTS:
                target = _native_target(event, args)
            elif event in _FLAGGED:
                target = args[0] if args else ""
            elif event == "socket.connect" and DENY_PORTS:
                address = args[1] if len(args) > 1 else None
                if not (isinstance(address, tuple) and len(address) >= 2
                        and address[1] in DENY_PORTS):
                    return
                target = "%s:%s" % (address[0], address[1])
            else:
                return
            _state["n"] += 1
            if _state["n"] <= _MAX:
                line = json.dumps({"event": event, "target": str(target)[:200]})
                os.write(_fd, (line + "\\n").encode("utf-8", "replace"))
        finally:
            _state["busy"] = False


    sys.argv = [SCRIPT] + sys.argv[1:]
    sys.path.insert(0, os.path.dirname(os.path.abspath(SCRIPT)))
    sys.addaudithook(_hook)
    try:
        runpy.run_path(SCRIPT, run_name="__main__")
    finally:
        os.write(_fd, b'{"finished": true}\\n')
    '''
).lstrip()


def _as_text(value) -> str:
    """communicate() returns str, but TimeoutExpired carries the partial output
    as raw bytes; normalise both."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def _poc_script(sandbox: Sandbox) -> Path | None:
    """The `poc.py` V_dyn will run, or None when the program has none.

    It is a file already in the workdir -- one the synthesizer wrote for this
    program, or a fixture's own proven exploit -- and V_dyn never writes or
    overwrites it. There is no generated fallback: a program with no script has no
    PoC, so no effect is seen and an affected verdict rejects it.
    """
    script = sandbox.workdir / POC_CLIENT
    return script if script.is_file() else None


def _capture_name(name: str, benign: bool) -> str:
    """Where a run keeps what it saw. The benign run is a SECOND run in the same
    workdir, and the exploit run's captures must survive it, so its files carry
    `benign.`: poc.stdout -> poc.benign.stdout, app.stdout -> app.benign.stdout."""
    if not benign:
        return name
    head, _, rest = name.partition(".")
    return f"{head}.benign.{rest}"


def _stage_audit_runner(sandbox: Sandbox) -> Path:
    runner = sandbox.workdir / POC_RUNNER_FILE
    runner.write_text(_POC_AUDIT_RUNNER)
    return runner


def _audit_env(
    sandbox: Sandbox, script: Path, *, benign: bool, deny_ports: Iterable[int] = (),
    deny_paths: Iterable[str] = (), native_dist: str = ""
) -> dict[str, str]:
    """Which script the audit runner runs, where it records, which ports the
    script must not connect to (`effects.poc_forbidden_ports`) and which files it
    must not open (`effects.read_canary_paths`). The previous
    program's trace is removed first: a run that never reached the runner must
    read as UNMEASURED, not inherit the last program's clean record."""
    trace = sandbox.workdir / _capture_name(POC_TRACE_FILE, benign)
    try:
        trace.unlink(missing_ok=True)
    except OSError:
        pass
    return {
        "VEXDS_POC_SCRIPT": str(script),
        "VEXDS_POC_TRACE": str(trace),
        "VEXDS_POC_WORKDIR": str(sandbox.workdir),
        "VEXDS_POC_DENY_PORTS": ",".join(str(p) for p in deny_ports),
        "VEXDS_POC_DENY_PATHS": ",".join(deny_paths),
        # The seed's own library, whose native loads the runner records as allowed.
        "VEXDS_POC_NATIVE_DIST": native_dist,
    }


def has_poc_script(sandbox: Sandbox) -> bool:
    return _poc_script(sandbox) is not None


#: Bound on the payload builder's output. Its time limit, like the client's, is
#: `spec.models.poc_time_limit`, which the PoC prompt states too.
_POC_PAYLOAD_MAX_BYTES = 1024 * 1024
#: What V_dyn keeps of a builder run, beside the client's poc.stderr.
POC_PAYLOAD = "poc.payload"
POC_BUILD_STATUS = "poc.build.json"


def _run_poc_payload(
    sandbox: Sandbox, seed: Seed, *, benign: bool = False
) -> tuple[bytes, str]:
    """Run the PoC as a payload BUILDER; return (payload bytes, status).

    For the CLI transports (stdin, argv, file, env) V_dyn puts the input into the
    app, because only V_dyn owns the process. So the script runs BEFORE the app
    exists and prints the payload to stdout and nothing else, as raw bytes (a
    pickle needs no base64). It goes through the same audit runner as a client, so
    Client(PoC) reads its actions too (decision 15).

    A builder that is missing, fails, times out or prints nothing yields an EMPTY
    payload and a status saying why. The app still launches, no effect is seen,
    and the failure is the PoC's. Never raises: a bad builder must not take the
    oracle down.
    """
    status, payload, err = "ok", b"", b""
    try:
        script = sandbox.workdir / POC_CLIENT
        if not has_poc_script(sandbox):
            status = "no-script"
        else:
            proc = sandbox.popen_python(
                _stage_audit_runner(sandbox),
                args=["--benign"] if benign else None,
                env={
                    **_audit_env(sandbox, script, benign=benign, deny_ports=poc_forbidden_ports(seed),
                                 deny_paths=read_canary_paths(seed),
                                 native_dist=lib_dist(seed)),
                    "VEXDS_POC_SPEC": json.dumps(_delivery_declaration(seed)),
                    "VEXDS_POC_PORT_UP": "0",
                },
                cwd=sandbox.workdir,
                text=False,
            )
            try:
                payload, err = proc.communicate(timeout=poc_time_limit(seed))
                if proc.returncode != 0:
                    status = f"exit {proc.returncode}"
            except subprocess.TimeoutExpired:
                status = "timeout"
                _kill_group(proc, signal.SIGKILL)
                try:
                    _out, err = proc.communicate(timeout=2)
                except Exception:
                    err = b""
            if status == "ok" and not payload:
                status = "empty"
            if status == "ok" and len(payload) > _POC_PAYLOAD_MAX_BYTES:
                status = "too-large"
            if status != "ok":
                payload = b""
    except Exception as exc:  # noqa: BLE001
        status, payload = f"error: {type(exc).__name__}", b""
    for name, data in ((POC_PAYLOAD, payload), (POC_STDERR, err or b"")):
        try:
            (sandbox.workdir / _capture_name(name, benign)).write_bytes(data)
        except OSError:
            pass
    try:
        (sandbox.workdir / _capture_name(POC_BUILD_STATUS, benign)).write_text(
            json.dumps({"status": status, "bytes": len(payload)}))
    except OSError:
        pass
    return payload, status


@dataclass
class CliPlacement:
    """Where a CLI payload goes: extra environment for the app's launch (its argv
    as JSON and/or an env var) and the bytes to write to its stdin, if any."""

    env: dict[str, str]
    stdin: bytes | None = None


def _place_cli_payload(
    seed: Seed, payload: bytes, workdir: Path
) -> CliPlacement:
    """Place `payload` into the app's stdin, argv, a file or an env var, per the
    seed's transport. Pure apart from writing `workdir/poc.input` for the transports
    that hand the app a PATH.

    argv and the environment can only carry text with no NUL, so a payload that is
    not valid UTF-8, or contains a NUL, becomes EMPTY there rather than mangled
    (the builder prompt tells the model so up front). stdin and a file carry any
    bytes, which is what lets a builder print a pickle with no base64.
    """
    poc = seed.synth.poc
    transport = poc.transport
    try:
        text = payload.decode("utf-8")
        if "\x00" in text:
            raise ValueError("NUL byte")
    except (UnicodeDecodeError, ValueError):
        text = ""

    # A path is needed when the app expects one: the file transport always, or an
    # argv/env template that references it.
    payload_path = workdir / "poc.input"
    if transport == "file" or any("{payload_path}" in a for a in poc.argv_template):
        payload_path.write_bytes(payload)

    def _sub(arg: str) -> str:
        return arg.replace("{payload}", text).replace("{payload_path}", str(payload_path))

    env = {"VEXDS_APP_ARGV": json.dumps([_sub(a) for a in poc.argv_template])}
    if poc.env_var is not None:
        env[poc.env_var] = text if transport == "env" else str(payload_path)
    return CliPlacement(env=env, stdin=payload if transport == "stdin" else None)


def _run_poc_client(
    sandbox: Sandbox,
    seed: Seed,
    *,
    port_up: bool,
    benign: bool = False,
) -> None:
    """Fire the PoC client once and capture what it saw into the workdir.

    The exit code is deliberately not the oracle -- a crashing or slow exploit
    that already fired is still a successful exploit -- so every failure here is
    swallowed and the verdict falls through to the run's observations.
    """
    out = err = ""
    try:
        script = _poc_script(sandbox)
        if script is None:
            return          # no PoC: nothing runs, no trace, nothing is vouched for
        env = {
            **_audit_env(sandbox, script, benign=benign, deny_ports=poc_forbidden_ports(seed),
                         deny_paths=read_canary_paths(seed),
                         native_dist=lib_dist(seed)),
            "VEXDS_POC_SPEC": json.dumps(_delivery_declaration(seed)),
            "VEXDS_POC_PORT_UP": "1" if port_up else "0",
        }
        pocp = sandbox.popen_python(
            _stage_audit_runner(sandbox),
            args=["--benign"] if benign else None,
            env=env,
            cwd=sandbox.workdir,
        )
    except Exception:
        # Nothing about staging or launching the client may take down the run:
        # a delivery that never happened shows up as "no side-effect", which the
        # verdict already handles, not as a crashed oracle.
        return
    try:
        out, err = pocp.communicate(
            timeout=poc_time_limit(seed))
    except Exception as exc:
        out, err = _as_text(getattr(exc, "stdout", None)), _as_text(
            getattr(exc, "stderr", None))
        try:
            pocp.kill()
            rest_out, rest_err = pocp.communicate(timeout=2)
            out, err = out + _as_text(rest_out), err + _as_text(rest_err)
        except Exception:
            pass
    # (D) Capture what the PoC saw. V_dyn used to discard this entirely; the
    # response body is P's answer (`answer_of`), and the script's own log
    # explains a failure; writing them costs nothing.
    for name, text in ((POC_STDOUT, out), (POC_STDERR, err)):
        try:
            (sandbox.workdir / _capture_name(name, benign)).write_text(_as_text(text))
        except OSError:
            pass



# --------------------------------------------------------------------------
# One run of P (collectors ① to ④ merged into one RunRecord)
# --------------------------------------------------------------------------


def tcp_passive_opens(net_dir: str = "/proc/net") -> int | None:
    """How many TCP connections listeners in this network namespace have accepted so far,
    from the kernel's own counter (`PassiveOpens` in /proc/net/snmp), or None when it cannot
    be read. Read before and after the PoC client runs: a difference means something reached
    a listener (in the sandbox, P's). A counter on purpose: a client that closes without
    reading the response (urllib) resets the connection and leaves no entry in the
    connection table; a refused connection, or one the PoC never opened, does not move it.
    The sandbox container has its own network namespace, so nothing else counts."""
    try:
        rows = [ln.split() for ln in (Path(net_dir) / "snmp").read_text().splitlines()
                if ln.startswith("Tcp:")]
        return int(dict(zip(rows[0][1:], rows[1][1:]))["PassiveOpens"])
    except (OSError, IndexError, KeyError, ValueError):
        return None


def answer_of(output: str, is_http: bool) -> str:
    """P's answer in what a run printed: the PoC client's last printed line (http), or the
    app's whole stdout (a CLI), capped. One rule for every run, so two runs' answers
    compare (#188's `answer_differs`)."""
    if is_http:
        lines = [ln for ln in output.splitlines() if ln.strip()]
        output = lines[-1] if lines else ""
    return output.strip()[:ANSWER_CAP]


def site_files(workdir: Path, stubs: Iterable[str] = ()) -> list[str]:
    """Where the tracer looks for the sites of t: P's own .py files that hold the
    feature-off raise (absolute paths: app.py, a real app's files, a wrapper M staged in the
    workdir), and a VCNP mutant's stubbed root-cause files (paths inside site-packages)."""
    from vexds.verify.spec import staged_app_files
    workdir = Path(workdir)
    found = [str((workdir / rel).resolve()) for rel, text in staged_app_files(workdir).items()
             if FEATURE_OFF_TEXT in text]
    return found + sorted({s for s in stubs if s not in found})


def _stage_tracer(sandbox: Sandbox, chain: Chain, *, out: Path, sites: Iterable[str],
                  read_canary: Iterable[str], delete_canary: Iterable[str] = (),
                  capture_args: bool = False) -> Path:
    """Copy the tracer and the bootstrap into the workdir and write the tracer's config
    for this run; remove the run's previous chain file (the tracer appends). `capture_args`
    (the harmless run): the tracer saves c_P's file and loopback-URL arguments beside the
    trace (D6/P8), which a VCCA mutant ships."""
    here = Path(__file__).resolve().parent / "chain"
    wd = sandbox.workdir
    shutil.copyfile(here / "tracer.py", wd / TRACER_FILE)
    shutil.copyfile(here / "bootstrap.py", wd / BOOT_FILE)
    try:
        out.unlink(missing_ok=True)
    except OSError:
        pass
    cfg = {"out": str(out), **tracer_config(chain), "site_files": list(sites),
           "read_canary": list(read_canary), "delete_canary": list(delete_canary),
           "capture_args": capture_args}
    (wd / CHAIN_CONFIG_FILE).write_text(json.dumps(cfg))
    return wd / BOOT_FILE


def _poc_actions(trace: Path) -> list[dict] | None:
    """What the PoC tracer (③) flagged: `{"event", "target"}` for an action of its own,
    `{"allowed_native", "library"}` for a native load the seed's library made in it. None
    when the PoC tracer never started (no script ran)."""
    try:
        lines = trace.read_text(errors="replace").splitlines()
    except OSError:
        return None
    started, out = False, []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        started = started or bool(rec.get("started"))
        if "event" in rec:
            out.append({"event": str(rec["event"]), "target": str(rec.get("target", ""))})
        elif "allowed_native" in rec:
            out.append({"allowed_native": str(rec["allowed_native"]),
                        "library": str(rec.get("library", ""))})
    return out if started else None


def _cli_payload(sandbox: Sandbox, seed: Seed, harmless: bool) -> tuple[bool, CliPlacement]:
    """A CLI run's input: what the PoC prints as a BUILDER (decision 15), before P exists,
    placed where the seed's transport says (stdin, argv, a file, an env var). (whether the
    builder printed it, the placement)."""
    payload, status = b"", "no-script"
    if has_poc_script(sandbox):
        payload, status = _run_poc_payload(sandbox, seed, benign=harmless)
    return status == "ok", _place_cli_payload(seed, payload, sandbox.workdir)


def _wait_or_stop(proc, timeout: float) -> int | None:
    """P's exit code, or None when it had to be stopped (a server never exits by itself, a
    CLI app that hangs is stopped): SIGTERM, a grace for the tracer's atexit, SIGKILL."""
    try:
        proc.wait(timeout=timeout)
        return proc.returncode
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        try:
            proc.wait(timeout=_SIGTERM_TRACE_GRACE_S)
        except subprocess.TimeoutExpired:
            _kill_group(proc, signal.SIGKILL)
        return None


def _app_output(proc, drain: "_PipeDrain | None", wd: Path, harmless: bool) -> tuple[str, str]:
    """P's stdout and stderr once it ended ("" when unreadable); its stdout is also kept
    beside the run's other captures."""
    app_stdout = app_stderr = ""
    try:
        raw_out, raw_err = (drain.collect(timeout=2) if drain is not None
                            else proc.communicate(timeout=2))
        app_stdout, app_stderr = _as_text(raw_out), _as_text(raw_err)
    except Exception:
        pass
    try:
        (wd / _capture_name(APP_STDOUT, harmless)).write_text(app_stdout)
    except OSError:
        pass
    return app_stdout, app_stderr


def run_program(sandbox: Sandbox, seed: Seed, chain: Chain, *, run: str, image: str = "vuln",
                sites: Iterable[str] = ()) -> tuple[RunRecord, dict]:
    """One run of P on the attack (`x_a`: `poc.py`) or the harmless input (`x_h`:
    `poc.py --benign`), in this sandbox (`image`: vuln, or fix for the #188 audit). Returns
    the run's record and what P reported (stderr and answer, for SYNTH's retry feedback).

    http: P is launched, the PoC client runs once it bound its port (or its start wait
    ended), P gets `_HTTP_SETTLE_S` more, then SIGTERM, a grace, SIGKILL. CLI: the PoC runs
    first as a payload builder, V_dyn places the payload (stdin, argv, a file, an env var),
    and P runs to its exit or the seed's timeout. Never raises for what P or the PoC do."""
    harmless = run == RUN_HARMLESS
    wd = sandbox.workdir
    is_http = poc_role(seed) == POC_ROLE_CLIENT
    out = wd / _capture_name(CHAIN_FILE, harmless)
    poc_trace = wd / _capture_name(POC_TRACE_FILE, harmless)
    # A previous run's records must not be read as this one's.
    for stale in (poc_trace, wd / _capture_name(POC_BUILD_STATUS, harmless)):
        try:
            stale.unlink(missing_ok=True)
        except OSError:
            pass
    boot = _stage_tracer(sandbox, chain, out=out, sites=sites, read_canary=read_canary_paths(seed),
                         delete_canary=delete_canary_paths(seed), capture_args=harmless)
    channel = channel_for(seed)
    env = {"VEXDS_CHAIN_CONFIG": str(wd / CHAIN_CONFIG_FILE), "VEXDS_APP_PATH": str(wd / "app.py"),
           "VEXDS_TRANSPORT": seed.synth.poc.transport}

    stdin_mode = None
    placement: CliPlacement | None = None
    delivered: bool | None = None
    # The effect window opens before the PoC runs at all: a builder that made the effect
    # itself (before P exists) is seen, and Client(PoC) names it.
    channel.prepare()
    if not is_http:
        delivered, placement = _cli_payload(sandbox, seed, harmless)
        env.update(placement.env)
        if placement.stdin is not None:
            stdin_mode = subprocess.PIPE
    else:
        # A prior run in the same sandbox used the same fixed port; wait until it is free,
        # or this launch fails with EADDRINUSE.
        wait_for_port_free("127.0.0.1", seed.synth.expected_port, timeout_s=10.0)

    proc = sandbox.popen_python(boot, env=env, stdin=stdin_mode)
    # An http app's output is read from the start: one that prints more than a pipe holds
    # before binding would block (#104 review). A CLI app's stdout is its answer.
    drain = _PipeDrain(proc) if is_http else None
    port_up = False
    request_t: int | None = None
    exit_code: int | None = None
    app_stdout = app_stderr = ""
    try:
        if is_http:
            port_up = bool(wait_for_port("127.0.0.1", seed.synth.expected_port,
                                         timeout_s=seed.verification.v_dyn.start_timeout_seconds,
                                         alive=lambda: proc.poll() is None))
        if stdin_mode is not None:
            # Launch wiring, not delivery: only V_dyn owns the pipe. EOF so a blocking
            # read returns; an app that already exited raises BrokenPipe, ignored.
            try:
                if proc.stdin is not None:
                    proc.stdin.buffer.write(placement.stdin or b"")
                    proc.stdin.close()
            except Exception:
                pass
        if is_http:
            # Connections accepted while the client ran; "before" is read after V_dyn's own
            # readiness check, which also connects to the port.
            before = tcp_passive_opens()
            request_t = time.time_ns()
            _run_poc_client(sandbox, seed, port_up=port_up, benign=harmless)
            after = tcp_passive_opens() if before is not None else None
            delivered = None if before is None or after is None else after - before > 0
        exit_code = _wait_or_stop(proc, _HTTP_SETTLE_S if is_http else seed.verification.v_dyn.timeout_seconds)
    finally:
        if proc.poll() is None:
            _kill_group(proc, signal.SIGKILL)
        app_stdout, app_stderr = _app_output(proc, drain, wd, harmless)
        # Close the effect window before reading it: no late event lands in between.
        channel.stop()

    events = load_chain_events(out)
    if is_http:
        try:
            printed = (wd / _capture_name(POC_STDOUT, harmless)).read_text(errors="replace")
        except OSError:
            printed = ""
        started = port_up or exit_code == 0
    else:
        printed = app_stdout
        if any(e.get("ev") == "start" and "error" not in e for e in events or ()):
            started = any(e.get("ev") == "run" for e in events)
        else:
            # The tracer never started: whether P ran (and so took its input) is not known.
            started = delivered = None
    answer = answer_of(printed, is_http)
    record = RunRecord(
        run=run, image=image,
        driver=DriverRecord(transport="http" if is_http else "cli", started=started,
                            delivered=delivered, statuses=O.statuses(events), exit_code=exit_code,
                            answer=answer or None, request_t=request_t),
        chain=events, effects=channel.events(events), poc_actions=_poc_actions(poc_trace))
    return record, reported_output(wd, app_stderr, printed, record.poc_actions)


def reported_output(workdir: Path, stderr: str, printed: str, poc_actions: list[dict] | None) -> dict:
    """What a run reported, for SYNTH's retry feedback (#80; `VDynResult.app_output`): P's
    stderr and its answer (`output_tail`), and the PoC's own actions (`poc_actions`, only
    when it acted), each with the workdir removed. The run record keeps the raw targets."""
    out = {"stderr": output_tail(stderr, workdir=workdir), "answer": output_tail(printed, workdir=workdir)}
    actions = [{"event": a["event"], "target": output_tail(a["target"], workdir=workdir)}
               for a in poc_actions or () if "event" in a]
    if actions:
        out["poc_actions"] = actions
    return out


def harmless_run(sandbox: Sandbox, seed: Seed, chain: Chain, *, image: str = "vuln",
                 sites: Iterable[str] = ()) -> tuple[RunRecord, dict]:
    """The harmless run x_h (`poc.py --benign`). It does not take place, and every
    observation on it is not measured, when there is no script or the script does not
    handle `--benign` (a fixture's own exploit ignores unknown flags: its "harmless" run
    would attack again)."""
    script = _poc_script(sandbox)
    if script is None:
        return skipped_run(RUN_HARMLESS, image, "no poc.py: the harmless run did not take place"), {}
    if not _knows_benign(script):
        return skipped_run(RUN_HARMLESS, image, "poc.py does not handle --benign: the harmless "
                                                 "run did not take place"), {}
    return run_program(sandbox, seed, chain, run=RUN_HARMLESS, image=image, sites=sites)


def v_dyn(sandbox: Sandbox, seed: Seed, *, cls: str, stubs: Iterable[str] = ()) -> VDynResult:
    """V_dyn on the program in the sandbox: the attack run x_a, the harmless run x_h, and
    the row of `cls` (`rows.check`). `stubs`: a VCNP mutant's stubbed root-cause files
    (inside site-packages), whose feature-off raises are sites of t. Refused before any run
    when the seed's chain is incomplete or the class has no row."""
    t0 = time.monotonic()
    refused = refusal(seed, cls)
    if refused is not None:
        return refused_result(*refused, cls)
    chain = seed_chain(seed)
    sites = site_files(sandbox.workdir, stubs)
    xa, out_a = run_program(sandbox, seed, chain, run=RUN_ATTACK, sites=sites)
    xh, out_h = harmless_run(sandbox, seed, chain, sites=sites)
    verdict = R.check(cls, xa, xh, chain)
    stderr = [ln for ln in (out_a.get("stderr") or "").splitlines() if ln.strip()]
    tail = f"; stderr: {stderr[-1][:200]!r}" if stderr else ""
    detail = (f"{cls}: the row of Table 2 holds on x_a and x_h" if verdict.holds
              else f"rejected by {verdict.detail}") + tail
    if verdict.warnings:
        detail += "; warning: " + "; ".join(verdict.warnings)
    return VDynResult(
        ok=verdict.holds, detail=detail, cls=cls, failed=list(verdict.failed),
        runs=[O.observations(xa, chain), O.observations(xh, chain)],
        duration_s=time.monotonic() - t0,
        app_output={**out_a, **{f"benign_{k}": v for k, v in out_h.items() if k != "poc_actions"}})



def output_tail(text: str, *, workdir: Path | str | None = None) -> str:
    """The last OUTPUT_TAIL_LINES non-empty lines of `text`, at most
    OUTPUT_TAIL_CHARS characters, with the workdir path removed
    (`VDynResult.app_output`, #80)."""
    if workdir:
        # A whole path only: the container's workdir is `/app`, and a bare replace
        # turned `python/object/apply` into `python/object.ly` (#80 live run).
        root = re.escape(str(workdir).rstrip("/"))
        text = re.sub(rf"{root}/", "", text)
        text = re.sub(rf"{root}(?![\w.-])", ".", text)
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    return "\n".join(lines[-OUTPUT_TAIL_LINES:])[-OUTPUT_TAIL_CHARS:]


def _knows_benign(script: Path) -> bool:
    """Whether the script handles `--benign` (`knows_benign_source`)."""
    try:
        return knows_benign_source(script.read_text())
    except OSError:
        return False


def knows_benign_source(source: str) -> bool:
    """Whether a PoC handles `--benign`: the flag appears as a string in its
    code. A comment or docstring mentioning it does not count. SYNTH checks a
    new PoC with it before verifying (#80)."""
    import ast
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return False
    docstrings = {
        id(node.body[0].value) for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and node.body and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
    }
    return any(
        isinstance(node, ast.Constant) and isinstance(node.value, str)
        and "--benign" in node.value and id(node) not in docstrings
        for node in ast.walk(tree))

