"""The observations of the paper's Def. run, one function each, every one a pure function
of a `RunRecord` (wiki/decisions/2026-12-21-vdyn-chain-observations.md, "Observations").

    recv     Recv(P,x)      P started and received x                              ④
    ok       Ok(P,x)        P answered x, no error escaping, no failure signalled ① ④
                            (returned with the answer, a record beside Ok)
    eff      Eff(P,x)       the witness's events, each with its time              ②
    exec_    Exec(P,x)      the chain points that executed, each with its first time ①
    err      Err(P,x)       the errors escaping P, with their raising frame       ①
    args     Args(P,x,f)    per chain function f: its calls' arguments and result ①
    client   Client(PoC)    the PoC acted only by delivering its input            ③
    env      Lib in E(P)    Lib's top module can be found when P starts           ①

Not measured. When the collector an observation reads gave nothing (its field of the
record is None, or the tracer never wrote its `start` event, or wrote one with the `error`
that stopped its installation), the function raises
`NotMeasured(observation, reason)`. It never returns a default: "nothing recorded" is not
"nothing happened". `rows.check` turns it into a failed predicate that names itself, so
the sample is rejected (no predicate is ever skipped).

Time is `time.time_ns()` everywhere (tracer, effect channels and driver share the
kernel clock). "First" is the smallest `t`, not call nesting.
"""

from __future__ import annotations

import ast
import posixpath
from dataclasses import dataclass, field

from vexds.verify.chain.record import EffectEvent, RunRecord
from vexds.verify.chain.seedchain import CALLS_PER_FUNCTION, Chain


class NotMeasured(Exception):
    """The collector behind `observation` gave nothing: the observation cannot be evaluated."""

    def __init__(self, observation: str, reason: str):
        super().__init__(f"{observation} not measured: {reason}")
        self.observation = observation
        self.reason = reason


@dataclass(frozen=True)
class Unlocated:
    """A chain point the tracer could not locate: the last `resolve` event of its (role, fn)
    has `found: false`. `stub`: a sink the VCNP mutation removed (its root cause is a
    feature-off stub); `holds_none`: a sink function that was found but holds no call of
    `harmful_calls` (mlflow's storing function; H_c is located elsewhere); `pending`: an
    entry point (or consumer call) that no object was ever bound to: the app may just never
    have imported it, so it is not known to be missing."""
    role: str
    fn: str
    reason: str
    stub: bool = False
    holds_none: bool = False
    pending: bool = False

    def __str__(self) -> str:
        return f"{self.role} {self.fn}: {self.reason}"


@dataclass(frozen=True)
class Exec:
    """Exec(P,x): the chain points that executed, each with the time it first executed.

    entry       api_c's first call, None when never called
    root_cause  each root-cause function (`fn` as the tracer names it) -> first call
    sink        each sink point -> first execution: `file:line` of a sink line, or, when
                the seed's sink is `entry`, each root-cause function entered (not a VCNP
                stub, which the tracer reports as `stub`: a site, not a sink)
    sites       each site of t (`file:line`) -> first execution
    since       None: the whole run; else only what ran from this time on (the request)
    unresolved  the chain points the tracer could not locate (`Unlocated`)
    sites_unmeasured  the site files the tracer could not read: Sites_t is not known
    blind       the points whose recorded hits ended (the tracer's cap) before `since`:
                whether they ran from `since` on is not known
    lib_found   Lib's top module was found when P started (Env)
    located     the tracer roles with some point located (`sink`: a sink call or, with the
                sink `entry`, a root cause)
    sink_elsewhere  each sink point outside the root cause -> first execution with no
                root-cause call on the stack (`under_rc` false): not a sink hit, kept to
                say where the harmful call ran instead (decision page 2026-12-28)
    """
    entry: int | None
    root_cause: dict[str, int]
    sink: dict[str, int]
    sites: dict[str, int]
    since: int | None = None
    unresolved: tuple[Unlocated, ...] = ()
    sites_unmeasured: tuple[str, ...] = ()
    blind: tuple[str, ...] = ()
    lib_found: bool = True
    located: frozenset[str] = frozenset()
    sink_elsewhere: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class ErrorPoint:
    """An error that escaped P (`error` event): where it was raised, and how it was seen."""
    file: str
    line: int
    exc: str
    msg: str
    via: str
    t: int

    @property
    def point(self) -> str:
        return point(self.file, self.line)


def point(file: str, line: int) -> str:
    """A program point as `file:line`, the file normalised (sites, sink lines, errors)."""
    return f"{posixpath.normpath(str(file))}:{int(line)}"


# ---- collectors ------------------------------------------------------------------------

def _driver(r: RunRecord, observation: str):
    if r.skipped:
        raise NotMeasured(observation, r.skipped)
    if r.driver is None:
        raise NotMeasured(observation, "the driver left no record")
    return r.driver


def _chain(r: RunRecord, observation: str) -> list[dict]:
    if r.skipped:
        raise NotMeasured(observation, r.skipped)
    if r.chain is None:
        raise NotMeasured(observation, "no chain trace (_vexds_chain.jsonl missing or unreadable)")
    starts = [e for e in r.chain if e.get("ev") == "start"]
    if not starts:
        raise NotMeasured(observation, "the chain tracer never started (no start event)")
    failed = next((e for e in starts if e.get("error")), None)
    if failed is not None:
        raise NotMeasured(observation, f"the chain tracer failed to install: {failed['error']}")
    return r.chain


def _t(e: dict) -> int:
    return int(e.get("t", 0))


# ---- the eight observations ------------------------------------------------------------

def recv(r: RunRecord) -> bool:
    """Recv(P,x): P started and received x (http: the accepted-connection count rose while
    the PoC ran; cli: P started with the PoC's payload), both read by the driver."""
    d = _driver(r, "Recv")
    if d.started is None:
        raise NotMeasured("Recv", "the driver could not tell whether P started (no chain trace)")
    if d.delivered is None:
        raise NotMeasured("Recv", "the driver could not tell whether the input was delivered")
    return bool(d.started and d.delivered)


def _server_errors(statuses) -> list[int]:
    """The 5xx answers, without 501: http.server sends 501 by itself for a method the
    handler has none for (a PoC's GET health check against a POST-only app)."""
    return [s for s in statuses if 500 <= s <= 599 and s != 501]


def _ok_failure(r: RunRecord) -> str | None:
    """Why Ok(P,x) does not hold, None when it does. Raises NotMeasured."""
    d = _driver(r, "Ok")
    errors = err(r)
    try:
        received = recv(r)
    except NotMeasured as nm:
        raise NotMeasured("Ok", nm.reason) from None
    if not received:
        return "P did not receive x"
    if errors:
        e = errors[0]
        return f"an error escaped P: {e.exc} at {e.point}" + (f" (+{len(errors) - 1} more)" if len(errors) > 1 else "")
    if d.transport == "http":
        failed = _server_errors(d.statuses)
        return f"P answered with a server error ({failed[0]})" if failed else None
    if d.exit_code != 0:
        return "P hung (no exit code)" if d.exit_code is None else f"P exited with {d.exit_code}"
    return None


def ok(r: RunRecord) -> tuple[bool, str | None]:
    """Ok(P,x), and P's answer to x beside it (a record, not part of Ok, #188's
    `answer_differs`). Ok: P received x, no error escaped P (①), and no failure in its
    answer: no 5xx but 501 (http), exit code 0 (cli)."""
    return _ok_failure(r) is None, _driver(r, "Ok").answer


def eff(r: RunRecord) -> list[EffectEvent]:
    """Eff(P,x): the witness's events during the run, in time order (an event whose time is
    unknown last). Eff holds iff the list is not empty; any event at all makes not-Eff false
    (it stays strict)."""
    if r.skipped:
        raise NotMeasured("Eff", r.skipped)
    if r.effects is None:
        raise NotMeasured("Eff", "the effect channel gave no reading")
    return sorted(r.effects, key=lambda e: (e.t is None, e.t or 0))


def exec_(r: RunRecord, chain: Chain, *, request: bool = False) -> Exec:
    """Exec(P,x): api_c, each root-cause function, each sink point and each site of t that
    executed, with its first time. With the seed's sink `entry`, the sink points are the
    root-cause functions entered.

    `request=False`: the whole run, P's startup included (the unlocated-point rule reads it).
    `request=True`: only what ran from the driver's `request_t` on (the record stored as
    `exec_request`); the whole run for cli, where `request_t` is None. The
    chain predicates order the steps themselves (`steps`). A `cap` event is a hit at its own
    time (the tracer writes it at the first hit past the cap); a point whose cap came before
    `request_t` with no hit after it is `blind`."""
    events = _chain(r, "Exec")
    since = r.driver.request_t if (request and r.driver is not None) else None
    entry: int | None = None
    root: dict[str, int] = {}
    sink: dict[str, int] = {}
    elsewhere: dict[str, int] = {}
    sites: dict[str, int] = {}
    capped_before: set[tuple[str, str]] = set()
    per_pid: dict[object, dict[tuple, dict]] = {}
    located: set[str] = set()
    start = next(e for e in events if e.get("ev") == "start")

    def first(d: dict, key: str, t: int) -> None:
        if key not in d or t < d[key]:
            d[key] = t

    def key_of(e: dict) -> tuple[str, str] | None:
        """(kind, key) of a hit: ("entry", ""), ("root_cause", fn), ("sink", point),
        ("site", point); None for any other event."""
        kind, role = e.get("ev"), e.get("role")
        if kind in ("call", "cap") and role == "entry" and "file" not in e:
            return "entry", ""
        if kind in ("call", "cap") and role == "root_cause" and "file" not in e:
            return "root_cause", str(e.get("fn"))
        if kind in ("line", "cap") and role in ("sink", "site") and "file" in e:
            return role, point(e.get("file", ""), e.get("line", 0))
        return None

    for e in events:
        kind, t = e.get("ev"), _t(e)
        if kind == "resolve":
            per_pid.setdefault(e.get("pid"), {})[(e.get("role"), str(e.get("fn")))] = e
            if e.get("found"):
                located.add(str(e.get("role")))
            continue
        hit = key_of(e)
        if hit is None:
            continue
        what, key = hit
        if what == "sink" and chain.sink_is_entry:
            continue                       # the sink is the root cause's entry, read above
        if what == "sink" and e.get("under_rc") is False:
            if since is None or t >= since:
                first(elsewhere, key, t)   # no root-cause call on the stack: not H_c
            continue
        if since is not None and t < since:
            if kind == "cap":
                capped_before.add(hit)
            continue
        if what == "entry":
            entry = t if entry is None else min(entry, t)
        elif what == "root_cause":
            first(root, key, t)
        elif what == "sink" and not chain.sink_is_entry:
            first(sink, key, t)
        elif what == "site":
            first(sites, key, t)

    # The last resolve per (role, fn) decides, in each process; P's own (the process that
    # wrote `start`) takes precedence over a forked child's, which only adds what P has none
    # for (a child's exit may write "not seen at run time" for an entry P resolved).
    last_resolve: dict[tuple, dict] = {}
    for pid, found in per_pid.items():
        if pid != start.get("pid"):
            last_resolve.update(found)
    last_resolve.update(per_pid.get(start.get("pid"), {}))
    if chain.sink_is_entry:
        # Entering a root cause is the sink, except a VCNP stub's (a site, not a sink).
        stubs = {fn for (role, fn), e in last_resolve.items() if role == "sink" and e.get("stub")}
        sink = {fn: t for fn, t in root.items() if fn not in stubs}
    seen = {"entry": {""} if entry is not None else set(), "root_cause": set(root),
            "sink": set(sink), "site": set(sites)}
    blind = tuple(sorted(f"{what} {key}".strip() for what, key in capped_before
                         if key not in seen[what]))
    unresolved = []
    sites_unmeasured = []
    for (role, fn), e in last_resolve.items():
        if e.get("found"):
            continue
        if role == "site_file":
            sites_unmeasured.append(f"{fn}: {e.get('reason', 'not found')}")
            continue
        unresolved.append(Unlocated(role=str(role), fn=fn, reason=str(e.get("reason", "not found")),
                                    stub=bool(e.get("stub")), pending=bool(e.get("pending")),
                                    holds_none=role == "sink" and bool(e.get("holds_none"))))
    return Exec(entry=entry, root_cause=root, sink=sink, sites=sites, since=since,
                unresolved=tuple(unresolved), sites_unmeasured=tuple(sites_unmeasured),
                blind=blind, lib_found=bool(start.get("lib_found", True)),
                located=frozenset(located), sink_elsewhere=elsewhere)


def err(r: RunRecord) -> list[ErrorPoint]:
    """Err(P,x): the errors that escaped P (excepthook, thread hook, the framework's error
    handler), each with its raising frame, in time order."""
    events = _chain(r, "Err")
    return [ErrorPoint(file=str(e.get("file", "")), line=int(e.get("line", 0)),
                       exc=str(e.get("exc", "")), msg=str(e.get("msg", "")),
                       via=str(e.get("via", "")), t=_t(e))
            for e in sorted((e for e in events if e.get("ev") == "error"), key=_t)]


def args(r: RunRecord, *, cap: int = CALLS_PER_FUNCTION) -> dict[str, dict]:
    """Args(P,x,f) for every chain function f the run called: `{fn: {"role", "capped",
    "calls"}}`, each call `{"t", "args", "sha", "short", "result"}` or `{..., "exc", "msg"}`:
    the capped reprs the tracer kept, the sha256 of each argument's whole repr (None: that
    repr failed; the key missing: the tracer wrote none), and the arguments whose repr was
    shortened. Only the calls made while P handled x count: from the driver's
    `request_t` on (http), the whole run for cli; a call before it is P's startup (a fresh
    temp path in every process, #109 review). `capped`: the tracer recorded `cap` calls of
    f in the run, so later calls may be missing. Table 2 uses f = c_P (`Chain.consumer_role`:
    api_c, role `entry`, or the wrapper M.f, role `consumer_call`). A c_P call of the
    harmless run also carries the copies the tracer saved of its file and loopback-URL
    arguments (D6/P8, `arg_file`): `files` {arg: record}, `entry_files` {arg: {key: record}}
    for a dict argument's entries; VCCA ships them, admission does not read them."""
    events = _chain(r, "Args")
    since = r.driver.request_t if r.driver is not None else None
    # Activation ids count per process: a forked child continues its parent's counter, so
    # a call is matched with its end by (pid, id).
    ends = {(e.get("pid"), e.get("id")): e for e in events if e.get("ev") in ("return", "raise")}
    copies: dict[tuple, list[dict]] = {}
    for e in events:
        if e.get("ev") == "arg_file":
            copies.setdefault((e.get("pid"), e.get("id")), []).append(e)
    out: dict[str, dict] = {}
    for e in sorted((e for e in events if e.get("ev") == "call"), key=_t):
        fn = str(e.get("fn"))
        slot = out.setdefault(fn, {"role": e.get("role"), "capped": False, "calls": [], "n": 0})
        slot["n"] += 1
        if since is not None and _t(e) < since:
            continue
        call = {"t": _t(e), "args": dict(e.get("args") or {}), "sha": e.get("arg_sha"),
                "short": list(e.get("args_short") or ())}
        end = ends.get((e.get("pid"), e.get("id")))
        if end is not None and end.get("ev") == "return":
            call["result"] = end.get("result")
        elif end is not None:
            call.update(exc=end.get("exc"), msg=end.get("msg"))
        for c in copies.get((e.get("pid"), e.get("id")), ()):
            rec = {k: v for k, v in c.items()
                   if k not in ("ev", "seq", "t", "pid", "role", "fn", "id", "arg", "key")}
            if "key" in c:
                call.setdefault("entry_files", {}).setdefault(str(c.get("arg")), {})[str(c["key"])] = rec
            else:
                call.setdefault("files", {})[str(c.get("arg"))] = rec
        slot["calls"].append(call)
    for slot in out.values():
        slot["capped"] = slot.pop("n") >= cap
    return out


#: App-side audit events that show code ran in P (decision 2026-11-05-poc-native-lib).
_APP_EXEC_EVENTS = frozenset({"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                              "os.spawn", "os.fork", "os.forkpty", "pickle.find_class"})
_EXEC_BUILTINS = frozenset({"exec", "eval", "compile", "__import__", "breakpoint"})
_OS_MODULES = frozenset({"os", "posix", "nt"})
_OS_EXEC_NAMES = frozenset({"system", "popen", "startfile", "fork", "forkpty"})
_OS_EXEC_PREFIXES = ("exec", "spawn", "posix_spawn")
_EXEC_MODULES = frozenset({"subprocess", "pty", "runpy", "importlib", "ctypes", "code", "codeop",
                           "commands", "popen2"})


def _runs_code(event: str, arg_repr) -> bool:
    """An app audit event that ran code; a `pickle.find_class` only when the global it
    resolves runs code or starts a process (the 2026-11-05 decision's narrowed list)."""
    if event != "pickle.find_class":
        return True
    try:
        module, name = ast.literal_eval(str(arg_repr))[:2]
    except (ValueError, SyntaxError, TypeError):
        module, _, name = str(arg_repr).rpartition(".")
    module, name = str(module), str(name)
    if module in ("builtins", "__builtin__"):
        return name in _EXEC_BUILTINS
    if module in _OS_MODULES:
        return name in _OS_EXEC_NAMES or name.startswith(_OS_EXEC_PREFIXES)
    return module.split(".")[0] in _EXEC_MODULES


def client(r: RunRecord) -> bool:
    """Client(PoC): the PoC wrote no file, started no process, touched no canary itself
    (③: no `{"event", ...}` action recorded). One exception, unchanged from `poc_client`
    (decision 2026-11-05-poc-native-lib): a native load the seed library made in the PoC
    (`allowed_native`) is allowed only when P's own trace shows code execution raised from
    inside Lib (an `audit` event with `via_lib`), so this case also reads ①."""
    if r.skipped:
        raise NotMeasured("Client", r.skipped)
    if r.poc_actions is None:
        raise NotMeasured("Client", "the PoC tracer left no record")
    if any("event" in a for a in r.poc_actions):
        return False
    if not any("allowed_native" in a for a in r.poc_actions):
        return True
    events = _chain(r, "Client")
    return any(e.get("ev") == "audit" and e.get("via_lib") and e.get("event") in _APP_EXEC_EVENTS
               and _runs_code(str(e.get("event")), e.get("args"))
               for e in events)


def env(r: RunRecord) -> bool:
    """Lib in E(P): Lib's top module could be found when P started (the tracer's `start`
    event, `importlib.util.find_spec`, nothing imported). Lib not in E(P) is its negation."""
    events = _chain(r, "Env")
    start = next(e for e in events if e.get("ev") == "start")
    if "lib_found" not in start:
        raise NotMeasured("Env", "the tracer's start event has no lib_found")
    return bool(start["lib_found"])


# ---- the persisted form ----------------------------------------------------------------

def statuses(chain: list[dict] | None) -> tuple[int, ...]:
    """The http statuses P sent (the bootstrap's `status` events), in time order."""
    return tuple(int(e["code"]) for e in sorted(chain or (), key=_t)
                 if e.get("ev") == "status" and isinstance(e.get("code"), int))


def _exec_dict(ex: Exec) -> dict:
    return {"entry": ex.entry, "root_cause": ex.root_cause, "sink": ex.sink, "sites": ex.sites,
            "since": ex.since, "unresolved": [str(u) for u in ex.unresolved],
            "sites_unmeasured": list(ex.sites_unmeasured), "blind": list(ex.blind),
            **({"sink_elsewhere": ex.sink_elsewhere} if ex.sink_elsewhere else {})}


def observations(r: RunRecord, chain: Chain) -> dict:
    """Every observation of one run, as stored in a verdict (sample.json, the database):
    `{run, image, driver, recv, ok, ok_failure, answer, eff, exec, exec_request, err, args,
    client, env, poc_actions, not_measured}`. An observation that could not be evaluated is
    None, and `not_measured` names why. Pure: the same record gives the same dict."""
    out: dict = {"run": r.run, "image": r.image,
                 "driver": None if r.driver is None else {
                     "transport": r.driver.transport, "started": r.driver.started,
                     "delivered": r.driver.delivered, "statuses": list(r.driver.statuses),
                     "exit_code": r.driver.exit_code, "request_t": r.driver.request_t},
                 "answer": None if r.driver is None else r.driver.answer,
                 "poc_actions": r.poc_actions}
    missing: dict[str, str] = {}

    def read(name: str, fn):
        try:
            return fn()
        except NotMeasured as nm:
            missing[name] = nm.reason
            return None

    out["recv"] = read("Recv", lambda: recv(r))
    failure = read("Ok", lambda: _ok_failure(r))
    out["ok"] = None if "Ok" in missing else failure is None
    out["ok_failure"] = failure
    effects = read("Eff", lambda: eff(r))
    out["eff"] = None if effects is None else [{"channel": e.channel, "t": e.t, "detail": e.detail}
                                               for e in effects]
    whole = read("Exec", lambda: exec_(r, chain))
    out["exec"] = None if whole is None else _exec_dict(whole)
    req = None if whole is None else exec_(r, chain, request=True)
    out["exec_request"] = None if req is None else _exec_dict(req)
    errors = read("Err", lambda: err(r))
    out["err"] = None if errors is None else [
        {"file": e.file, "line": e.line, "exc": e.exc, "msg": e.msg, "via": e.via, "t": e.t}
        for e in errors]
    out["args"] = read("Args", lambda: args(r))
    out["client"] = read("Client", lambda: client(r))
    out["env"] = read("Env", lambda: env(r))
    out["not_measured"] = missing
    return out
