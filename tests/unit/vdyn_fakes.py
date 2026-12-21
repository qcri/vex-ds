"""A V_dyn verdict written by hand for the tests of its readers (blame, feedback, stores,
reports): a real `dyn.VDynResult` whose runs carry only the observations a reader looks at
(the shape `observe.observations` gives)."""

from __future__ import annotations

from vexds.verify.dyn import VDynResult


def run_obs(run: str, *, started: bool = True, delivered: bool = True, eff=(), client=True,
            poc_actions=(), answer: str | None = "ok", ok: bool | None = True, args=None,
            statuses=(), env: bool | None = True, entry_t: int | None = 1) -> dict:
    """One run's observations. `eff`: a list of channel names (each an event), or None
    (not measured)."""
    return {"run": run, "image": "vuln",
            "driver": {"transport": "http", "started": started, "delivered": delivered,
                       "statuses": list(statuses), "exit_code": None, "request_t": None},
            "answer": answer, "poc_actions": list(poc_actions),
            "recv": started and delivered, "ok": ok, "ok_failure": None if ok else "not ok",
            "eff": None if eff is None else [{"channel": c, "t": 10, "detail": {}} for c in eff],
            "exec": {"entry": entry_t, "root_cause": {}, "sink": {}, "sites": {}},
            "exec_request": {"entry": entry_t, "root_cause": {}, "sink": {}, "sites": {}},
            "err": [], "args": args or {}, "client": client, "env": env, "not_measured": {}}


def v_dyn(*, ok: bool = True, failed=(), cls: str = "affected", x_a: dict | None = None,
          x_h: dict | None = None, app_output: dict | None = None, refused: str | None = None,
          detail: str = "") -> VDynResult:
    """A VDynResult; `failed`: [(run, predicate)] or [(run, predicate, why)]."""
    rows = [tuple(f) if len(f) == 3 else (f[0], f[1], "test") for f in failed]
    return VDynResult(ok=ok and not rows and not refused, detail=detail, cls=cls, failed=rows,
                      refused=refused,
                      runs=[] if refused else [x_a or run_obs("x_a"), x_h or run_obs("x_h")],
                      app_output=dict(app_output or {}))


def run_record(run: str, *, effect: bool = False, ok: bool = True, delivered: bool = True,
               effects_measured: bool = True, answer: str = "ok") -> dict:
    """A run record as an in-container driver prints it (`RunRecord.to_dict`): P started,
    the input `delivered`, answered 200 (or 500 when not `ok`), api_c called, and the
    effect after the sink when `effect`."""
    from vexds.verify.chain.record import DriverRecord, EffectEvent, RunRecord
    chain = [{"ev": "start", "t": 0, "seq": 0, "lib_found": True},
             {"ev": "call", "t": 200, "seq": 1, "role": "entry", "fn": "api_c", "id": 1, "args": {}},
             {"ev": "call", "t": 201, "seq": 2, "role": "root_cause", "fn": "f", "id": 2, "args": {}},
             {"ev": "line", "t": 202, "seq": 3, "role": "sink", "fn": "f", "file": "/l.py", "line": 3}]
    effects = None if not effects_measured else ([EffectEvent("fs_region", 300)] if effect else [])
    return RunRecord(run=run, image="fix", chain=chain, effects=effects, poc_actions=[],
                     driver=DriverRecord("http", True, delivered, (200,) if ok else (500,), None,
                                         answer, 100)).to_dict()


def site_lines(source: str) -> list[int]:
    """The lines of the sites of t the chain tracer finds in a source (`tracer.off_raises`:
    the feature-off raise where the mutations put it); [] when it does not parse."""
    import ast
    from vexds.verify.chain import tracer
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    return [st.lineno for st, _scope, _qual in tracer.off_raises(tree)]
