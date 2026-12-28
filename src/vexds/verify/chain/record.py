"""The run record: what one run of P on one input left, merged by the driver (collector
④) from the chain tracer (①), the effect channels (②), the PoC tracer (③) and its own
readings. Every observation (`observe.py`) is a pure function of it.

A field that is None means its collector gave nothing: the observations that need it
cannot be evaluated (`observe.NotMeasured`), which is never read as "nothing happened".
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal

#: The tracer's output file, in the workdir.
CHAIN_FILE = "_vexds_chain.jsonl"

RUN_ATTACK = "x_a"
RUN_HARMLESS = "x_h"


@dataclass(frozen=True)
class DriverRecord:
    """The driver's own readings (④).

    transport   "http" | "cli"
    started     P started (http: bound its port, or a non-server ran to a clean exit;
                cli: the bootstrap ran the app's code). None = not readable (cli: the
                tracer never started)
    delivered   the input reached P: http, the accepted-connection counter rose while the
                PoC ran; cli, the PoC's payload was built and placed. None = not readable.
    statuses    the http statuses P sent (empty: none recorded, e.g. a server that does
                not go through `send_response`; always empty for cli)
    exit_code   cli: P's exit code, None on a hang; http: None, or a non-server's code
    answer      P's answer to x (the PoC's last printed line for http, P's stdout for
                cli), capped; None when there is none. A record beside Ok, never part of it.
    request_t   `time.time_ns()` when the PoC started delivering x; None for cli, where the
                whole run is the request. Calls before it are P's startup (`observe.args`).
    """
    transport: Literal["http", "cli"]
    started: bool | None
    delivered: bool | None
    statuses: tuple[int, ...] = ()
    exit_code: int | None = None
    answer: str | None = None
    request_t: int | None = None


@dataclass(frozen=True)
class EffectEvent:
    """One event of the seed's witness (②), with the time it occurred (`time.time_ns()`
    clock: when the watched file was written, the canary's receive time, the file-read
    canary's audit event, the audit event that deleted the marker). `channel`: fs_region |
    ssrf_canary | file_read_canary | file_delete. `t` None: the effect occurred at an unknown
    time (a marker gone with no audit event naming it): Eff holds, Exploit is not measured."""
    channel: str
    t: int | None
    detail: dict = field(default_factory=dict)


@dataclass(frozen=True)
class RunRecord:
    """One run. `run`: x_a (attack) or x_h (harmless); `image`: vuln (Lib@vuln, every
    admission run) or fix (Lib@fix, the #188 audit). `chain`: the tracer's events
    (`load_chain_events`); `effects`: the witness's events; `poc_actions`: what the PoC
    tracer flagged (③), each `{"event", "target"}` or `{"allowed_native", "library"}`
    (decision 2026-11-05-poc-native-lib). None = that collector gave nothing."""
    run: Literal["x_a", "x_h"]
    image: Literal["vuln", "fix"]
    driver: DriverRecord | None
    chain: list[dict] | None
    effects: list[EffectEvent] | None
    poc_actions: list[dict] | None
    #: Why the run did not take place (the PoC does not handle `--benign`, ...): then every
    #: collector gave nothing, and each observation is not measured with this reason.
    skipped: str | None = None

    def to_dict(self) -> dict:
        """The record as JSON (it crosses the container hop whole)."""
        return {"run": self.run, "image": self.image,
                "driver": None if self.driver is None else asdict(self.driver),
                "chain": self.chain,
                "effects": None if self.effects is None else [asdict(e) for e in self.effects],
                "poc_actions": self.poc_actions, "skipped": self.skipped}

    @classmethod
    def from_dict(cls, d: dict) -> "RunRecord":
        drv = d.get("driver")
        effects = d.get("effects")
        return cls(run=d["run"], image=d.get("image", "vuln"),
                   driver=None if drv is None else DriverRecord(
                       transport=drv["transport"],
                       started=None if drv.get("started") is None else bool(drv["started"]),
                       delivered=drv.get("delivered"),
                       statuses=tuple(drv.get("statuses") or ()), exit_code=drv.get("exit_code"),
                       answer=drv.get("answer"), request_t=drv.get("request_t")),
                   chain=d.get("chain"),
                   effects=None if effects is None else [
                       EffectEvent(e["channel"], None if e.get("t") is None else int(e["t"]),
                                   dict(e.get("detail") or {}))
                       for e in effects],
                   poc_actions=d.get("poc_actions"), skipped=d.get("skipped"))


def skipped_run(run: str, image: str, why: str) -> RunRecord:
    """A run that did not take place: no collector gave anything, for the reason `why`."""
    return RunRecord(run=run, image=image, driver=None, chain=None, effects=None,
                     poc_actions=None, skipped=why)


def load_chain_events(path: str | Path) -> list[dict] | None:
    """The tracer's events from its `_vexds_chain.jsonl`, in time order (`t`, then `pid`,
    then `seq`: a forked child writes its own `seq` from 0 into the same file); None when
    the file is missing or unreadable (the chain was not measured). A line that is not a
    JSON object (the last one cut short when P was killed) is skipped."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    events = []
    for line in text.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if isinstance(ev, dict):
            events.append(ev)
    def key(e):
        return tuple(e.get(k) if isinstance(e.get(k), int) else 0 for k in ("t", "pid", "seq"))
    events.sort(key=key)
    return events
