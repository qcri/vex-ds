"""The run record: what one run of P on one input left, merged by the driver (collector
④) from the chain tracer (①), the effect channels (②), the PoC tracer (③) and its own
readings. Every observation (`observe.py`) is a pure function of it.

A field that is None means its collector gave nothing: the observations that need it
cannot be evaluated (`observe.NotMeasured`), which is never read as "nothing happened".
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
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
                cli: the interpreter ran the app)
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
    started: bool
    delivered: bool | None
    statuses: tuple[int, ...] = ()
    exit_code: int | None = None
    answer: str | None = None
    request_t: int | None = None


@dataclass(frozen=True)
class EffectEvent:
    """One event of the seed's witness (②), with the time it occurred (`time.time_ns()`
    clock: the watched file's `st_mtime_ns`, the canary's receive time, the file-read
    canary's audit event). `channel`: fs_region | ssrf_canary | file_read_canary."""
    channel: str
    t: int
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


def load_chain_events(path: str | Path) -> list[dict] | None:
    """The tracer's events from its `_vexds_chain.jsonl`, in `seq` order; None when the
    file is missing or unreadable (the chain was not measured). A line that is not a JSON
    object (the last one cut short when P was killed) is skipped."""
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
    events.sort(key=lambda e: e.get("seq", 0) if isinstance(e.get("seq"), int) else 0)
    return events
