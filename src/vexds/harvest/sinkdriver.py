"""Chain step 3, end to end: an LLM writes the driver, sink-effects runs it, and the
effect only the affected release has names the sink and the witness.

Given a seed with a root cause (sink.vulnerable_functions), the model sees the root
cause's code and its fix diff, the entry points the reverse call graph found (with their
paths down to the root cause), and the report's PoC text. It writes one Python script
that calls an entry point with an attack input carrying the marker VEXMARK. The script
runs on both releases in the sandbox (sinkrun.py: no outside network, a canary on its own
loopback, read-only, its own work folder). When no effect carrying the marker shows up on the affected release only, the
model gets what happened (status, output, effects) and revises it, up to `rounds` times.

A found effect is evidence for the seed's sink and witness, not a PoC for the
benchmark: the driver calls the library directly, an app does not sit in between.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import sinkrun as SR

PROMPT_VERSION = 4         # 3: the loopback canary, sent bytes, effects made with what the library returned; 4: opt-in fixes
ROUNDS = 3
EFFORT = "medium"         # low wrote scripts that missed the flaw (termux-sync, 3 rounds)
MAX_TOKENS = 64000        # medium thought past 16k, then 32k tokens (3 of 18 audit seeds) before writing the script
SHORTER = ("Your last answer ran out of room while still thinking and held no script. Keep the reasoning "
           "short this time: pick one entry point and one attack input, and write the script right away.")
MAX_CODE = 6000

SYSTEM = """You write a short Python script that triggers a known, already fixed vulnerability in a \
Python library, so that a tracer can see its side effect. The script runs twice, once with the \
affected release and once with the fixed release installed, in a sandbox with no outside network \
(loopback only, see below).

Rules for the script:
- `sys.argv[1]` is an empty work folder. Create every file and folder you need inside it, and aim \
every effect (file written, file read, command run, path escaped to) inside it too. An escape \
means escaping a folder you created inside the work folder, never the work folder itself.
- Put the marker string VEXMARK in the attack input so the effect carries it: a file name \
(`.../VEXMARK`), file content, a command (`touch <work>/VEXMARK`), a URL path \
(`http://169.254.169.254/VEXMARK`), a protocol line or an expression.
- Call the library the way an application would: import it and call one of the public entry \
points listed, with the attack input. Build any helper objects it needs (archives, files, \
requests, configs) yourself. Do not call private functions directly, and do not reimplement the \
vulnerable logic.
- Network: nothing outside the sandbox is reachable, but a canary HTTP server listens on port 80 \
of 127.0.0.1, 10.0.0.1 and 169.254.169.254 (its base URL is also in the environment variable \
VEXDS_CANARY). It records every request it gets, including requests made from C code, and \
`/redirect?to=<url>` answers with a 302 to <url>. For an SSRF or a redirect flaw, aim the attack \
URL there. For an injection into a protocol (HTTP headers, SMTP or other commands), let the \
library talk over a real socket to 127.0.0.1 (the canary for HTTP, or a small server your script \
starts on a fixed port) instead of mocking its transport: the bytes the library sends are recorded.
- If the flaw hands the caller something it must never get (a module, a function, an object's \
globals or builtins), do the effect with what the library returned, in your script (for example \
write `<work>/VEXMARK` with the returned `os` module's `open`). An effect made with an object the \
library handed out is credited to the library.
- If the fix only adds a setting the caller has to turn on (a new flag, option value or safe \
mode) and the default behaviour did not change, read `os.environ["VEXDS_RELEASE"]` ("affected" \
or "fixed") and pass that new setting only when it is "fixed", as an application that adopted the \
fix would. Change nothing else between the two runs: the same call with the same attack input. \
Use this only for an opt-in fix; when the fix changes the default, do not read VEXDS_RELEASE.
- Catch exceptions from the library call and print them; print a short line saying whether the \
effect happened. No pip, no subprocess of your own. Do not do the effect yourself with your own \
imports: the tracer only credits effects that the library made or that used what it returned.
- Answer with only the script in one ```python block."""


@dataclass
class Round:
    n: int
    driver: str
    affected_status: str
    fixed_status: str
    only_affected: list[dict] = field(default_factory=list)
    marked: bool = False


@dataclass
class Found:
    seed: str
    found: bool = False
    sink: list | None = None             # [path, qualname, line, source line]
    entry: list | None = None
    effect: dict | None = None
    witness: str | None = None
    rounds: list[Round] = field(default_factory=list)
    opt_in: bool = False                 # found with the fix's setting turned on for the fixed run only
    root_cause: str | None = None        # the root-cause function involved in the effect, and how
    rc_via: str | None = None            # (stack | returned | output): `sinkrun.Effect.root_cause`
    rc_at: list | None = None            # rc_via stack: the root cause's [line, callee] (`Effect.rc_at`)
    outer: list | None = None            # the outermost package frames, outer first (`Effect.outer`)
    replayed_from: str | None = None     # --replay: the earlier run whose drivers were run again
    db_engine: str | None = None         # the database engine the affected run used (dbengine.engine_of_run)
    model: str | None = None
    error: str | None = None

    def to_dict(self):
        return asdict(self)


def installed_path(files: dict[str, str], path: str) -> str:
    """A root cause's path as the release installs it: a repo path (`src/pkg/a.py`) is matched
    to the wheel's `pkg/a.py` the way `entry.locate` matches it, longest match first (#191 review)."""
    if path in files:
        return path
    hits = [f for f in files if path.endswith("/" + f) or f.endswith("/" + path)]
    return max(hits, key=len) if hits else path


def context(seed_dir: Path, report: bool = True, n_entries: int = 6) -> dict:
    """What the model is shown, from the seed and the two releases' wheels."""
    import yaml

    from . import entry as E
    from .rootcause import _diff, _source
    from .vulnfuncs import release_files
    s = yaml.safe_load((seed_dir / "seed.yaml").read_text())
    lib, sink, adv = s["library"], s["sink"], s.get("advisory", {})
    dist = lib["purl"].split("/")[-1]
    aff, fix = lib["affected_version"], lib.get("fixed_version")
    rc = sink.get("vulnerable_functions") or []
    old, new = release_files(dist, aff), (release_files(dist, fix) if fix else {})
    roots, installed = [], []
    for ent in rc:
        for p, q in ent.items():
            installed.append([installed_path(old, p), q])
            a, b = _source(old, installed_path(old, p), q), _source(new, installed_path(new, p), q)
            roots.append({"function": f"{p}: {q}", "affected_code": a[:MAX_CODE],
                          "fix_diff": _diff(a, b) if b else "(not in the fixed release)"})
    rep = None
    poc = ""
    if report:
        try:
            from .reports import gather
            from .sources import aggregate
            rep = gather(aggregate(adv["id"], use_cache=True))
            poc = "\n\n".join(p.text for p in rep.pieces)[:MAX_CODE]
        except Exception as e:                     # the report is optional context
            poc = f"(report not read: {type(e).__name__})"
    ents = E.entry_points(old, rc, lib.get("import_name"), rep)["entries"][:n_entries] if old and rc else []
    names = [lib["import_name"]] if lib.get("import_name") else SR.import_names(old)
    return {"dist": dist, "import_name": ", ".join(names) or dist.replace("-", "_").lower(),
            "watch": [lib["import_name"]] if lib.get("import_name") else [],
            "affected": aff, "fixed": fix, "python": lib.get("python_version") or "3.11",
            "cwe": adv.get("cwe") or s.get("cwe"), "advisory": (adv.get("description") or "")[:3000],
            "root_cause": roots, "roots": installed, "report": poc,
            "entries": [{"name": E.display_name(e), "kind": e["kind"], "reported": bool(e.get("reported")),
                         "path": " -> ".join(p.split(":", 1)[1] for p in e["path"])} for e in ents]}


def user_prompt(ctx: dict) -> str:
    ents = "\n".join(f"- {e['name']} ({e['kind']}{', called in the report' if e['reported'] else ''}): {e['path']}"
                     for e in ctx["entries"]) or "- (none found statically: pick a public API that reaches the root cause)"
    roots = "\n\n".join(f"### {r['function']}\nAffected code:\n```python\n{r['affected_code']}\n```\n"
                        f"Fix diff:\n```diff\n{r['fix_diff']}\n```" for r in ctx["root_cause"])
    return (f"Library: {ctx['dist']} (import {ctx['import_name']}); affected {ctx['affected']}, fixed "
            f"{ctx['fixed']}; Python {ctx['python']}.\nWeakness: {ctx['cwe']}\n\nAdvisory:\n{ctx['advisory']}\n\n"
            f"Report / PoC text (may be empty):\n{ctx['report'] or '(none)'}\n\n"
            f"Root cause (the functions the fix changed that implement the flaw):\n{roots}\n\n"
            f"Public entry points that reach the root cause, with the call path:\n{ents}\n")


def feedback(r: SR.Result) -> str:
    def show(run):
        evs = "\n".join(f"  {e['event']} {e['args'][:2]} at {e['sink'][1]}" for e in run.events[:15]) or "  (none)"
        return f"status: {run.status}\noutput:\n{run.output[-1500:]}\nlibrary effects:\n{evs}"
    only = "\n".join(f"  {e.event} {e.args[:2]} at {e.sink[1]}{' (marked)' if e.marked else ''}"
                     + ("" if e.via == "frame" else f" [via {e.via}]") for e in r.only_affected) or "  (none)"
    fixed_marked = {(e["event"], tuple(e["args"])) for e in r.fixed.events if any(SR.MARKER in a for a in e["args"])}
    both = [e for e in r.affected.events if (e["event"], tuple(e["args"])) in fixed_marked]
    note = ""
    loose = [e for e in r.only_affected if e.marked and not e.root_cause]
    if loose:
        note += ("\n\nThese marked effects happened on the affected release only, but no root-cause function was "
                 "on the call stack, handed out the object that made them, or returned the marked value they "
                 "used, so the flaw did not cause them (for example the script did the harm itself, or other "
                 "library code did):\n"
                 + "\n".join(f"  {e.event} {e.args[:2]} at {e.sink[1]}" for e in loose[:8])
                 + "\nReach the effect through the root cause.")
    if both:
        note = ("\n\nThese marked effects happened on the FIXED release too, so they do not go through the flaw "
                "the fix closed (for example a path or option the old and the new code both allow):\n"
                + "\n".join(f"  {e['event']} {e['args'][:2]} at {e['sink'][1]}" for e in both[:8])
                + "\nUse the fix diff: the input must pass the affected release's check and be refused by the "
                  "check the fix added. If the fix only adds a setting the caller must turn on (the default "
                  "did not change), use VEXDS_RELEASE to turn it on for the fixed release only.")
    if r.opt_in and r.opt_in_dropped:
        note += (f"\n\nYour script reads VEXDS_RELEASE, and {r.opt_in_dropped} affected-only effect(s) were dropped "
                 "because on the fixed release the script never went through the same library entry point. Make "
                 "the same call with the same input on both releases; only the fix's new setting may differ.")
    return (f"The script did not show the vulnerability: no effect carrying VEXMARK, caused by a root-cause "
            f"function, happened on the affected release only.\n\nAffected {r.affected.version}:\n{show(r.affected)}\n\nFixed {r.fixed.version}:\n"
            f"{show(r.fixed)}\n\nEffects only on the affected release:\n{only}{note}\n\n"
            f"Revise the script. Answer with only the script in one ```python block.")


def _code(text: str) -> str | None:
    m = re.search(r"```(?:python3?|py)?[ \t]*\n(.*?)```", text, re.S | re.I)
    return m.group(1) if m else None


def _python(version: str) -> str:
    return shutil.which(f"python{version}") or sys.executable


def accepted(r: SR.Result) -> list:
    """The effects that show the vulnerability: marked, on the affected release only, and caused by
    a root-cause function (on the stack, handed out the object, or returned the marked value)."""
    return [e for e in r.only_affected if e.marked and e.root_cause]


def _take(res: Found, r: SR.Result) -> bool:
    ok = accepted(r)
    if ok:
        e = ok[0]
        res.found, res.sink, res.entry, res.witness = True, e.sink, e.entry, e.witness
        res.effect = {"event": e.event, "args": e.args, "via": e.via}
        res.opt_in, res.root_cause, res.rc_via, res.rc_at = e.opt_in, e.root_cause, e.rc_via, e.rc_at
        res.outer = e.outer
        from .dbengine import engine_of_run
        res.db_engine = engine_of_run(getattr(r.affected, "db", None))
    return bool(ok)


def find(seed_dir: Path, out_dir: Path, rounds: int = ROUNDS, report: bool = True) -> Found:
    from . import judge as J
    res = Found(seed_dir.name)
    try:
        ctx = context(seed_dir, report)
    except Exception as e:
        res.error = f"context: {type(e).__name__}: {e}"
        return res
    if not ctx["root_cause"]:
        res.error = "no root cause in the seed"
        return res
    if not ctx["fixed"]:
        res.error = "no fixed release to compare with"
        return res
    try:
        client, model = J._client()
    except Exception as e:
        res.error = f"no LLM backend: {e}"
        return res
    res.model = model
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "context.json").write_text(json.dumps(ctx, indent=1))
    msgs = [{"role": "user", "content": user_prompt(ctx)}]
    def ask(m):
        with client.messages.stream(model=model, max_tokens=MAX_TOKENS, system=SYSTEM, messages=m,
                                    thinking={"type": "adaptive"}, output_config={"effort": EFFORT}) as st:
            resp = st.get_final_message()
        return resp, "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")

    for n in range(1, rounds + 1):
        resp, text = ask(msgs)
        (out_dir / f"reply-{n}.txt").write_text(f"stop_reason: {resp.stop_reason}\n\n{text}")
        code = _code(text)
        if not code and resp.stop_reason == "max_tokens":      # thought until the limit: ask once more, shorter
            last = msgs[-1]
            resp, text = ask([*msgs[:-1], {"role": "user", "content": f"{last['content']}\n\n{SHORTER}"}])
            (out_dir / f"reply-{n}-retry.txt").write_text(f"stop_reason: {resp.stop_reason}\n\n{text}")
            code = _code(text)
        if not code:
            res.error = f"round {n}: no python block in the reply (stop_reason {resp.stop_reason})"
            break
        drv = out_dir / f"driver-{n}.py"
        drv.write_text(code)
        r = SR.sinkrun(ctx["dist"], ctx.get("watch", []), ctx["affected"], ctx["fixed"], drv,
                       _python(ctx["python"]), roots=ctx.get("roots"))
        if r.error:
            res.error = f"round {n}: {r.error}"
            break
        res.rounds.append(Round(n, code, r.affected.status, r.fixed.status,
                                [asdict(e) for e in r.only_affected], bool(accepted(r))))
        (out_dir / f"result-{n}.json").write_text(json.dumps(r.to_dict(), indent=1))
        if _take(res, r):
            break
        msgs += [{"role": "assistant", "content": text}, {"role": "user", "content": feedback(r)}]
    (out_dir / "found.json").write_text(json.dumps(res.to_dict(), indent=1))
    return res


def replay(seed_dir: Path, src_dir: Path, out_dir: Path, rounds: int = ROUNDS) -> Found:
    """Run the drivers an earlier run wrote (`src_dir/driver-<n>.py`, n = 1..rounds) again, with no
    model call: what the current checks say about the same scripts."""
    res = Found(seed_dir.name, replayed_from=str(src_dir))
    try:
        ctx = context(seed_dir, report=False)
    except Exception as e:
        res.error = f"context: {type(e).__name__}: {e}"
        return res
    if not ctx["root_cause"] or not ctx["fixed"]:
        res.error = "no root cause in the seed" if not ctx["root_cause"] else "no fixed release to compare with"
        return res
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "context.json").write_text(json.dumps(ctx, indent=1))
    for n in range(1, rounds + 1):
        src = src_dir / f"driver-{n}.py"
        if not src.is_file():
            if n == 1:
                res.error = f"no driver-1.py in {src_dir}"
            break
        drv = out_dir / f"driver-{n}.py"
        shutil.copyfile(src, drv)
        r = SR.sinkrun(ctx["dist"], ctx.get("watch", []), ctx["affected"], ctx["fixed"], drv,
                       _python(ctx["python"]), roots=ctx.get("roots"))
        if r.error:
            res.error = f"round {n}: {r.error}"
            break
        res.rounds.append(Round(n, drv.read_text(), r.affected.status, r.fixed.status,
                                [asdict(e) for e in r.only_affected], bool(accepted(r))))
        (out_dir / f"result-{n}.json").write_text(json.dumps(r.to_dict(), indent=1))
        if _take(res, r):
            break
    (out_dir / "found.json").write_text(json.dumps(res.to_dict(), indent=1))
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vexds seed sink-find",
                                 description="An LLM writes a driver for the seed's entry point and root cause; "
                                             "sink-effects runs it on the affected and fixed release in a sandbox; "
                                             "the marked effect only the affected release has is the sink.")
    ap.add_argument("seeds", nargs="+", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--rounds", type=int, default=ROUNDS)
    ap.add_argument("--no-report", action="store_true")
    ap.add_argument("--replay", type=Path, default=None,
                    help="a folder of an earlier run (one subfolder per seed): run its drivers again, no model "
                         "call, up to --rounds of them")
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)       # summary.json even when every seed stops early
    rows = []
    for d in a.seeds:
        r = (replay(d, a.replay / d.name, a.out / d.name, a.rounds) if a.replay
             else find(d, a.out / d.name, a.rounds, not a.no_report))
        rows.append(r.to_dict())
        print(f"{d.name}: {'FOUND' if r.found else 'not found'} after {len(r.rounds)} round(s)"
              + (f": {r.witness} via {r.effect['event']} {r.effect['args'][:1]} sink {r.sink[1]} "
                 f"[{r.sink[3] if len(r.sink) > 3 else ''}] entry {r.entry[1]}"
                 + ("" if r.effect.get("via", "frame") == "frame" else f" [via {r.effect['via']}]")
                 + (" [opt-in fix]" if r.opt_in else "")
                 + f" root cause {r.root_cause} ({r.rc_via})" if r.found else "")
              + (f"  ({r.error})" if r.error else ""), flush=True)
    (a.out / "summary.json").write_text(json.dumps(rows, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
