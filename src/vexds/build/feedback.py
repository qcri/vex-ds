"""SYNTH's retry feedback (#80): why the last attempt was rejected, in words for the model.

A rejected attempt used to teach the next one nothing: `two_call_loop` regenerated
the app or the PoC with the same prompt. pyyaml (#63) needed 9 attempts: the 8 rejected PoCs all sent
`!!python/object/apply`, which PyYAML 5.3.1's FullLoader refuses; the app said so in
its traceback, and no attempt saw it.

The feedback is built from verdict FIELDS into fixed sentences, plus what the app
itself printed. It never copies the verdict's `detail` (it holds predicate names) and
never says how a check works (decision 8 of wiki/decisions/2026-09-30-synth-
targets.md): no predicate or run name, no workdir. `scrub` is the
last guard over the app's own text. Decision: wiki/decisions/2026-10-28-synth-
retry-feedback.md.
"""

from __future__ import annotations

import re

from vexds.build.prompt import TARGET_APP
from vexds.verify.chain import record, rows, steps

#: How many rejected attempts a prompt carries, the most recent ones (#80, Jawed).
KEEP = 3
#: The app's own text in one sentence: at most this many characters each.
TEXT_CAP = 1200

#: Fixed sentences, one per failure the loop can see. Each names what went wrong
#: in the prompt's own terms (the sink, the effect, `--benign`), never a check.
SINK_NOT_CALLED = ("The app did not call `{fq_call}` on the attacker-controlled input. "
                   "It must pass that input to `{fq_call}`.")
FLOW_NOT_SEEN = ("A reader of the app's source could not follow the attacker-controlled "
                 "input into `{fq_call}`. Pass it there plainly, without indirection.")
APP_DID_NOT_RUN = "The app did not start, or it stopped before it could handle a request."
APP_FAILED_HARMLESS = "The app failed on an ordinary, harmless input of the expected shape."
APP_SKIPPED_CALL_HARMLESS = ("The app did not call `{fq_call}` on the harmless input. It must pass "
                             "every input of the expected shape to `{fq_call}`, a harmless one too.")
WRAPPER_NOT_A_FUNCTION = ("The app's wrapper `{wrapper}` must be an ordinary Python function: define "
                          "it with `def` in the wrapper package itself, and call `{fq_call}` in it. Do "
                          "not bind that name to a built-in, a `functools.partial` or an object from "
                          "another package.")
EFFECT_NOT_FROM_LIBRARY = ("The effect appeared, but `{fq_call}` did not cause it. The app "
                           "must hand the input to `{fq_call}` and let it do the dangerous part.")
LIBRARY_PART_NOT_REACHED = ("The app called `{fq_call}`, but the input never reached the part of the "
                            "library that does the dangerous work. Pass it so that `{fq_call}` "
                            "processes it fully, as the advisory describes.")
POC_CAUSED_EFFECT = ("Your script must only deliver input to the app. It must not cause the "
                     "effect itself or start other programs.")
#: What the script did, when the run recorded it: one fixed sentence per kind of action, never
#: the recorded event's own name (some name the checks). A file the script put on the app's
#: machine says where such a file must come from (Studlyf_v2 and the ATS freeze run,
#: 2026-11-11/12: every PoC wrote the pickle to /tmp itself, and the bare sentence above never
#: said what to change). Where it must come from depends on who delivers the input: the app's
#: own requests (http), or the payload the script prints (the CLI transports, where the script
#: runs before the app exists).
POC_WROTE_FILE = ("Your script put `{target}` on the app's machine itself. A file the exploit "
                  "needs there must get there through the app's own requests (for example a "
                  "route that saves what it receives), not by your script writing it.")
POC_WROTE_FILE_CLI = ("Your script put `{target}` on the app's machine itself. A file the exploit "
                      "needs there must come from the payload your script prints to stdout, "
                      "which the app receives, not by your script writing it.")
POC_DELETED = "Your script deleted `{target}` itself."
POC_READ = "Your script read `{target}` itself."
POC_CONNECTED = "Your script connected to `{target}` itself."
POC_STARTED = "Your script started or loaded `{target}` itself."
POC_STARTED_UNNAMED = "Your script started another process itself."
#: The runner's events (verify/dyn.py `_POC_AUDIT_RUNNER`), by the sentence that describes them.
#: An event not listed here adds no sentence.
_PLACES = frozenset({"open", "os.rename", "os.symlink", "os.link", "os.mkdir", "os.truncate",
                     "shutil.copyfile", "shutil.copytree", "shutil.move", "sqlite3.connect"})
_DELETES = frozenset({"os.remove", "os.rmdir", "shutil.rmtree"})
_READS = frozenset({"read_app_source", "read_canary"})
_CONNECTS = frozenset({"socket.connect"})
_STARTS = frozenset({"subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.posix_spawn",
                     "os.spawn", "os.exec", "ctypes.dlopen", "ctypes.dlsym", "ctypes.dlsym/handle"})
POC_BENIGN_HAD_EFFECT = ("With `--benign` your script caused the effect too. The harmless "
                         "input must be harmless: same shape, no exploit.")
POC_NOT_DELIVERED = "Your script's input did not reach the app."
POC_BENIGN_NOT_DELIVERED = "With `--benign` your script's input did not reach the app."
EFFECT_DID_NOT_APPEAR = "The effect did not appear."
#: The attack reached the app but stopped short inside it, with no effect, while the app is
#: sound (it calls `{fq_call}`, and its source shows the input going there): one sentence
#: per step the input failed to reach (Jawed, 2026-12-23).
POC_CALL_NOT_REACHED = ("Your script's input reached the app, but the app never passed it to "
                        "`{fq_call}`. Send it the way the app hands its input to `{fq_call}`.")
POC_ROOT_CAUSE_NOT_REACHED = ("Your script's input reached `{fq_call}`, but the library's "
                              "vulnerable code never ran on it. Shape the input so that "
                              "`{fq_call}` takes the vulnerable path the advisory describes.")
POC_SINK_NOT_REACHED = ("Your script's input reached the library's vulnerable code, but the "
                        "dangerous operation never ran. Shape the input so that it goes all "
                        "the way to it, as the advisory describes.")
POC_NO_BENIGN = ("Your script does not handle `--benign`. With `--benign`, it must send a "
                 "harmless input of the same shape instead of the exploit.")


def _forbidden() -> list[str]:
    """Names that would tell the model how the checks work: the predicates of Table 2's
    rows (`rows.PREDICATES`: `Exploit`, `Pass_H_c`, `Blocked`, ...) and the names their
    failures take (`Pass_H_c_order`, `Blocked_halt_H_c`, ...: `rows.causes_of`), the effect channels and the
    runs' names. `Ok` and `Client` are left out: the plain words must stay readable."""
    from vexds.verify.chain import effects
    words = {c for n in rows.PREDICATES for c in (n, *rows.causes_of(n))} - {rows.OK, rows.CLIENT}
    words |= {effects.FS_REGION, effects.SSRF_CANARY, effects.FILE_READ_CANARY, "x_a", "x_h"}
    return sorted(words, key=len, reverse=True)


def scrub(text: str) -> str:
    """The app's own text, made safe to show: the checks' names removed,
    capped at TEXT_CAP characters (its end, where a traceback says what failed)."""
    for word in _forbidden():
        text = re.sub(rf"\b{re.escape(word)}\b", "...", text)
    return text.strip()[-TEXT_CAP:]


def _reported(out: dict, *keys: str) -> str:
    """What the app reported under the first of `keys` that holds anything, quoted."""
    parts = []
    labels = {"stderr": "The app's error output", "answer": "The app's answer",
              "benign_stderr": "The app's error output", "benign_answer": "The app's answer"}
    for key in keys:
        text = scrub(str(out.get(key) or ""))
        if text:
            parts.append(f"{labels.get(key, key)}:\n{text}")
    return "\n".join(parts)


def poc_acted_itself(v_dyn) -> bool:
    """Client(PoC) failed on the attack run because the script acted itself: a recorded
    action of its own (a file it put, a process it started). Client also fails when the
    only record is the seed library's native code loaded in the script to build its
    payload and P then showed no code execution from that library; with no effect either,
    that run says the payload never worked in P, not that the script cheated, so it is
    judged like any run without the effect (featurebyte, #150). With an effect, native
    code in the script could have written it without an audit event (decision
    2026-11-05-poc-native-lib), so it stays the script's. So does an effect when Client
    could not be measured (the script left no record of its actions): nothing shows the
    app's library made it."""
    attack = v_dyn.run(record.RUN_ATTACK) or {}
    if attack.get("client") is None:
        return bool(attack.get("eff")) and f"{record.RUN_ATTACK}:{rows.CLIENT}" in v_dyn.causes
    if attack.get("client") is not False:
        return False
    acted = any("event" in a for a in attack.get("poc_actions") or ())
    return acted or bool(attack.get("eff"))


def retry_feedback(v, target: str, seed) -> str:
    """One paragraph for the next attempt at `target` (`blame(v)`), from a rejected
    verdict. Mirrors `blame`: V_spec, V_stat and an app that never started first, then
    V_dyn's deciding cause (`rejection.deciding_cause`), so the sentence names the
    failure that put the blame there."""
    from vexds.store.rejection import deciding_cause
    fq_call = seed.cve.location.fq_call
    out = dict(getattr(v.v_dyn, "app_output", None) or {})
    cause = deciding_cause(v.v_dyn.causes, v.v_dyn.side_effect_observed) or ""
    run, _, name = cause.partition(":")
    step = name[len(rows.PASS) + 1:].removesuffix(f"_{steps.ORDER}") if name.startswith(rows.PASS + "_") else ""
    if target == TARGET_APP:
        if not v.v_spec.ok:
            return SINK_NOT_CALLED.format(fq_call=fq_call)
        if v.v_stat_required and not v.v_stat.ok:
            return FLOW_NOT_SEEN.format(fq_call=fq_call)
        if not v.v_dyn.runnable:
            return _join(APP_DID_NOT_RUN, _reported(out, "stderr"))
        if name == rows.OK:
            return _join(APP_FAILED_HARMLESS, _reported(out, "benign_stderr", "benign_answer"))
        if step == f"{steps.C_P}_{steps.UNLOCATED}":
            return WRAPPER_NOT_A_FUNCTION.format(fq_call=fq_call, wrapper="`, `".join(
                seed.cve.location.reach_via))
        if step in (steps.C_P, steps.API_C):
            return (APP_SKIPPED_CALL_HARMLESS if run == record.RUN_HARMLESS
                    else SINK_NOT_CALLED).format(fq_call=fq_call)
        if step in (steps.F_C, steps.H_C):
            return LIBRARY_PART_NOT_REACHED.format(fq_call=fq_call)
        if v.v_dyn.side_effect_observed:
            return EFFECT_NOT_FROM_LIBRARY.format(fq_call=fq_call)
        return _join(APP_DID_NOT_RUN, _reported(out, "stderr"))
    if poc_acted_itself(v.v_dyn):
        cli = getattr(getattr(getattr(seed, "synth", None), "poc", None), "transport", "http") != "http"
        return _join(POC_CAUSED_EFFECT, _what_the_script_did(out.get("poc_actions"), cli=cli))
    if run == record.RUN_HARMLESS and name == rows.NOT_EFF:
        return POC_BENIGN_HAD_EFFECT
    if step == steps.RECV:
        return POC_NOT_DELIVERED if run == record.RUN_ATTACK else POC_BENIGN_NOT_DELIVERED
    short = {steps.C_P: POC_CALL_NOT_REACHED, steps.API_C: POC_CALL_NOT_REACHED,
             steps.F_C: POC_ROOT_CAUSE_NOT_REACHED, steps.H_C: POC_SINK_NOT_REACHED}.get(step)
    if run == record.RUN_ATTACK and short is not None:
        return _join(short.format(fq_call=fq_call), _reported(out, "stderr", "answer"))
    return _join(EFFECT_DID_NOT_APPEAR, _reported(out, "stderr", "answer"))


def _what_the_script_did(actions, *, cli: bool = False) -> str:
    """The script's own recorded actions (`app_output["poc_actions"]`, workdir already
    removed), one fixed sentence each, at most three. Only the target is quoted,
    scrubbed; the event's name never reaches the prompt."""
    seen, lines = set(), []
    for rec in actions or []:
        event, target = str(rec.get("event") or ""), scrub(str(rec.get("target") or ""))[:200]
        line = _sentence(event, target, cli)
        if not line or line in seen:
            continue
        seen.add(line)
        lines.append(line)
        if len(lines) == 3:
            break
    return "\n".join(lines)


def _sentence(event: str, target: str, cli: bool) -> str:
    if event in _PLACES:
        return (POC_WROTE_FILE_CLI if cli else POC_WROTE_FILE).format(target=target)
    if event in _DELETES:
        return POC_DELETED.format(target=target)
    if event in _READS:
        return POC_READ.format(target=target)
    if event in _CONNECTS:
        return POC_CONNECTED.format(target=target)
    if event in _STARTS:
        return POC_STARTED.format(target=target) if target else POC_STARTED_UNNAMED
    return ""


def _join(sentence: str, reported: str) -> str:
    return f"{sentence}\n{reported}" if reported else sentence


def keep(history: list[str], new: str) -> list[str]:
    """The history with `new` added, the most recent KEEP entries."""
    return [*history, new][-KEEP:]


__all__ = ["KEEP", "POC_NO_BENIGN", "TEXT_CAP", "keep", "poc_acted_itself", "retry_feedback", "scrub"]
