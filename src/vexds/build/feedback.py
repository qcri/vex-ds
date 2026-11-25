"""SYNTH's retry feedback (#80): why the last attempt was rejected, in words for the model.

A rejected attempt used to teach the next one nothing: `two_call_loop` regenerated
the app or the PoC with the same prompt. pyyaml (#63) needed 9 attempts: the 8 rejected PoCs all sent
`!!python/object/apply`, which PyYAML 5.3.1's FullLoader refuses; the app said so in
its traceback, and no attempt saw it.

The feedback is built from verdict FIELDS into fixed sentences, plus what the app
itself printed. It never copies the verdict's `detail` (it holds probe names) and
never says how a check works (decision 8 of wiki/decisions/2026-09-30-synth-
targets.md): no probe, role or family name, no nonce, no workdir. `scrub` is the
last guard over the app's own text. Decision: wiki/decisions/2026-10-28-synth-
retry-feedback.md.
"""

from __future__ import annotations

import re

from vexds.build.prompt import TARGET_APP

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
EFFECT_NOT_FROM_LIBRARY = ("The effect appeared, but `{fq_call}` did not cause it. The app "
                           "must hand the input to `{fq_call}` and let it do the dangerous part.")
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
EFFECT_DID_NOT_APPEAR = "The effect did not appear."
POC_NO_BENIGN = ("Your script does not handle `--benign`. With `--benign`, it must send a "
                 "harmless input of the same shape instead of the exploit.")


def _forbidden() -> list[str]:
    """Names that would tell the model how the checks work: every probe in the
    catalogue and the `decides_*` roles. Plain words (the families, the legacy
    roles "required", "recorded") are not scrubbed: they carry no check on their
    own, and "missing 1 required positional argument" must stay readable."""
    from vexds.verify.probes.registry import load_catalogue
    words = set((load_catalogue().get("probes") or {}).keys())
    words |= {"decides_both", "decides_affected", "decides_not_affected"}
    return sorted(words, key=len, reverse=True)


def scrub(text: str) -> str:
    """The app's own text, made safe to show: probe/role/family names removed,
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


def _probe(v, name: str):
    return getattr(v.v_dyn, "probe", lambda n: None)(name)


def _failed(reading) -> bool:
    return reading is not None and reading.measured and not reading.triggered


def poc_acted_itself(reading, effect_observed: bool) -> bool:
    """A failed `poc_client` reading that shows the script acting itself: a recorded
    violation (a file it put, a process it started). The probe also fails when the only
    record is the seed library's native code loaded in the script to build its payload
    and the app then showed no code execution from that library (`allowed_native`, no
    `app_exec_events`). With no effect either, that run says the payload never worked in
    the app, not that the script cheated, so it is judged like any run without the effect
    (featurebyte, #150). With an effect, native code in the script could have written it
    without an audit event (decision 2026-11-05-poc-native-lib), so it stays the script's.
    A reading from before `n_violations` was recorded (missing or null) counts as acting
    itself, as before; so does one whose app showed execution from the library (that run
    failed for another reason the probe saw, not for a payload that never worked)."""
    if not _failed(reading):
        return False
    ev = getattr(reading, "evidence", None) or {}
    n = ev.get("n_violations")
    return (effect_observed or (1 if n is None else n) > 0
            or not ev.get("allowed_native") or bool(ev.get("app_exec_events")))


def retry_feedback(v, target: str, seed) -> str:
    """One paragraph for the next attempt at `target` (`blame(v)`), from a rejected
    verdict. Mirrors `blame`'s order, so the sentence names the failure that put
    the blame there."""
    fq_call = seed.cve.location.fq_call
    out = dict(getattr(v.v_dyn, "app_output", None) or {})
    if target == TARGET_APP:
        if not v.v_spec.ok:
            return SINK_NOT_CALLED.format(fq_call=fq_call)
        if v.v_stat_required and not v.v_stat.ok:
            return FLOW_NOT_SEEN.format(fq_call=fq_call)
        if not v.v_dyn.runnable:
            return _join(APP_DID_NOT_RUN, _reported(out, "stderr"))
        if _failed(_probe(v, "benign_handled")):
            return _join(APP_FAILED_HARMLESS, _reported(out, "benign_stderr", "benign_answer"))
        if v.v_dyn.side_effect_observed:
            return EFFECT_NOT_FROM_LIBRARY.format(fq_call=fq_call)
        return _join(APP_DID_NOT_RUN, _reported(out, "stderr"))
    if poc_acted_itself(_probe(v, "poc_client"), bool(v.v_dyn.side_effect_observed)):
        cli = getattr(getattr(getattr(seed, "synth", None), "poc", None), "transport", "http") != "http"
        return _join(POC_CAUSED_EFFECT, _what_the_script_did(out.get("poc_actions"), cli=cli))
    if _failed(_probe(v, "benign_no_effect")):
        return POC_BENIGN_HAD_EFFECT
    if _failed(_probe(v, "poc_delivered")):
        return POC_NOT_DELIVERED
    return _join(EFFECT_DID_NOT_APPEAR, _reported(out, "stderr", "answer"))


def _what_the_script_did(actions, *, cli: bool = False) -> str:
    """The script's own recorded actions (`app_output["poc_actions"]`, workdir and nonce
    already removed), one fixed sentence each, at most three. Only the target is quoted,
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
