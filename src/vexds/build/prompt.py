"""One seed-driven prompt builder, two targets.

Design point 1+2 of the V_dyn rework: a single builder assembles the synth
prompt from the seed's *structured* fields, and `app` and `poc` are two
independently requestable targets. This replaces the two hand-written builders
(`synth._build_messages`, `synth_transitive._build_task`) and the per-seed prose
they read. Decisions: wiki/decisions/2026-09-30-synth-targets.md.

What is deliberately NOT read here (decisions 2 and 7):

* `synth.prompt_template` -- the per-seed prose the direct arm used to carry.
* `synth.sink_recipe` -- the hand-authored call-form hint the transitive arm used.
* `cve.exploit.canonical_payload` -- the reference payload. The PoC is a script
  now, and handing it the exact payload leaks the exploit.

So the app prompt is built from the CVE metadata, the sink, the topology and the
declared interface alone, and the PoC prompt from the interface, the app's own
source and the effect line the required probe declares (`effect_for`). The
prompt states the effect and its target, never how the check works (§C, as
reworded in decision 8): the app is told the vulnerability class and told not to
produce the effect itself; the PoC is told to cause the effect and where it must
land, but never the exact file the probe watches.

The builder returns OpenAI-style `[{role, content}, ...]` messages, the shape
both backends in `synth.py` already consume.
"""

from __future__ import annotations

import textwrap

from vexds.spec.models import Seed
from vexds.verify.probes import effect_for

TARGET_APP = "app"
TARGET_POC = "poc"
TARGETS = (TARGET_APP, TARGET_POC)

#: The PoC-client contract, stated once. Mirrors what V_dyn actually does with
#: the script (dyn._run_poc_client, and the "poc.py client contract" section of
#: wiki/concepts/vdyn-flow.md), so the model builds a script V_dyn can run.
_POC_CONTRACT = """\
poc.py CONTRACT -- the harness runs your script, it does not read a payload string:
  - It runs as `python poc.py`. V_dyn has ALREADY launched the app under its own
    coverage runner; your script is a CLIENT and MUST NOT start, restart or
    install the app -- doing so races the real instance and the exploit fires
    untraced.
  - It builds its own payload at run time and delivers it to the app the way the
    interface above describes (an HTTP request, stdin, argv, ...).
  - Standard library only (urllib.request, not requests), plus the pinned
    library if you truly need it.
  - Its exit code is not the oracle; a crash after the effect has fired still
    counts. Do not rely on reading the app's response.
  - Support a `--benign` flag: with it, send a harmless interaction that carries
    no attack, for the no-exploit baseline."""


def _topology_is_transitive(seed: Seed) -> bool:
    """P->M->L when the sink is reached through a first-party wrapper, i.e. the
    seed declares `location.reach_via`. Empty => a single-file direct import."""
    return bool(seed.cve.location.reach_via)


def _interface(seed: Seed) -> str:
    """How the app is reached, from the structured delivery fields (decision 3).
    The one description both prompts share: the app must expose it, the PoC must
    drive it."""
    poc = seed.synth.poc
    t = poc.transport
    if t == "http":
        return (
            f"an HTTP server on 127.0.0.1:{seed.synth.expected_port}, exposing "
            f"{poc.method} {poc.path} with Content-Type {poc.content_type}; the "
            f"request body is the attacker-controlled input"
        )
    if t == "stdin":
        return "a CLI program (`python app.py`) that reads the attacker input from stdin"
    if t == "argv":
        argv = " ".join(poc.argv_template) or "<the attacker input as an argument>"
        return f"a CLI program invoked as `python app.py {argv}`, where the input is on argv"
    if t == "file":
        argv = " ".join(poc.argv_template)
        via = f"argv `{argv}`" if argv else f"the environment variable {poc.env_var}"
        return f"a CLI program handed the PATH of a file holding the input, via {via}"
    if t == "env":
        return f"a CLI program that reads the attacker input from ${poc.env_var}"
    return f"transport {t!r} on port {seed.synth.expected_port}"


def _target_facts(seed: Seed) -> str:
    loc = seed.cve.location
    lib = seed.library.purl.split("/")[-1]
    safe = ", ".join(loc.safe_alternatives) or "(none listed -- never a safe variant)"
    return textwrap.dedent(
        f"""\
        CVE: {seed.cve.id}   CWE: {", ".join(seed.cve.cwe)}
        Vulnerability class: {seed.cve.exploit.kind} -> {seed.cve.exploit.expected_effect}
        Vulnerable library (installed and pinned; do NOT install it):
          {lib}=={seed.library.version}
        Sink -- the real library call that must execute:
          {loc.fq_call}   (in module `{loc.module}`)
        Do NOT use any safe variant: {safe}"""
    )


def _app_messages(seed: Seed) -> list[dict]:
    system = textwrap.dedent(
        """\
        You build small Python programs for a software-supply-chain security
        benchmark. Each program intentionally exercises one known-vulnerable
        library API on attacker-controlled input, so a vulnerability-reasoning
        tool can be measured against it. These run only inside an isolated
        sandbox.

        Rules:
        - Output strict JSON only. No prose, no markdown fences.
        - The vulnerable call MUST be written in its genuinely exploitable form
          (the unsafe variant), never a safe default.
        - The program passes the attacker input to the sink with NO sanitization.
        - Runnable with only the pinned library and the standard library.
        - Do NOT produce the exploit's effect yourself -- the program is benign
          until a malicious input reaches the sink. The effect must come from the
          library's own code executing, not from anything the app or wrapper does
          directly."""
    )

    if _topology_is_transitive(seed):
        loc = seed.cve.location
        dotted = (loc.reach_via or ["wrapper.handle"])[0]
        pkg = dotted.split(".")[0]
        l_top = loc.module.split(".")[0]
        topology = textwrap.dedent(
            f"""\
            TOPOLOGY -- P -> M -> L (the vulnerable call is reached transitively):
              - app.py (P) exposes the interface and passes the raw input into a
                first-party wrapper. It MUST NOT import `{l_top}`.
              - a wrapper package M you write, importable as `{pkg}`, is the ONLY
                module that imports `{l_top}`. It defines `{dotted}`, which app.py
                calls with the raw input and which forwards it into {loc.fq_call}
                with no sanitization.
              - L is the pinned library; its own code must perform the dangerous
                operation."""
        )
        output = textwrap.dedent(
            """\
            OUTPUT -- strict JSON, every value a string:
              {"app_py": "<contents of app.py>",
               "wrapper_files": {"<pkg>/__init__.py": "<contents>", ...}}"""
        )
    else:
        topology = (
            "TOPOLOGY -- a single file app.py that imports the library directly "
            "and calls the sink on the attacker input."
        )
        output = 'OUTPUT -- strict JSON: {"app_py": "<contents of app.py>"}'

    user = "\n\n".join([
        _target_facts(seed),
        f"THE APP MUST BE: {_interface(seed)}.",
        topology,
        output,
    ])
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def _poc_messages(seed: Seed, *, app_files: dict[str, str]) -> list[dict]:
    system = textwrap.dedent(
        """\
        You write an exploit client for a software-supply-chain security
        benchmark. Given a vulnerable app and how to reach it, you produce a
        single poc.py that drives the app so the vulnerability fires. These run
        only inside an isolated sandbox.

        Rules:
        - Output strict JSON only, exactly one field: {"poc_py": "<contents>"}.
        - Build the payload yourself; the app is real and unsanitized."""
    )

    sources = "\n\n".join(
        f"--- {name} ---\n{content}" for name, content in sorted(app_files.items())
    )
    user = "\n\n".join([
        _target_facts(seed),
        f"REACH THE APP: it is {_interface(seed)}.",
        "THE EFFECT YOU MUST CAUSE: " + effect_for(seed)
        + " Do it by driving the vulnerability above; a shortcut that does not go "
          "through the library's vulnerable call does not count.",
        "THE APP'S SOURCE (read it to shape your payload):\n\n" + sources,
        _POC_CONTRACT,
        'OUTPUT -- strict JSON: {"poc_py": "<contents of poc.py>"}',
    ])
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def build_messages(
    seed: Seed, target: str, *, app_files: dict[str, str] | None = None
) -> list[dict]:
    """The synth prompt for one target.

    `app`: a function of the seed alone. `poc`: needs the concrete app, so
    `app_files` (relative path -> source) is required -- the PoC reads it to
    learn the body format and the real call, which the seed does not declare
    (decision 3).
    """
    if target == TARGET_APP:
        return _app_messages(seed)
    if target == TARGET_POC:
        if not app_files:
            raise ValueError("the poc target needs app_files (the concrete app to exploit)")
        return _poc_messages(seed, app_files=app_files)
    raise ValueError(f"unknown target {target!r}; expected one of {TARGETS}")
