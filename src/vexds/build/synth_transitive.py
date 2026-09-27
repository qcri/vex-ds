"""Transitive Synth stage (P -> M -> L) -- LLM-generated closure.

`synth.run_synth` emits a single-file, DIRECT-import app. This module is its
transitive analogue: given a transitive seed (``Seed.app is not None``), it asks
the LLM to author the WHOLE closure --

    * P = app.py       the app entry; imports ONLY the wrapper, never L.
    * M = a wrapper package the model writes; the SOLE importer of the real
          CVE library L, calling the sink c.loc on the attacker input.
    * PoC              an input that fires the sink INSIDE L (one file side-effect).

The prompt is **seed-driven**: every hard constraint is read from the seed's own
CVE-advisory metadata -- the sink (`location.fq_call` in `location.module`), the
wrapper symbol app.py must call (`location.reach_via`), the endpoint
(`synth.poc`), the runtime library function that must execute
(`v_dyn.library_reach_function`), and the observable marker
(`v_dyn.side_effect_path`). Nothing is hand-authored per fixture, so the app is
genuinely model-generated and grounded only in the CVE record.

The output is validated exactly like the hand-authored fixtures: it is run
through the real V = V_spec ∧ V_stat ∧ V_dyn gate (see
experiments/_retired/synth_transitive_run.py; the live driver is run_rq1.py
--synthesize). This module only produces the artifact;
it does not judge it.
"""
from __future__ import annotations

import re
import textwrap
from dataclasses import dataclass

from vexds.spec.models import Seed
from vexds.build.synth import _client, _extract_json_object, _run_poc_builder


@dataclass
class TransitiveSynthOutput:
    # Relative path -> file contents. Always contains "app.py" (P) plus one or
    # more wrapper-package files (M), e.g. "config_ingest/__init__.py".
    files: dict[str, str]
    poc_body: str
    model: str
    backend: str
    prompt_id: str
    raw_response: str
    plan: str | None = None
    poc_kind: str = "direct"           # "direct" | "builder"
    poc_builder: str | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


def _reach(seed: Seed) -> tuple[str, str, str]:
    """Return (dotted symbol app.py calls, wrapper package, wrapper function).

    Derived from the seed's ``location.reach_via`` -- the same field V_spec and
    the mutators key on -- so the generated wrapper matches what the gate expects.
    e.g. "config_ingest.parse_config" -> ("config_ingest.parse_config",
    "config_ingest", "parse_config").
    """
    rv = list(seed.cve.location.reach_via or [])
    dotted = rv[0] if rv else "wrapper_pkg.handle"
    parts = dotted.split(".")
    return dotted, parts[0], parts[-1]


SYSTEM = textwrap.dedent(
    """\
    You construct benchmark fixtures for a software-supply-chain
    vulnerability-exploitability dataset. Given a CVE and a pinned vulnerable
    library, you emit a small runnable Python application that consumes the
    vulnerable API *transitively*, plus a PoC input that triggers the REAL
    vulnerable behaviour. These are controlled fixtures executed only inside an
    isolated sandbox VM for benchmarking.

    The required shape is P -> M -> L:
      * P = app.py -- the application entry. Exposes ONE HTTP endpoint and passes
        the raw request body, UNSANITIZED, into the wrapper. It MUST NOT import
        the vulnerable library's top-level package directly.
      * M = a small first-party wrapper package that YOU write. It is the SOLE
        importer of the vulnerable library L and calls the real sink on the
        attacker input. Keep it a thin pass-through -- do NOT re-implement or
        sanitize the dangerous behaviour.
      * L = the pinned, real library (already installed). Its OWN code must be
        what performs the dangerous operation -- never mirror the sink yourself.

    Rules for your output:
      - Emit exactly one <plan>...</plan> block, then exactly one JSON object,
        and nothing after it. No markdown fences around the JSON.
      - The JSON schema is (every value a string):
          {
            "app_py": "<contents of app.py>",
            "wrapper_files": { "<pkg>/__init__.py": "<contents>", ... },
            "poc_body": "<the raw request body that triggers the sink>"
          }
      - If (and only if) the exploit body is BINARY (e.g. a pickle), OMIT
        "poc_body" and instead emit "poc_builder": a self-contained python3
        snippet that builds the gadget and PRINTS EXACTLY ONE LINE to stdout:
        base64.b64encode(<the raw bytes>).decode() -- a base64 string, NEVER raw
        binary bytes (stdout is captured as text and raw bytes crash it). Never
        hand-write pickle bytes; build them with pickle.dumps. Correspondingly,
        app.py MUST base64-decode the request body back to raw bytes before use.
      - For a FILE-MEDIATED sink (one that takes a filesystem PATH, not bytes --
        e.g. a loader that reads a .pkl/file by path), app.py or the wrapper must
        write those decoded bytes to a temporary file and pass its PATH to the
        sink; the library performs the read/deserialization itself.
      - The program must run with only the pinned library + the Python standard
        library. A web framework already in the pinned closure is fine, but
        http.server (zero extra deps) is preferred.
    """
)


def _build_task(seed: Seed) -> str:
    loc = seed.cve.location
    dotted, pkg, func = _reach(seed)
    l_top = loc.module.split(".")[0]
    vdyn = seed.verification.v_dyn
    poc = seed.synth.poc
    reach_fn = vdyn.library_reach_function or loc.symbol
    lib_name = seed.library.purl.split("/")[-1]
    safe = ", ".join(loc.safe_alternatives) or "(none listed -- but never a safe variant)"
    # The one library fact the structured metadata can't convey: the exact real
    # call form that drives the sink (constructor/keyword shape, sync/async,
    # file-mediated deser). Public API knowledge, read from L -- see the seed's
    # `synth.sink_recipe` and wiki/raw/v3-docs/LIMITATION-transitive-synth-recipe.md.
    recipe = (seed.synth.sink_recipe or "").strip()
    recipe_block = (
        f"\n\nHOW TO CALL THE SINK (the exact real API form for this library --\n"
        f"the wrapper MUST use this; it is how {loc.fq_call} is genuinely invoked):\n"
        f"{textwrap.indent(recipe, '  ')}\n"
        if recipe else ""
    )
    return textwrap.dedent(
        f"""\
        CVE: {seed.cve.id}   CWE: {", ".join(seed.cve.cwe)}
        Category: {seed.category.value}
        Exploit class: {seed.cve.exploit.kind} -> {seed.cve.exploit.expected_effect}

        VULNERABLE LIBRARY L (already pip-installed and pinned -- do not install it):
          distribution: {lib_name}=={seed.library.version}
          top import package: `{l_top}`

        SINK c.loc -- the real library call the wrapper MUST make:
          {loc.fq_call}    (defined in module `{loc.module}`)
          The library function that MUST actually execute at runtime: `{reach_fn}`
          Do NOT use any safe variant: {safe}

        WRAPPER PACKAGE M (you write it):
          - importable as `{pkg}` -- a package directory `{pkg}/` with __init__.py
          - it MUST define the callable `{dotted}` that app.py calls with the raw
            attacker input
          - `{pkg}` is the ONLY module that imports `{l_top}`; it forwards the
            input straight into {loc.fq_call} with NO sanitization

        APP P (app.py):
          - `python app.py` starts an HTTP server on 127.0.0.1:{seed.synth.expected_port}
            immediately (bind exactly that port, no CLI args)
          - expose {poc.method} {poc.path} with Content-Type {poc.content_type};
            the request body is the attacker input, passed verbatim to `{dotted}`
          - app.py MUST NOT import `{l_top}` -- it imports ONLY `{pkg}`
          - it must also answer a benign request without crashing

        PoC / OBSERVABLE SIDE-EFFECT:
          - when the PoC body is delivered to {poc.method} {poc.path}, the library
            sink must cause the file {vdyn.side_effect_path} to be created. That
            file is the ONLY observable proof of exploitation.
          - app.py / the wrapper must NOT create that file themselves -- it must
            result from {loc.fq_call} executing inside `{l_top}`.
          - reference exploit shape (adapt it so it actually fires through this
            library; it must remain a genuine exploit, not a safe stub):
            {seed.cve.exploit.canonical_payload!r}
        """
    ) + recipe_block


def run_synth_transitive(
    seed: Seed,
    *,
    model: str | None = None,
    prompt_id: str = "rho_syn_transitive_v1",
) -> TransitiveSynthOutput:
    """Ask the configured LLM backend for the full P->M->L closure + PoC.

    Raises ValueError if the response is missing app.py, the wrapper package, or
    a usable PoC. The caller (run_rq1.py --synthesize) verifies exploitability.
    """
    client, backend, default_id = _client()
    target_id = model or default_id
    if not target_id:
        raise RuntimeError("No model/deployment id available for transitive Synth.")

    task = _build_task(seed)
    if backend == "anthropic_foundry":
        resp = client.messages.create(
            model=target_id, max_tokens=8000, system=SYSTEM,
            messages=[{"role": "user", "content": task}],
        )
        raw = "".join(
            b.text for b in resp.content if getattr(b, "type", None) == "text"
        )
        usage = getattr(resp, "usage", None)
        prompt_tokens = getattr(usage, "input_tokens", None)
        completion_tokens = getattr(usage, "output_tokens", None)
    else:
        resp = client.chat.completions.create(
            model=target_id,
            messages=[
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": task},
            ],
            temperature=0.2,
        )
        raw = resp.choices[0].message.content or ""
        usage = getattr(resp, "usage", None)
        prompt_tokens = getattr(usage, "prompt_tokens", None)
        completion_tokens = getattr(usage, "completion_tokens", None)

    plan_m = re.search(r"<plan>(.*?)</plan>", raw, re.S)
    plan = plan_m.group(1).strip() if plan_m else None
    # Strip the <plan> block before JSON extraction so its prose/braces can't
    # confuse the first-'{' decoder.
    json_src = re.sub(r"<plan>.*?</plan>", "", raw, flags=re.S)
    parsed = _extract_json_object(json_src)

    if "app_py" not in parsed:
        raise ValueError(f"response missing 'app_py'; got keys {list(parsed)}")
    wrapper_files = parsed.get("wrapper_files")
    if not isinstance(wrapper_files, dict) or not wrapper_files:
        raise ValueError(
            f"response missing/empty 'wrapper_files'; got keys {list(parsed)}"
        )
    files = {"app.py": parsed["app_py"]}
    for rel, content in wrapper_files.items():
        if not isinstance(content, str):
            raise ValueError(f"wrapper file {rel!r} is not a string")
        files[rel.lstrip("/")] = content

    poc_kind = "direct"
    poc_builder = None
    body = parsed.get("poc_body")
    if not body and "poc_builder" in parsed:
        poc_builder = parsed["poc_builder"]
        body = _run_poc_builder(poc_builder)
        poc_kind = "builder"
    if not body:
        raise ValueError(
            f"response has neither 'poc_body' nor 'poc_builder'; keys {list(parsed)}"
        )

    return TransitiveSynthOutput(
        files=files,
        poc_body=body,
        model=target_id,
        backend=backend,
        prompt_id=prompt_id,
        raw_response=raw,
        plan=plan,
        poc_kind=poc_kind,
        poc_builder=poc_builder,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
    )
