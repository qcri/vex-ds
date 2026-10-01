"""Synth stage.

This module implements the abstract Synth contract from paper §2.3:
given a seed (language, version, CVE record, category), produce a
program P that transitively consumes the vulnerable library c.L_c
and uses the API symbol c.loc on attacker-controlled input, plus a
PoC pi that demonstrates exploitability.

The implementation realizes this contract via an LLM prompt: the
seed's `synth.prompt_template` is sent to a chat endpoint with a
system message instructing the model to emit a program calling the
declared vulnerability location and a canonical PoC body. The
candidate exploitability witness kappa_0 (paper §2.3) is not produced
here -- it is produced when V_dyn (verify.py) first runs the PoC
against P. Other valid instantiations of the Synth contract (e.g.
prompt-then-symbolic-execute, where the witness is a satisfying input)
would replace this module without changing the rest of the pipeline.

Two LLM backends are supported. The choice is made by which
environment variables are populated; .env (at repo root) is
auto-loaded if present.

  Azure OpenAI  (preferred for this project):
      AZURE_OPENAI_ENDPOINT      -- e.g. https://<res>.openai.azure.com
      AZURE_OPENAI_API_KEY       -- key from the Azure portal
      AZURE_OPENAI_DEPLOYMENT    -- the deployment name (passed as `model`)
      AZURE_OPENAI_API_VERSION   -- optional, default 2024-02-01

  OpenAI (or any OpenAI-compatible endpoint):
      OPENAI_API_KEY             -- key
      OPENAI_BASE_URL            -- optional, override api.openai.com
      VEXDS_SYNTH_MODEL          -- optional, model id (default gpt-4o-mini)
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv
from openai import AzureOpenAI, OpenAI

from vexds.spec.models import Seed, VulnCategory


DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_AZURE_API_VERSION = "2024-02-01"

# Auto-load .env from the repository root the first time this module is
# imported. We walk upward from this file looking for a .env so the
# loader is robust to whichever cwd the pipeline is invoked from.
from vexds.paths import REPO_ROOT as _REPO_ROOT
for _candidate in (_REPO_ROOT, Path.cwd()):
    _dotenv = _candidate / ".env"
    if _dotenv.is_file():
        load_dotenv(_dotenv)
        break


@dataclass
class SynthOutput:
    app_py: str
    poc_body: str
    model: str
    prompt_id: str
    raw_response: str
    backend: str        # "azure" or "openai" — recorded in provenance
    # How poc_body was produced: "direct" (the model emitted the raw body,
    # used for taint_style text payloads) or "builder" (the model emitted a
    # Python snippet that we ran to canonicalize a binary payload, used for
    # deserialization/pickle CVEs where hand-typed bytes are unreliable).
    poc_kind: str = "direct"
    # The builder snippet, when poc_kind == "builder" (recorded for provenance).
    poc_builder: str | None = None
    # Token usage for this Synth call (for RQ1 cost accounting), when the
    # backend reports it; None otherwise.
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


def _azure_configured() -> bool:
    return bool(os.environ.get("AZURE_OPENAI_ENDPOINT")) and bool(
        os.environ.get("AZURE_OPENAI_API_KEY")
    )


def _anthropic_foundry_configured() -> bool:
    """Claude served through Azure AI Foundry (the Anthropic Messages API,
    NOT an OpenAI-compatible endpoint). Selected when the Foundry resource +
    key are present; takes precedence so a project wired for Claude doesn't
    accidentally fall through to the OpenAI block."""
    return bool(os.environ.get("ANTHROPIC_FOUNDRY_API_KEY")) and bool(
        os.environ.get("ANTHROPIC_FOUNDRY_RESOURCE")
    )


def _client() -> tuple[OpenAI | AzureOpenAI, str, str]:
    """Construct the client appropriate to the configured backend.

    Returns (client, backend_name, default_model_or_deployment_id).

    The returned default id may be the empty string for Azure when
    AZURE_OPENAI_DEPLOYMENT is unset; the caller is expected to check
    that the *resolved* id (after any explicit override) is non-empty
    before issuing an API call. This deferral is what lets
    `run_synth(..., model=...)` override the deployment when the
    environment variable is empty.
    """
    if _anthropic_foundry_configured():
        # Lazy import so the OpenAI-only install path doesn't require the
        # `anthropic` SDK. Foundry builds the endpoint from the resource name.
        from anthropic import AnthropicFoundry

        client = AnthropicFoundry(
            api_key=os.environ["ANTHROPIC_FOUNDRY_API_KEY"],
            resource=os.environ["ANTHROPIC_FOUNDRY_RESOURCE"],
        )
        model = (
            os.environ.get("VEXDS_ANTHROPIC_MODEL")
            or os.environ.get("ANTHROPIC_DEFAULT_OPUS_MODEL")
            or "claude-opus-4-6"
        )
        return client, "anthropic_foundry", model

    if _azure_configured():
        client = AzureOpenAI(
            api_key=os.environ["AZURE_OPENAI_API_KEY"],
            azure_endpoint=os.environ["AZURE_OPENAI_ENDPOINT"],
            api_version=os.environ.get(
                "AZURE_OPENAI_API_VERSION", DEFAULT_AZURE_API_VERSION
            ),
        )
        return client, "azure", os.environ.get("AZURE_OPENAI_DEPLOYMENT", "")

    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError(
            "No LLM credentials configured. Either populate the Azure "
            "block (AZURE_OPENAI_ENDPOINT + AZURE_OPENAI_API_KEY + "
            "AZURE_OPENAI_DEPLOYMENT) or the OpenAI block (OPENAI_API_KEY) "
            "in .env at the repo root (see .env.example for the template)."
        )
    base_url = os.environ.get("OPENAI_BASE_URL")
    client = OpenAI(api_key=api_key, base_url=base_url) if base_url else OpenAI(api_key=api_key)
    # For OpenAI, the default model has a hard-coded fallback; never empty.
    model = os.environ.get("VEXDS_SYNTH_MODEL", DEFAULT_MODEL)
    return client, "openai", model


def _build_messages(seed: Seed) -> list[dict]:
    system = textwrap.dedent(
        """
        You are a code-generation assistant for a software-supply-chain security
        research pipeline. You generate small Python programs that intentionally
        exercise a specific known-vulnerable library API for benchmarking
        vulnerability-reasoning tools.

        Rules:
        - Output strict JSON only. No prose, no markdown fences, no commentary.
        - The JSON must have exactly two string fields: "app_py" and "poc_body".
        - The generated program must actually call the specified location with
          attacker-controlled input.
        - The vulnerable call MUST be written in its genuinely exploitable form
          (the unsafe loader / sink variant), never a safe default. The PoC has
          to actually trigger the side-effect — a call that a safe default would
          neutralize does not count.
        - The program must be runnable as `python app.py` with no extra deps
          beyond the pinned library and the Python standard library.
        - Do not include destructive side-effects beyond the canonical PoC
          marker described in the prompt.
        """
    ).strip()
    # Ground the generation in the verifier's contract. The seed prompt
    # describes the vulnerability, but the automated harness (V_dyn) checks a
    # *specific* port, endpoint, and side-effect marker — if the model picks a
    # different port the program is correct but un-runnable (port never binds),
    # and the sample is rejected. Append the exact contract so the program the
    # model emits matches what the harness exercises.
    poc = seed.synth.poc
    contract = textwrap.dedent(
        f"""

        HARD REQUIREMENTS — the program is exercised by an automated harness and
        MUST satisfy these exactly, or it will be rejected:
        - It MUST run as `python app.py` with no arguments and start a server
          immediately, listening on 127.0.0.1 port {seed.synth.expected_port}
          (bind exactly that port — do not choose another).
        - It MUST expose {poc.method} {poc.path} accepting request bodies of
          Content-Type {poc.content_type}; the request body is the
          attacker-controlled input passed to the vulnerable call with no
          sanitization.
        - The PoC body you emit, when POSTed to that endpoint, MUST cause the
          file {seed.verification.v_dyn.side_effect_path} to be created — that
          file is the observable proof of exploitation.
        """
    ).strip()
    # Deserialization CVEs need a *binary* PoC (e.g. a pickle). LLMs cannot
    # reliably hand-emit correct pickle bytes (opcode length prefixes must be
    # computed exactly), so instead of asking for the raw body we ask for a
    # `poc_builder`: a Python snippet we run to canonicalize the payload. The
    # model still invents the exploit (which callable, what command, the
    # __reduce__ logic); pickle.dumps produces bytes correct by construction.
    if seed.category == VulnCategory.deserialization:
        output_block = textwrap.dedent(
            f"""

            OUTPUT FORMAT — strict JSON, exactly two string fields, no prose,
            no markdown fences. IGNORE any earlier instruction to emit a
            "poc_body": for this task you MUST emit "poc_builder" instead:
              {{"app_py": "<contents of app.py>", "poc_builder": "<python snippet>"}}

            The request body is a BINARY serialized payload, so do NOT hand-write
            its bytes (that is unreliable). Instead, "poc_builder" is a
            self-contained Python 3 snippet that, when run as `python builder.py`,
            PRINTS TO STDOUT the exact raw request body to POST — and nothing
            else. It may import os, pickle, base64. Build an object whose
            __reduce__ calls os.system("touch {seed.verification.v_dyn.side_effect_path}"),
            and print base64.b64encode(pickle.dumps(obj)).decode() — a single
            base64 line. app.py (following ITS OWN instructions above) will
            base64-decode this body and feed the resulting bytes to the
            vulnerable LIBRARY API; do NOT assume app.py calls pickle.loads
            itself — if the app is required to drive a library function, it passes
            the decoded bytes (or a temp file of them) to that function, and the
            library performs the deserialization. The single line the snippet
            prints is what the harness POSTs to {poc.method} {poc.path}.
            """
        ).strip()
    else:
        output_block = ""
    # `app:`-mode seeds carry no prompt_template (synth_transitive builds its own
    # prompt from sink_recipe); reaching the DIRECT synth without one is a bug.
    if not seed.synth.prompt_template:
        raise ValueError(
            f"seed {seed.seed_id}: direct Synth needs synth.prompt_template; "
            f"`app:` seeds must go through synth_transitive instead"
        )
    user = seed.synth.prompt_template.strip() + "\n" + contract
    if output_block:
        user += "\n" + output_block
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def _extract_json_object(text: str) -> dict:
    """Tolerate models that wrap JSON in markdown fences or trailing prose."""
    stripped = text.strip()
    if stripped.startswith("```"):
        # ```json ... ``` or ``` ... ```
        stripped = re.sub(r"^```[a-zA-Z]*\n", "", stripped)
        stripped = re.sub(r"\n```\s*$", "", stripped)
    lo = stripped.find("{")
    if lo < 0:
        raise ValueError(f"no JSON object found in response: {text[:200]!r}")
    # Decode just the first JSON object and ignore any trailing data. The greedy
    # first-'{'-to-last-'}' approach breaks when the model emits a valid object
    # followed by extra content (a second object or trailing prose) -> json.loads
    # raises "Extra data". raw_decode parses one value and stops.
    try:
        obj, _ = json.JSONDecoder().raw_decode(stripped[lo:])
    except json.JSONDecodeError as exc:
        raise ValueError(f"could not parse JSON object from response: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError(f"expected a JSON object, got {type(obj).__name__}")
    return obj


class PocBuilderError(RuntimeError):
    """The model-emitted poc_builder failed to run or produced no body."""


def _run_poc_builder(builder_src: str, *, timeout: float = 20.0) -> str:
    """Run a model-emitted PoC builder and return what it prints (the body).

    The builder is expected to PRINT the exact request body to stdout. We run
    it with the host interpreter in a temp dir. This executes model-authored
    code — the same trust boundary as running the model's app.py under V_dyn —
    but note that *building* a pickle (pickle.dumps) does NOT fire the payload's
    __reduce__ callable; only pickle.loads (in the app, under the sandbox) does.
    """
    with tempfile.TemporaryDirectory(prefix="vexds_pocbuild_") as td:
        script = Path(td) / "builder.py"
        script.write_text(builder_src)
        try:
            proc = subprocess.run(
                [sys.executable, str(script)],
                cwd=td,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise PocBuilderError(f"poc_builder timed out after {timeout}s") from exc
        if proc.returncode != 0:
            raise PocBuilderError(
                f"poc_builder exited {proc.returncode}: {proc.stderr.strip()[:300]}"
            )
        # The body is what the builder printed. Drop a single trailing newline
        # that print() adds; the endpoint strips whitespace anyway.
        body = proc.stdout
        if body.endswith("\n"):
            body = body[:-1]
        if not body:
            raise PocBuilderError("poc_builder produced empty output")
        return body


def run_synth(
    seed: Seed,
    *,
    model: str | None = None,
    prompt_id: str = "rho_syn_v1",
) -> SynthOutput:
    """Call the configured LLM backend and parse its response.

    `model` overrides the backend-default model/deployment when set. For
    Azure this would override AZURE_OPENAI_DEPLOYMENT; for OpenAI it
    overrides VEXDS_SYNTH_MODEL.
    """
    client, backend, default_id = _client()
    target_id = model or default_id
    if not target_id:
        raise RuntimeError(
            "No model/deployment id available for Synth. For Azure, set "
            "AZURE_OPENAI_DEPLOYMENT in .env or pass `model=` to "
            "run_synth(); for OpenAI, set VEXDS_SYNTH_MODEL in .env or "
            "pass `model=`."
        )
    messages = _build_messages(seed)
    if backend == "anthropic_foundry":
        # Anthropic Messages API: system is a top-level field (not a role),
        # and the response is a list of content blocks rather than a single
        # string. We read the text blocks and parse JSON from them, same as
        # the OpenAI path.
        system = next(m["content"] for m in messages if m["role"] == "system")
        user = next(m["content"] for m in messages if m["role"] == "user")
        resp = client.messages.create(
            model=target_id,
            max_tokens=8000,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        raw = "".join(
            block.text for block in resp.content if getattr(block, "type", None) == "text"
        )
        _usage = getattr(resp, "usage", None)
        prompt_tokens = getattr(_usage, "input_tokens", None)
        completion_tokens = getattr(_usage, "output_tokens", None)
    else:
        resp = client.chat.completions.create(
            model=target_id,
            messages=messages,
            temperature=0.2,
        )
        raw = resp.choices[0].message.content or ""
        _usage = getattr(resp, "usage", None)
        prompt_tokens = getattr(_usage, "prompt_tokens", None)
        completion_tokens = getattr(_usage, "completion_tokens", None)
    parsed = _extract_json_object(raw)
    if "app_py" not in parsed:
        raise ValueError(f"response missing 'app_py'; got keys {list(parsed)}")

    # Prefer a directly-emitted body (taint_style text payloads). If the model
    # emitted a builder instead (deserialization/binary payloads), run it to
    # canonicalize the body. A builder present alongside a body is tolerated:
    # the direct body wins only if non-empty.
    poc_kind = "direct"
    poc_builder = None
    body = parsed.get("poc_body")
    if not body and "poc_builder" in parsed:
        poc_builder = parsed["poc_builder"]
        body = _run_poc_builder(poc_builder)
        poc_kind = "builder"
    if not body:
        raise ValueError(
            f"response has neither 'poc_body' nor 'poc_builder'; got keys {list(parsed)}"
        )
    return SynthOutput(
        app_py=parsed["app_py"],
        poc_body=body,
        model=target_id,
        prompt_id=prompt_id,
        raw_response=raw,
        backend=backend,
        poc_kind=poc_kind,
        poc_builder=poc_builder,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
    )


# ===========================================================================
# Two-target synthesis (wiki/decisions/2026-09-30-synth-targets.md)
#
# Everything above this line is the previous single-call synthesizer. The
# pipeline no longer calls it; it stays only until the user signs off on
# removing it (see the handoff). Everything below is what the pipeline uses:
# `synthesize(seed, target)` makes ONE model call for ONE target, with the
# prompt built from the seed's structured fields (build/prompt.py).
# ===========================================================================

import ast  # noqa: E402
from dataclasses import field  # noqa: E402
from typing import Mapping  # noqa: E402

from vexds.build.prompt import TARGET_APP, TARGET_POC, TARGETS, build_messages  # noqa: E402

PROMPT_IDS = {TARGET_APP: "rho_app_v1", TARGET_POC: "rho_poc_v1"}

#: Largest app file sent to the PoC prompt, in bytes. A larger file is almost
#: certainly not source the exploit needs to read.
_MAX_APP_FILE_BYTES = 64 * 1024


@dataclass
class TargetProvenance:
    """How ONE target of a sample was produced.

    `prompt_id` and `model` are what `sample.json` records (decision 6). A target
    that no model wrote in this run is a plain marker, never a fake model call:
    `staged` (a committed fixture) or `reused` (copied from an older dataset,
    named in `origin`). `backend` and the token counts are for the build's own
    metrics and the DB run row; they are not written to the sample.
    """

    prompt_id: str
    model: str | None
    backend: str | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    origin: str | None = None

    @classmethod
    def staged(cls) -> "TargetProvenance":
        return cls(prompt_id="staged", model=None, backend="staged")

    @classmethod
    def reused(cls, origin: str) -> "TargetProvenance":
        return cls(prompt_id="reused", model=None, backend="reused", origin=origin)

    def to_sample(self) -> dict:
        d: dict = {"prompt_id": self.prompt_id, "model": self.model}
        if self.origin:
            d["from"] = self.origin
        return d


@dataclass
class SynthResult:
    """What synthesis produced for a seed: the app, the PoC, or both.

    `app_files` is every file of the app (relative path -> source), `app.py`
    always among them. The PoC is `poc_py`, a script V_dyn runs as a client. A
    plain payload string (`poc_body`) exists only for programs built before the
    PoC was a script, and for the generated-client fallback.
    """

    app_files: dict[str, str] | None = None
    poc_py: str | None = None
    poc_body: str | None = None
    per_target: dict[str, TargetProvenance] = field(default_factory=dict)
    raw_responses: dict[str, str] = field(default_factory=dict)

    # -- the shape the rest of the pipeline already consumes -----------------
    @property
    def app_py(self) -> str:
        if not self.app_files or "app.py" not in self.app_files:
            raise ValueError("this SynthResult has no app.py")
        return self.app_files["app.py"]

    @property
    def targets(self) -> frozenset[str]:
        return frozenset(self.per_target)

    @property
    def poc_text(self) -> str | None:
        """The text that identifies the PoC: the script, else the old payload."""
        return self.poc_py if self.poc_py is not None else self.poc_body

    @property
    def poc_kind(self) -> str | None:
        if self.poc_py is not None:
            return "script"
        return "http_request" if self.poc_body is not None else None

    def _first(self, attr: str):
        for t in (TARGET_APP, TARGET_POC):
            tp = self.per_target.get(t)
            if tp is not None and getattr(tp, attr) is not None:
                return getattr(tp, attr)
        return None

    @property
    def model(self) -> str | None:
        """The DB run row records one model/backend: the app target's, else the
        PoC's. The per-target values live in `provenance()`."""
        return self._first("model")

    @property
    def backend(self) -> str | None:
        return self._first("backend")

    def provenance(self) -> dict[str, dict]:
        """The `synth` map written to `sample.json` (decision 4)."""
        return {t: tp.to_sample() for t, tp in self.per_target.items()}

    def tokens(self, target: str) -> tuple[int, int]:
        tp = self.per_target.get(target)
        return (tp.prompt_tokens or 0, tp.completion_tokens or 0) if tp else (0, 0)

    def with_poc(self, poc: "SynthResult") -> "SynthResult":
        """This app joined with a separately generated PoC."""
        return SynthResult(
            app_files=self.app_files,
            poc_py=poc.poc_py,
            poc_body=poc.poc_body,
            per_target={**self.per_target, **poc.per_target},
            raw_responses={**self.raw_responses, **poc.raw_responses},
        )


def read_app_dir(app_dir: Path) -> dict[str, str]:
    """Read an app's source files for the PoC prompt.

    Only Python source: the PoC needs the endpoint, the body handling and the
    sink call, not build inputs. The exploit scripts themselves and the closure
    lock file are skipped, so a PoC is never shown another PoC.
    """
    from vexds.store.progstore import POC_SCRIPTS, _BUILD_INPUTS

    app_dir = Path(app_dir)
    out: dict[str, str] = {}
    for p in sorted(app_dir.rglob("*.py")):
        rel = p.relative_to(app_dir)
        if "__pycache__" in rel.parts or p.name in POC_SCRIPTS or p.name in _BUILD_INPUTS:
            continue
        if p.stat().st_size > _MAX_APP_FILE_BYTES:
            continue
        try:
            out[rel.as_posix()] = p.read_text()
        except (OSError, UnicodeDecodeError):
            continue
    if "app.py" not in out:
        raise ValueError(f"no app.py found under {app_dir}")
    return out


def _chat(messages: list[dict], model: str | None) -> tuple[str, str, str, int | None, int | None]:
    """One model call. Returns (raw text, backend, model id, prompt tokens,
    completion tokens). The same two backends as `run_synth`."""
    client, backend, default_id = _client()
    target_id = model or default_id
    if not target_id:
        raise RuntimeError(
            "No model/deployment id available for Synth. For Azure, set "
            "AZURE_OPENAI_DEPLOYMENT in .env or pass `model=`; for OpenAI, set "
            "VEXDS_SYNTH_MODEL in .env or pass `model=`."
        )
    if backend == "anthropic_foundry":
        system = next(m["content"] for m in messages if m["role"] == "system")
        user = next(m["content"] for m in messages if m["role"] == "user")
        resp = client.messages.create(
            model=target_id, max_tokens=8000, system=system,
            messages=[{"role": "user", "content": user}],
        )
        raw = "".join(b.text for b in resp.content if getattr(b, "type", None) == "text")
        usage = getattr(resp, "usage", None)
        return (raw, backend, target_id,
                getattr(usage, "input_tokens", None), getattr(usage, "output_tokens", None))
    resp = client.chat.completions.create(model=target_id, messages=messages, temperature=0.2)
    raw = resp.choices[0].message.content or ""
    usage = getattr(resp, "usage", None)
    return (raw, backend, target_id,
            getattr(usage, "prompt_tokens", None), getattr(usage, "completion_tokens", None))


def _require_python(name: str, source: object) -> str:
    if not isinstance(source, str) or not source.strip():
        raise ValueError(f"{name} is missing or empty")
    try:
        ast.parse(source)
    except SyntaxError as exc:
        raise ValueError(f"{name} is not valid Python: {exc.msg} (line {exc.lineno})") from exc
    return source


def parse_app_response(seed: Seed, parsed: dict) -> dict[str, str]:
    """The app's files from a model response. A seed with a wrapper
    (`location.reach_via`) must come back with one."""
    files = {"app.py": _require_python("app_py", parsed.get("app_py"))}
    wrapper = parsed.get("wrapper_files")
    if seed.cve.location.reach_via:
        if not isinstance(wrapper, dict) or not wrapper:
            raise ValueError(
                f"response missing/empty 'wrapper_files'; got keys {list(parsed)}")
        for rel, content in wrapper.items():
            rel = str(rel).lstrip("/")
            if rel == "app.py":
                raise ValueError("wrapper_files must not redefine app.py")
            files[rel] = (
                _require_python(f"wrapper file {rel!r}", content)
                if rel.endswith(".py") else str(content)
            )
    return files


def synthesize(
    seed: Seed,
    target: str,
    *,
    given: "SynthResult | Mapping[str, str] | Path | None" = None,
    model: str | None = None,
    prompt_id: str | None = None,
) -> SynthResult:
    """Make ONE model call for ONE target.

    `app` is a function of the seed alone. `poc` also needs a concrete app,
    passed as `given`: a SynthResult from the app call, a path-to-source mapping,
    or a directory to read (decision 1: the PoC prompt sees the whole app dir).
    Raises ValueError for a response that cannot be used, so the caller counts it
    as a failed attempt.
    """
    if target not in TARGETS:
        raise ValueError(f"unknown target {target!r}; expected one of {TARGETS}")
    pid = prompt_id or PROMPT_IDS[target]

    if target == TARGET_APP:
        messages = build_messages(seed, TARGET_APP)
    else:
        if seed.synth.poc.transport != "http":
            raise NotImplementedError(
                f"seed {seed.seed_id}: the poc target supports http only. Its "
                f"transport is {seed.synth.poc.transport!r}, where V_dyn itself "
                f"writes the input into the app's stdin/argv/env/file before "
                f"launch, so a client script cannot deliver it.")
        if isinstance(given, SynthResult):
            app_files = given.app_files
        elif isinstance(given, Mapping):
            app_files = dict(given)
        elif given is not None:
            app_files = read_app_dir(Path(given))
        else:
            app_files = None
        if not app_files:
            raise ValueError("the poc target needs `given`: the concrete app to exploit")
        messages = build_messages(seed, TARGET_POC, app_files=app_files)

    raw, backend, model_id, ptok, ctok = _chat(messages, model)
    parsed = _extract_json_object(raw)
    prov = TargetProvenance(
        prompt_id=pid, model=model_id, backend=backend,
        prompt_tokens=ptok, completion_tokens=ctok)

    if target == TARGET_APP:
        return SynthResult(
            app_files=parse_app_response(seed, parsed),
            per_target={TARGET_APP: prov}, raw_responses={TARGET_APP: raw})
    return SynthResult(
        poc_py=_require_python("poc_py", parsed.get("poc_py")),
        per_target={TARGET_POC: prov}, raw_responses={TARGET_POC: raw})
