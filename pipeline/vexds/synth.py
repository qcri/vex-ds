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

from .models import Seed, VulnCategory


DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_AZURE_API_VERSION = "2024-02-01"

# Auto-load .env from the repository root the first time this module is
# imported. We walk upward from this file looking for a .env so the
# loader is robust to whichever cwd the pipeline is invoked from.
_THIS = Path(__file__).resolve()
for _candidate in (_THIS.parents[2], _THIS.parents[1], _THIS.parent):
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
