"""Synth stage.

This module implements the abstract Synth contract from paper §2.3: given a seed
(language, version, CVE record), produce a program P that transitively consumes the
vulnerable library c.L_c and uses the API symbol c.loc on attacker-controlled input,
plus a PoC pi that demonstrates exploitability.

It does so in TWO model calls, one per target (`synthesize(seed, target)`):

  app   a function of the seed alone: app.py, plus a wrapper package for a
        transitive seed (`is_transitive`).
  poc   a function of the seed AND a concrete app: a `poc.py` client script that
        V_dyn runs against the already-launched app.

Each prompt is assembled from the seed's structured fields by build/prompt.py. The
two calls are separate so app-difficulty and exploit-difficulty are separately
measurable (wiki/decisions/2026-09-29-vdyn-rework.md §1). The candidate
exploitability witness kappa_0 (paper §2.3) is not produced here -- it is produced
when V_dyn first runs the PoC against P. Other valid instantiations of the Synth
contract would replace this module without changing the rest of the pipeline.

Backends are chosen by which environment variables are populated; .env (at repo
root) is auto-loaded if present.

  Anthropic via Azure AI Foundry:
      ANTHROPIC_FOUNDRY_API_KEY, ANTHROPIC_FOUNDRY_RESOURCE
      VEXDS_ANTHROPIC_MODEL      -- optional (default claude-opus-4-6)

  Azure OpenAI:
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

import ast
import hashlib
import json
import keyword
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Mapping

from dotenv import load_dotenv
from openai import AzureOpenAI, OpenAI

from vexds.build.prompt import TARGET_APP, TARGET_POC, TARGETS, build_messages, wrapper_name_messages
from vexds.spec.models import Seed, is_transitive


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
    `synthesize(..., model=...)` override the deployment when the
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


#: The answer's token cap (every backend). A real app's PoC answers ran into
#: 8,000 (#63: 2 of 3 read answers, a third cut off), so the PoC gets more room.
APP_MAX_TOKENS = 8000
POC_MAX_TOKENS = 16000


_THINK = re.compile(r"\A\s*<think>.*?</think>\s*", re.DOTALL)


def strip_think(text: str) -> str:
    """The answer without a leading `<think>...</think>` block, which reasoning
    models (DeepSeek) may return in the text before their answer; its braces would
    otherwise be tried as JSON. Only a leading, closed block is removed."""
    return _THINK.sub("", text, count=1)


def _extract_json_object(text: str, key: str | None = None) -> dict:
    """Tolerate models that wrap JSON in markdown fences, or write prose before or
    after it. Each `{` is tried in turn, because reasoning before the JSON can hold
    braces of its own (#63: `could not parse JSON object ... line 1 column 23` on
    replies whose JSON object came later). Only top-level objects count (the inside
    of one that decoded is skipped), and the last one holding `key` is the answer:
    an example object in the reasoning comes before it (#67 review), and a wrapped
    answer fails loudly rather than losing its siblings."""
    stripped = text.strip()
    if stripped.startswith("```"):
        # ```json ... ``` or ``` ... ```
        stripped = re.sub(r"^```[a-zA-Z]*\n", "", stripped)
        stripped = re.sub(r"\n```\s*$", "", stripped)
    if "{" not in stripped:
        raise ValueError(f"no JSON object found in response: {text[:200]!r}")
    decoder, first_error, found, answer = json.JSONDecoder(), None, False, None
    lo = stripped.find("{")
    while lo != -1:
        try:
            # raw_decode parses one value and stops, so trailing data is ignored
            obj, end = decoder.raw_decode(stripped, lo)
        except json.JSONDecodeError as exc:
            first_error = first_error or exc
            lo = stripped.find("{", lo + 1)
            continue
        found = True
        if key is None or key in obj:
            answer = obj
        lo = stripped.find("{", end)
    if answer is not None:
        return answer
    if found:
        raise ValueError(f"the response holds no JSON object with {key!r}")
    raise ValueError(f"could not parse JSON object from response: {first_error}")


# ===========================================================================
# Two-target synthesis (wiki/decisions/2026-09-30-synth-targets.md)
#
# `synthesize(seed, target)` makes ONE model call for ONE target, with the
# prompt built from the seed's structured fields (build/prompt.py).
# ===========================================================================



PROMPT_IDS = {TARGET_APP: "rho_app_v1", TARGET_POC: "rho_poc_v1"}
#: The revision of each target's prompt TEMPLATE (P11 of the alignment review):
#: bump it whenever build/prompt.py changes what a target is asked. The golden
#: test fingerprints each template and fails until the version moves with it
#: (tests/fixtures/golden_prompts/VERSIONS.json). Seed data edits do not count.
PROMPT_VERSIONS = {TARGET_APP: 3, TARGET_POC: 9}   # poc 9: a retry shows the last rejected poc.py (2026-12-23); 8: V_dyn runs the app under its tracer, not coverage (2026-12-21); 7: a big staged app's files on the route (#104); 6: the advisory and the installed code around the sink (2026-11-03)

#: SYNTH's sampling temperature (P13 of the alignment review). Unset = each
#: backend's own default: Foundry sends none, the OpenAI/Azure path keeps the
#: 0.2 it always sent. `vexds build --temperature` sets it for a run.
TEMPERATURE_ENV = "VEXDS_SYNTH_TEMPERATURE"
_OPENAI_DEFAULT_TEMPERATURE = 0.2


def synth_temperature(backend: str | None) -> float | None:
    """The temperature a call on `backend` sends, None for "not sent" (the
    backend's own default). One function for the call and its provenance."""
    raw = os.environ.get(TEMPERATURE_ENV, "").strip()
    if raw:
        return float(raw)
    return None if backend == "anthropic_foundry" else _OPENAI_DEFAULT_TEMPERATURE


def prompt_sha(model: str | None, messages: list[dict]) -> str:
    """The hash of the exact prompt sent, the recipe shared with the harvester
    (P11): sha256(model + "\n" + system + "\n" + user)[:16]."""
    system = next((m["content"] for m in messages if m["role"] == "system"), "")
    user = next((m["content"] for m in messages if m["role"] == "user"), "")
    return hashlib.sha256(f"{model or ''}\n{system}\n{user}".encode()).hexdigest()[:16]

#: Largest app file sent to the PoC prompt, in bytes. A larger file is almost
#: certainly not source the exploit needs to read.
_MAX_APP_FILE_BYTES = 64 * 1024


@dataclass
class TargetProvenance:
    """How ONE target of a sample was produced.

    `prompt_id`, `version`, `prompt_sha`, `model` and `temperature` are what
    `sample.json` records (decision 6; P11 and P13 of the alignment review: one
    record shape, shared with the harvester). A target that no model wrote in
    this run is `staged` (a committed fixture or a provided app), or reused from
    an older dataset: then it is the record of the build that generated it, as
    that build wrote it (`record`, `generation_record`), and a field that build did
    not record is null (wiki/decisions/2026-12-03-carry-provenance.md). Where it
    came from is in the build's metrics.json, not in the sample. `backend` and the
    token counts are for the build's own metrics and the DB run row; they are not
    written to the sample.
    """

    prompt_id: str
    model: str | None
    backend: str | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    version: int | None = None
    prompt_sha: str | None = None
    #: Sent temperature; None = not sent (the backend's default), recorded as such.
    temperature: float | None = None
    #: A reused target's record as the build that generated it wrote it
    #: (`generation_record`); written to the sample as is.
    record: dict | None = None

    @classmethod
    def staged(cls) -> "TargetProvenance":
        return cls(prompt_id="staged", model=None, backend="staged")

    @classmethod
    def reused(cls, entry: dict | None = None) -> "TargetProvenance":
        """A target copied from an older dataset, whose sample recorded `entry` for
        it: a generation record is carried unchanged, so the reused program's record
        is the generating build's; a staged fixture stays staged; anything else (no
        sample, or the `reused` marker of a build before 2026-12-03) is a record
        whose every field is null (unknown)."""
        if isinstance(entry, dict) and entry.get("prompt_id") == "staged":
            return cls.staged()
        record = generation_record(entry) or dict(NULL_RECORD)
        return cls(prompt_id=record["prompt_id"], model=record["model"],
                   backend="reused", record=record)

    def to_sample(self) -> dict:
        if self.record is not None:
            return dict(self.record)
        d: dict = {"prompt_id": self.prompt_id, "model": self.model}
        if self.version is not None:          # a model call; `staged` carries none of these
            d["version"] = self.version
            d["prompt_sha"] = self.prompt_sha
            # None = not sent (the backend's own default), as the harvester's
            # safe-alt record writes it (#42 review, round 2).
            d["temperature"] = self.temperature
        return d


#: The fields of a generation record, in the order a model call writes them.
RECORD_KEYS = ("prompt_id", "model", "version", "prompt_sha", "temperature")
#: A generated target whose record is lost: every field unknown.
NULL_RECORD = dict.fromkeys(RECORD_KEYS)


def generation_record(entry: dict | None) -> dict | None:
    """The generation record in a sample's `synth` entry, in the shape a model call
    writes (`RECORD_KEYS`), or None when the entry is not one (a `staged` or `reused`
    marker, or nothing). A reused program carries this unchanged
    (wiki/decisions/2026-12-03-carry-provenance.md)."""
    if (isinstance(entry, dict) and entry.get("version") is not None
            and entry.get("prompt_id") not in ("reused", "staged")):
        return {k: entry.get(k) for k in RECORD_KEYS}
    return None


@dataclass
class SynthResult:
    """What synthesis produced for a seed: the app, the PoC, or both.

    `app_files` is every file of the app (relative path -> source), `app.py`
    always among them. The PoC is `poc_py`, a script V_dyn runs: a client for an
    http seed, a payload builder for stdin/argv/file/env.
    """

    app_files: dict[str, str] | None = None
    poc_py: str | None = None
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
    def poc_kind(self) -> str | None:
        """For the build metrics: "script" when there is a PoC, else None."""
        return "script" if self.poc_py is not None else None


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
            per_target={**self.per_target, **poc.per_target},
            raw_responses={**self.raw_responses, **poc.raw_responses},
        )


def read_app_dir(app_dir: Path) -> dict[str, str]:
    """Read an app's source files for the PoC prompt.

    Only Python source: the PoC needs the endpoint, the body handling and the
    sink call, not build inputs. The exploit scripts themselves and the closure
    lock file are skipped, so a PoC is never shown another PoC.
    """
    from vexds.store.progstore import POC_SCRIPTS, BUILD_INPUTS

    app_dir = Path(app_dir)
    out: dict[str, str] = {}
    for p in sorted(app_dir.rglob("*.py")):
        rel = p.relative_to(app_dir)
        if "__pycache__" in rel.parts or p.name in POC_SCRIPTS or p.name in BUILD_INPUTS:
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


def _chat(messages: list[dict], model: str | None,
          max_tokens: int = APP_MAX_TOKENS) -> tuple[str, str, str, int | None, int | None]:
    """One model call. Returns (raw text, backend, model id, prompt tokens,
    completion tokens). The three backends `_client` selects; `max_tokens` caps the
    answer on every backend (a reasoning model's thinking counts against it). A
    leading `<think>...</think>` block of an OpenAI-path answer is dropped."""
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
        temperature = synth_temperature(backend)
        resp = client.messages.create(
            model=target_id, max_tokens=max_tokens, system=system,
            messages=[{"role": "user", "content": user}],
            **({"temperature": temperature} if temperature is not None else {}),
        )
        raw = "".join(b.text for b in resp.content if getattr(b, "type", None) == "text")
        usage = getattr(resp, "usage", None)
        return (raw, backend, target_id,
                getattr(usage, "input_tokens", None), getattr(usage, "output_tokens", None))
    resp = client.chat.completions.create(
        model=target_id, messages=messages, temperature=synth_temperature(backend),
        max_tokens=max_tokens)
    raw = strip_think(resp.choices[0].message.content or "")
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


def safe_relpath(rel) -> str:
    """A file name from the model, checked before anything is written with it, so
    it cannot leave the directory it is written into (PR #33 review). Leading
    slashes are dropped (models write `/pkg/__init__.py` for "the app's pkg/");
    `..`, empty parts, backslashes and drive letters raise ValueError."""
    text = str(rel).lstrip("/")
    if (not text.strip() or "\\" in text or ":" in text
            or any(part in ("..", "") for part in text.split("/"))):
        raise ValueError(f"unsafe file name from the model: {str(rel)!r}")
    return str(PurePosixPath(text))


def parse_app_response(seed: Seed, parsed: dict) -> dict[str, str]:
    """The app's files from a model response. A transitive seed (`is_transitive`)
    must come back with a wrapper package."""
    files = {"app.py": _require_python("app_py", parsed.get("app_py"))}
    wrapper = parsed.get("wrapper_files")
    if is_transitive(seed):
        if not isinstance(wrapper, dict) or not wrapper:
            raise ValueError(
                f"response missing/empty 'wrapper_files'; got keys {list(parsed)}")
        for rel, content in wrapper.items():
            rel = safe_relpath(rel)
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
    feedback: list[str] | None = None,
    context=None,
    previous_poc: str | None = None,
) -> SynthResult:
    """Make ONE model call for ONE target.

    `app` is a function of the seed alone. `poc` also needs a concrete app,
    passed as `given`: a SynthResult from the app call, a path-to-source mapping,
    or a directory to read (decision 1: the PoC prompt sees the whole app dir).
    Raises ValueError for a response that cannot be used, so the caller counts it
    as a failed attempt. `feedback`: why earlier attempts at this target were
    rejected (#80, build/feedback.py), shown to the model. `context`: the PoC's
    `build.context.PocContext` (the installed code around the sink), or None.
    `previous_poc`: the PoC target's last rejected poc.py, shown with its feedback.
    """
    if target not in TARGETS:
        raise ValueError(f"unknown target {target!r}; expected one of {TARGETS}")
    pid = prompt_id or PROMPT_IDS[target]

    if target == TARGET_APP:
        messages = build_messages(seed, TARGET_APP, feedback=feedback)
    else:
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
        messages = build_messages(seed, TARGET_POC, app_files=app_files, feedback=feedback,
                                  context=context, previous_poc=previous_poc)

    raw, backend, model_id, ptok, ctok = _chat(
        messages, model, max_tokens=POC_MAX_TOKENS if target == TARGET_POC else APP_MAX_TOKENS)
    parsed = _extract_json_object(raw, key="app_py" if target == TARGET_APP else "poc_py")
    prov = TargetProvenance(
        prompt_id=pid, model=model_id, backend=backend,
        prompt_tokens=ptok, completion_tokens=ctok,
        version=PROMPT_VERSIONS[target], prompt_sha=prompt_sha(model_id, messages),
        temperature=synth_temperature(backend))

    if target == TARGET_APP:
        return SynthResult(
            app_files=parse_app_response(seed, parsed),
            per_target={TARGET_APP: prov}, raw_responses={TARGET_APP: raw})
    return SynthResult(
        poc_py=_require_python("poc_py", parsed.get("poc_py")),
        per_target={TARGET_POC: prov}, raw_responses={TARGET_POC: raw})


# ===========================================================================
# The wrapper's name, before the app (#37,
# wiki/decisions/2026-11-11-seed-transitive-command.md)
# ===========================================================================

#: How many names the model may propose before the seed is refused.
WRAPPER_NAME_TRIES = 5
WRAPPER_NAME_MAX_TOKENS = 200
_SNAKE = re.compile(r"[a-z][a-z0-9_]*")


def wrapper_name_problem(seed: Seed, package: object, function: object, on_pypi) -> str | None:
    """Why `package.function` cannot name the seed's wrapper M, or None. The local
    rules first; PyPI last, since it is a network lookup (`on_pypi(dist)`)."""
    for what, name in (("package", package), ("function", function)):
        if not isinstance(name, str) or not _SNAKE.fullmatch(name) or keyword.iskeyword(name):
            return f"the {what} {name!r} is not a lowercase snake_case Python name"
    lib = seed.library.purl.split("/")[-1].lower().replace("-", "_").replace(".", "_")
    if package in {lib, seed.cve.location.module.split(".")[0].lower()}:
        return "the vulnerable library itself"
    if package == "app":
        return "it would shadow app.py"
    if package in sys.stdlib_module_names:
        return "a standard-library module"
    if on_pypi(package.replace("_", "-")):
        return "a project on PyPI"
    return None


def choose_wrapper_name(seed: Seed, *, model: str | None = None,
                        tries: int = WRAPPER_NAME_TRIES, on_pypi=None) -> dict:
    """Have the model name a transitive seed's wrapper M (`package.function`) before
    its app is written, each name checked as `wrapper_name_problem` says (#108's rule:
    M's name is not a project on PyPI). A refused name goes back to the model with the
    reason. Returns {"reach_via", "tries": [{"name", "refused"}], "model", "backend",
    "prompt_tokens", "completion_tokens"}; raises ValueError after `tries` refusals,
    naming every name tried. A failed PyPI lookup raises (a build needs PyPI anyway)."""
    if on_pypi is None:
        from vexds.build.manifests import pypi_has_project as on_pypi
    rec = {"reach_via": None, "tries": [], "model": None, "backend": None,
           "prompt_tokens": 0, "completion_tokens": 0}
    refused: list[tuple[str, str]] = []
    for _ in range(tries):
        raw, backend, model_id, ptok, ctok = _chat(wrapper_name_messages(seed, refused), model,
                                                   max_tokens=WRAPPER_NAME_MAX_TOKENS)
        rec.update(model=model_id, backend=backend)
        rec["prompt_tokens"] += ptok or 0
        rec["completion_tokens"] += ctok or 0
        try:
            answer = _extract_json_object(raw, key="package")
            package, function = answer.get("package"), answer.get("function")
            name = f"{package}.{function}"
            why = wrapper_name_problem(seed, package, function, on_pypi)
        except ValueError as exc:
            name, why = raw.strip()[:80], f"no usable answer ({exc})"
        rec["tries"].append({"name": name, "refused": why})
        if why is None:
            rec["reach_via"] = name
            return rec
        refused.append((name, why))
    raise ValueError(f"{seed.seed_id}: no usable wrapper name after {tries} tries: "
                     + "; ".join(f"{n} ({w})" for n, w in refused))
