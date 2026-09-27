#!/usr/bin/env python3
r"""Single-shot LLM VEX generator (the paper's cheap baseline).

One LLM call per sample: the prompt carries the SAME staged code NAT sees
(app.py + the wrapper package) plus the public CVE context (id, CWE, affected
package/version, vulnerable symbol), and asks for a VEX status + CISA
justification in one shot — no agent loop, no RAG, no tools. This isolates
"single-shot vs agentic" as the variable against NAT.

Model + endpoint come from the registry (env: OPENAI_BASE_URL, DEFAULT_MODEL_NAME);
the key is OPENAI_API_KEY, read from generators/nat/.env (shared GLM key). Uses a
DIFFERENT model from NAT by default (glm-4.5-air vs NAT's glm-4.6) — change it in
one registry line.

No Docker, no external tools: a scoring run is dozens of seconds, not hours.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

from vexds.evaluate.generators.base import ScoreResult
from vexds.evaluate.generators.nat import layout
from vexds.evaluate.generators.nat.runner import ENV_FILE, load_env_file  # shared .env (GLM key)

log = logging.getLogger("llm_oneshot.runner")

CISA_FIVE = [
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
]

# Brief CISA definitions so the model answers in the scored vocabulary.
_CISA_DEFS = """\
- component_not_present: the vulnerable component/package is not actually present.
- vulnerable_code_not_present: the package is present but the specific vulnerable code/function is not included/used.
- vulnerable_code_not_in_execute_path: the vulnerable function exists but is never reached on any execution path from an entry point.
- vulnerable_code_cannot_be_controlled_by_adversary: the vulnerable function IS reached, but an adversary cannot control the input that would trigger the vulnerability (e.g. the tainted value is replaced by a constant before the sink).
- inline_mitigations_already_exist: a mitigation in the code neutralizes the vulnerability before it can be exploited."""

SYSTEM_PROMPT = (
    "You are a vulnerability-exploitability (VEX) analyst. Given a CVE and a "
    "consumer program that depends on the affected library, decide whether THIS "
    "program is exploitable, and if not, which CISA justification applies. Reason "
    "about whether attacker-controlled data actually reaches the vulnerable sink "
    "in THIS code — not merely whether the vulnerable API is imported or called. "
    "Respond with ONLY a JSON object, no prose."
)

MAX_CODE_CHARS = 24000            # cap the code context so the prompt stays bounded


def _read_code_context(stage_dir: Path) -> str:
    """Concatenate the staged program's source (app.py + wrapper + requirements),
    labeled by path — exactly the clean surface NAT is given, nothing more."""
    parts: list[str] = []
    files = sorted(
        p for p in stage_dir.rglob("*")
        if p.is_file() and ".git" not in p.parts
        and (p.suffix == ".py" or p.name.startswith("requirements"))
    )
    for f in files:
        try:
            text = f.read_text()
        except (OSError, UnicodeDecodeError):
            continue
        parts.append(f"# ===== {f.relative_to(stage_dir)} =====\n{text}")
    blob = "\n\n".join(parts)
    return blob[:MAX_CODE_CHARS]


def _build_prompt(sample: dict, code: str) -> str:
    try:
        cwe = ", ".join(json.loads(sample.get("cwe") or "[]")) or "unknown"
    except (json.JSONDecodeError, TypeError):
        cwe = "unknown"
    purl = sample.get("library_purl", "")
    pkg = purl.split("/", 1)[1] if "/" in purl else purl
    return f"""\
CVE: {sample.get('cve_id')}
CWE: {cwe}
Affected package: {pkg} == {sample.get('library_version')}
Vulnerable symbol (the sink): {sample.get('location_fq_call')}

The consumer program (its complete source):

{code}

Decide, for THIS program, whether it is exploitable by the CVE.

CISA justifications (use exactly one when status is not_affected):
{_CISA_DEFS}

Output JSON only, this exact shape:
{{"status": "affected" | "not_affected",
  "justification": null | one of {CISA_FIVE},
  "reason": "<one or two sentences tracing whether attacker input reaches the sink in THIS code>"}}
When status is "affected", justification MUST be null."""


class OneShotLLMRunner:
    """Scores samples with a single LLM call each (generators.base.GeneratorRunner)."""

    def __init__(self, spec, dataset: Path):
        self.spec = spec
        self.dataset = Path(dataset)
        self.base_url = (spec.env.get("OPENAI_BASE_URL")
                         or spec.env.get("OPENAI_API_BASE")
                         or "https://api.z.ai/api/paas/v4").rstrip("/")
        self.model = spec.env.get("DEFAULT_MODEL_NAME", "glm-4.5-air")
        self.temperature = float(spec.raw.get("temperature", 0.0))
        self.timeout = int(spec.raw.get("request_timeout_s", 120))

    # ── secrets ───────────────────────────────────────────────────────────────

    def _api_key(self) -> str:
        env = load_env_file(ENV_FILE)
        return os.environ.get("OPENAI_API_KEY") or env.get("OPENAI_API_KEY", "")

    # ── lifecycle ─────────────────────────────────────────────────────────────

    def preflight(self) -> None:
        if not self._api_key():
            raise SystemExit(
                "OPENAI_API_KEY not set (generators/nat/.env or environment) — "
                "the single-shot LLM baseline needs the GLM key.")

    def setup(self) -> None:
        log.info("one-shot LLM -> %s via %s", self.model, self.base_url)

    def teardown(self) -> None:
        pass

    # ── LLM call ──────────────────────────────────────────────────────────────

    def _chat(self, prompt: str) -> str:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "temperature": self.temperature,
            "max_tokens": 1024,
        }
        # GLM-4.5/4.6 are hybrid reasoning models; left on, thinking tokens can
        # consume the whole budget and leave `content` empty. A single-shot
        # baseline wants the direct answer, so disable thinking by default
        # (registry `thinking: true` re-enables it). Harmless on non-GLM endpoints.
        if not self.spec.raw.get("thinking", False):
            payload["thinking"] = {"type": "disabled"}
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions", data=json.dumps(payload).encode(),
            method="POST",
            headers={"Authorization": f"Bearer {self._api_key()}",
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read())
        msg = data["choices"][0]["message"]
        # Prefer the answer; fall back to reasoning_content if a model still routed
        # its output there.
        return msg.get("content") or msg.get("reasoning_content") or ""

    @staticmethod
    def _parse(content: str) -> dict | None:
        """Extract the JSON verdict object from the model's reply (tolerates fences)."""
        s = content.strip()
        start, end = s.find("{"), s.rfind("}")
        if start == -1 or end <= start:
            return None
        try:
            return json.loads(s[start:end + 1])
        except json.JSONDecodeError:
            return None

    def _map(self, obj: dict | None) -> tuple[str, str | None]:
        """(model JSON) -> (mapped_status, mapped_justification) in scored vocab."""
        if not obj:
            return "Off", "Off"
        status = str(obj.get("status", "")).strip().lower()
        just = obj.get("justification")
        just = str(just).strip() if just not in (None, "null", "") else None
        if status == "affected":
            return "affected", None
        if status == "not_affected":
            if just in CISA_FIVE:
                return "not_affected", just
            return "not_affected", "Off"      # no valid CISA label -> out-of-vocab
        return "Off", "Off"

    # ── scoring ───────────────────────────────────────────────────────────────

    def score(self, sample: dict, prepared) -> ScoreResult:
        code = _read_code_context(prepared.stage_dir)
        prompt = _build_prompt(sample, code)
        t0 = time.monotonic()
        try:
            content = self._chat(prompt)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, KeyError) as exc:
            elapsed = time.monotonic() - t0
            log.warning("one-shot LLM call failed: %s", exc)
            return ScoreResult(None, None, None, None, rc=1, elapsed=elapsed,
                               raw_blob={"error": str(exc)})
        elapsed = time.monotonic() - t0
        if not content.strip():
            # Empty reply (e.g. thinking ate the budget) is a technical failure,
            # not a verdict -> rc=1 so it retries rather than caching a spurious Off.
            log.warning("one-shot LLM returned empty content")
            return ScoreResult(None, None, None, None, rc=1, elapsed=elapsed,
                               raw_blob={"error": "empty response", "model": self.model})
        obj = self._parse(content)
        mapped_status, mapped_just = self._map(obj)
        status_raw = (obj or {}).get("status")
        label_raw = (obj or {}).get("justification")
        return ScoreResult(
            status_raw=str(status_raw) if status_raw is not None else None,
            label_raw=str(label_raw) if label_raw is not None else None,
            mapped_status=mapped_status,
            mapped_justification=mapped_just,
            rc=0,
            elapsed=elapsed,
            raw_blob={
                "model": self.model,
                "elapsed_s": round(elapsed, 1),
                "reason": (obj or {}).get("reason"),
                "raw_response": content[:4000],
            },
        )
