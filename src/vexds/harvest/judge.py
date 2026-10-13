"""LLM re-rank of the c.api candidates, given rich candidate records.

The heuristic rankers fail at one judgment: which candidate is the PUBLIC API a
consumer calls, versus the internal helper the fix touched or a stdlib
primitive. The judge gets the advisory (deduplicated), the class, and per
candidate whether it is a public API of the pinned package, its real signature,
whether the fix changed it and whether the advisory names it; it returns an
order. It only re-ranks a fixed set: it cannot add a name and it admits nothing.
Measured at 52.6% top-1 on 38 seeds (issue #7), against 31.6% for the heuristic.
Ported from qcri/vex-ds `tools/enrich/capi_llm2.py`.

Model: $VEXDS_RECON_MODEL (default claude-sonnet-4-6) on Azure AI Foundry
(its own deployment when $VEXDS_RECON_FOUNDRY_API_KEY is set with
$VEXDS_RECON_FOUNDRY_RESOURCE or $VEXDS_RECON_FOUNDRY_BASE_URL; otherwise SYNTH's:
$ANTHROPIC_FOUNDRY_RESOURCE with $ANTHROPIC_FOUNDRY_API_KEY, or an Entra ID
access token in $ANTHROPIC_FOUNDRY_AD_TOKEN; the model is the deployment name)
or the Anthropic API ($ANTHROPIC_API_KEY), read from the repo's .env. Schema v2 requires this model to differ from SYNTH's
($VEXDS_ANTHROPIC_MODEL) and from any generator under evaluation; when it does
not, the verdict says so and the seed's provenance records it.
Responses are cached per candidate-record set under the harvest cache.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field

from ..paths import REPO_ROOT
from .sources import CACHE_DIR

TOPK = 8
DEFAULT_MODEL = "claude-sonnet-4-6"
DEFAULT_SYNTH_MODEL = "claude-opus-4-6"

SYSTEM = (
    "You identify the PUBLIC library API a consumer program calls to reach a "
    "vulnerability. You are given the advisory, the vulnerability class, and "
    "candidate symbols WITH their real signature and whether each is a public API "
    "of the pinned package. Rank them MOST to LEAST likely to be the public entry "
    "point a CONSUMER imports and calls. Rules: strongly prefer visibility=public "
    "with a parameter that could carry attacker input; DEMOTE visibility=private, "
    "DEMOTE visibility=not-in-package (it is a name from prose that does not exist "
    "in this package), and treat changed_by_fix as the INTERNAL sink -- map UP to "
    "the public caller rather than picking it. A stdlib primitive (pickle.loads, "
    "subprocess.Popen) ranks high only if consumers call it directly. "
    'Answer ONLY JSON: {"ranking": ["<names, best first>"], "why": "<one sentence>"}.'
)


class JudgeUnavailable(RuntimeError):
    """No LLM backend is configured."""


@dataclass
class Verdict:
    ranking: list[str]
    why: str
    model: str
    prompt_sha: str
    same_model_as_synth: bool
    tokens_in: int = 0
    tokens_out: int = 0
    cached: bool = False
    records: list[dict] = field(default_factory=list)


def _load_env() -> None:
    try:
        from dotenv import load_dotenv
        load_dotenv(REPO_ROOT / ".env")
    except ImportError:
        pass


def _client():
    _load_env()
    env = os.environ.get
    model = env("VEXDS_RECON_MODEL") or DEFAULT_MODEL
    # The harvester's own deployment, when it has one: schema v2 asks for a model
    # other than SYNTH's, and that model may live on another Foundry resource.
    key = env("VEXDS_RECON_FOUNDRY_API_KEY")
    where = {"base_url": env("VEXDS_RECON_FOUNDRY_BASE_URL")} if env("VEXDS_RECON_FOUNDRY_BASE_URL") \
        else {"resource": env("VEXDS_RECON_FOUNDRY_RESOURCE")}
    if key and any(where.values()):
        from anthropic import AnthropicFoundry
        return AnthropicFoundry(api_key=key, **where), model
    resource = env("ANTHROPIC_FOUNDRY_RESOURCE")
    if env("ANTHROPIC_FOUNDRY_API_KEY") and resource:
        # The permanent key wins over a token: a stale or wrong token in .env
        # must not shadow a working key.
        from anthropic import AnthropicFoundry
        return AnthropicFoundry(api_key=env("ANTHROPIC_FOUNDRY_API_KEY"), resource=resource), model
    token = env("ANTHROPIC_FOUNDRY_AD_TOKEN")
    if token and resource:
        # A Microsoft Entra ID access token (short-lived, ~1 h), when there is no key.
        from anthropic import AnthropicFoundry
        return AnthropicFoundry(resource=resource, azure_ad_token_provider=lambda: token), model
    if env("ANTHROPIC_API_KEY"):
        import anthropic
        return anthropic.Anthropic(), model
    raise JudgeUnavailable("no LLM backend: set ANTHROPIC_FOUNDRY_API_KEY + ANTHROPIC_FOUNDRY_RESOURCE "
                           "(or ANTHROPIC_API_KEY) in .env")


def dedup_advisory(descriptions: dict[str, str]) -> str:
    seen, parts = set(), []
    for txt in descriptions.values():
        k = (txt or "").strip()[:160]
        if k and k not in seen:
            seen.add(k)
            parts.append(txt)
    return "\n".join(parts)[:1500]


def _parse(text: str, names: list[str]) -> tuple[list[str], str]:
    try:
        out = json.loads(text[text.index("{"):text.rindex("}") + 1])
    except (ValueError, json.JSONDecodeError):
        return [], ""
    return [n for n in out.get("ranking", []) if n in names], str(out.get("why", ""))[:300]


def rank(vuln_id: str, category: str | None, advisory: str, records: list[dict],
         use_cache: bool = True) -> Verdict:
    """Ask the model to order `records` (dicts with at least `name`). A reply
    with no usable ranking is not cached, so the next run asks again."""
    _load_env()
    model = os.environ.get("VEXDS_RECON_MODEL") or DEFAULT_MODEL
    synth = os.environ.get("VEXDS_ANTHROPIC_MODEL") or os.environ.get("ANTHROPIC_DEFAULT_OPUS_MODEL") \
        or DEFAULT_SYNTH_MODEL
    user = json.dumps({"cve": vuln_id, "class": category, "advisory": advisory,
                       "candidates": records}, indent=2)
    sha = hashlib.sha256((model + "\n" + SYSTEM + "\n" + user).encode()).hexdigest()[:16]
    names = [r["name"] for r in records]
    from .sources import CACHE_VERSION
    cf = CACHE_DIR / "judge" / f"v{CACHE_VERSION}" / f"{vuln_id}.{sha}.json"   # older entries not read
    if use_cache and cf.exists():
        try:
            d = json.loads(cf.read_text())
            return Verdict(d["ranking"], d.get("why", ""), model, sha, model == synth,
                           d.get("in", 0), d.get("out", 0), cached=True, records=records)
        except (ValueError, KeyError):
            pass

    client, model = _client()
    base = dict(model=model, max_tokens=600, system=SYSTEM, messages=[{"role": "user", "content": user}])
    try:
        resp = client.messages.create(**base, thinking={"type": "adaptive"}, output_config={"effort": "low"})
    except TypeError:
        resp = client.messages.create(**base)          # an SDK without those parameters
    text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
    ranking, why = _parse(text, names)
    u = getattr(resp, "usage", None)
    t_in, t_out = (getattr(u, "input_tokens", 0) or 0, getattr(u, "output_tokens", 0) or 0) if u else (0, 0)
    if ranking:
        try:
            cf.parent.mkdir(parents=True, exist_ok=True)
            cf.write_text(json.dumps({"ranking": ranking, "why": why, "in": t_in, "out": t_out,
                                      "raw": text[:500]}))
        except OSError:
            pass
    return Verdict(ranking, why, model, sha, model == synth, t_in, t_out, records=records)
