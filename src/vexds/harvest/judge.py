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

#: The roles, kept apart (harvest-scale review 2026-12-16: the old prompt called the
#: function the fix changed "the internal sink" and could not decline, so it picked
#: classes, exceptions and stdlib re-exports while its own `why` said none was right).
SYSTEM = (
    "A vulnerability in a library is a path with three different roles. Keep them apart:\n"
    "- ENTRY POINT: the public function or method of THIS package that a consumer "
    "program calls, passing attacker-controlled data as an argument, and whose call "
    "leads to the harmful effect. This is what you must find.\n"
    "- ROOT CAUSE: the function whose logic is the flaw, usually what the fix changed "
    "(changed_by_fix). Often an internal helper. It is the entry point only if "
    "consumers call it directly with the attacker data.\n"
    "- SINK: the dangerous operation the path ends in (open, write, subprocess, eval, "
    "pickle.loads, urlopen, a socket connect). Usually stdlib or another package. "
    "Never the entry point unless consumers call it directly on this package.\n"
    "NEVER the entry point: a class or type only named for its constructor or as a "
    "configuration/settings object, an exception class, a typing or stdlib name "
    "re-exported by the package (Path, IO, typing.*), a Protocol or abstract base "
    "method, a UI component class, a constant, a module.\n"
    "Some vulnerabilities are reached only through an HTTP route, a CLI command or a "
    "framework callback, not a Python call a consumer makes; then the entry point is "
    "usually not among the candidates.\n"
    "You get the advisory, the class, and candidate symbols with their signature (when "
    "known), visibility in the pinned package, changed_by_fix and named_in_advisory. "
    "Visibility not-in-package means the name is from prose and does not exist here.\n"
    "Answer ONLY JSON: {\"entry_point\": \"<one candidate name, or null when NO "
    "candidate is the entry point>\", \"entry_kind\": \"call|http_route|cli|callback|"
    "unknown\", \"root_cause\": \"<the candidate that is the root cause, or null>\", "
    "\"ranking\": [\"<candidate names, most to least likely entry point>\"], \"why\": "
    "\"<one sentence>\"}. When several candidates are each a valid entry point, pick the "
    "one a consumer most directly calls with the attacker data. Answer null only when NO "
    "candidate is an entry point, rather than pick one you believe is wrong: a null sends "
    "the CVE to a person, a wrong pick wastes a build."
)

ENTRY_KINDS = ("call", "http_route", "cli", "callback", "unknown")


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
    # The judge found no candidate to be the entry point (entry_point null): the CVE
    # goes to a person, the heuristic order is kept and never counts as judged.
    abstained: bool = False
    entry_kind: str | None = None       # ENTRY_KINDS, as the judge saw the entry point
    root_cause: str | None = None       # the candidate it names as the root cause
    suggested: str | None = None        # abstained, but named something not a candidate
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


def _parse(text: str, names: list[str]) -> dict:
    """The reply as {ranking, why, abstained, entry_kind, root_cause, suggested}.

    `entry_point` null, or a name that is not a candidate, is an abstention: the
    judge found no candidate to be the entry point (a name it made up is kept as
    `suggested`, for the person who reviews the CVE, never as the pick). A chosen
    entry point goes first in the ranking. A reply without `entry_point` (the
    earlier format) ranks only. No usable reply: empty ranking, not abstained."""
    empty = {"ranking": [], "why": "", "abstained": False, "entry_kind": None,
             "root_cause": None, "suggested": None}
    try:
        out = json.loads(text[text.index("{"):text.rindex("}") + 1])
    except (ValueError, json.JSONDecodeError):
        return empty
    if not isinstance(out, dict):
        return empty
    ranking = [n for n in out.get("ranking") or [] if n in names]
    res = {**empty, "ranking": ranking, "why": str(out.get("why", ""))[:300],
           "entry_kind": out.get("entry_kind") if out.get("entry_kind") in ENTRY_KINDS else None,
           "root_cause": out.get("root_cause") if out.get("root_cause") in names else None}
    if "entry_point" in out:
        ep = out["entry_point"]
        if isinstance(ep, str) and ep in names:
            res["ranking"] = [ep] + [n for n in ranking if n != ep]
        else:
            res["abstained"] = True
            if isinstance(ep, str) and ep.strip() and ep.strip().lower() not in ("null", "none"):
                res["suggested"] = ep.strip()[:120]
    return res


def rank(vuln_id: str, category: str | None, advisory: str, records: list[dict],
         use_cache: bool = True) -> Verdict:
    """Ask the model for the entry point among `records` (dicts with at least `name`)
    and an order. A reply with neither a ranking nor an abstention is not cached, so
    the next run asks again."""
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
                           d.get("in", 0), d.get("out", 0), cached=True, records=records,
                           abstained=d.get("abstained", False), entry_kind=d.get("entry_kind"),
                           root_cause=d.get("root_cause"), suggested=d.get("suggested"))
        except (ValueError, KeyError):
            pass

    client, model = _client()
    base = dict(model=model, max_tokens=800, system=SYSTEM, messages=[{"role": "user", "content": user}])
    try:
        resp = client.messages.create(**base, thinking={"type": "adaptive"}, output_config={"effort": "low"})
    except TypeError:
        resp = client.messages.create(**base)          # an SDK without those parameters
    text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
    p = _parse(text, names)
    u = getattr(resp, "usage", None)
    t_in, t_out = (getattr(u, "input_tokens", 0) or 0, getattr(u, "output_tokens", 0) or 0) if u else (0, 0)
    if p["ranking"] or p["abstained"]:
        try:
            cf.parent.mkdir(parents=True, exist_ok=True)
            cf.write_text(json.dumps({**p, "in": t_in, "out": t_out, "raw": text[:500]}))
        except OSError:
            pass
    return Verdict(p["ranking"], p["why"], model, sha, model == synth, t_in, t_out, records=records,
                   abstained=p["abstained"], entry_kind=p["entry_kind"], root_cause=p["root_cause"],
                   suggested=p["suggested"])
