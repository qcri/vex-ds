"""Seed schema v2: one seed = four files joined by seed_id.

    <seed_id>/
      seed.yaml          the vulnerability (intrinsic, harvestable)
      synth.yaml         how the consumer app is produced, started and reached
      verification.yaml  V_spec / V_stat / V_dyn settings
      mutation.yaml      which not_affected variants to generate

A seed holds no exploit: SYNTH writes the PoC (`poc.py`) for each program, so
there is no poc.yaml, no payload and no canary here. The seed says only which
kind of effect to expect (`v_dyn.witness`); V_dyn's effect channels say how it is
checked (verify/chain/effects.py; wiki/decisions/2026-10-05-schema-v2-alignment.md).

This is the proposal on issue #12, ported from qcri/vex-ds `tools/seedschema/v2`.
It sits beside `vexds.spec.models.Seed` (the format `vexds build` reads today);
nothing in the pipeline loads v2 seeds yet.

Fields tagged [llm] are proposed by a model (or filled by harvesting) and must
be execution-verified before the seed is built; until then they are listed in
the file's `unverified`. `synth.sink_recipe` is the exception: it is optional,
and kept only once running it has confirmed it.
"""

from __future__ import annotations

import re
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import ClassVar, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationInfo, model_validator

from ..paths import RESOURCES
from .models import (FixedCommit, LibraryFunction, disclosure_problem, harmful_calls_problem,
                     upstream_fix_problem)

FILES = ("seed", "synth", "verification", "mutation")
#: Beside the four files: how each value was found, and the values only the harvester reads
#: (wiki/suggestions/seed-provenance-split.md, #190). The build never loads it.
PROVENANCE_FILE = "provenance.yaml"


def _split(info) -> bool:
    """Whether the seed being validated keeps its provenance in provenance.yaml."""
    return bool((getattr(info, "context", None) or {}).get("split"))

Justification = Literal[
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
]


@lru_cache(maxsize=1)
def cwe_map() -> dict[str, str]:
    """CWE id -> category, from resources/cwe_categories.yaml."""
    raw = yaml.safe_load((RESOURCES / "cwe_categories.yaml").read_text())
    return {c: cat for cat, cwes in raw.items() for c in cwes}


def _profile_of_cwes(cwes: list[str]) -> tuple[str | None, str | None]:
    """(the profile the CWEs give, None) or (None, why they give none or several)."""
    from .profiles import ProfileError, load as load_profiles
    try:
        return load_profiles().profile_of(cwes), None
    except ProfileError as e:
        return None, str(e)


def registered(profile: str) -> list[str]:
    """Justifications with a built form for the mutation `profile`
    (resources/mutation_profiles.yaml): a planned or retired form, or `none`,
    yields no sample (#16, #41)."""
    from .profiles import load as load_profiles
    return load_profiles().valid(profile)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Provenance(_Strict):
    """How one field got its value."""
    by: Literal["auto", "llm", "human", "derived"]
    source: str | None = None           # e.g. "harvest: dotted-in-prose", "class default"
    model: str | None = None            # for by: llm
    prompt_sha: str | None = None       # for by: llm
    confidence: Literal["high", "medium", "low"] | None = None
    candidates: list[str] = Field(default_factory=list)  # ranked alternatives, for the judge
    verified: bool = False              # execution-verified


class _File(_Strict):
    schema_version: Literal[2] = 2
    seed_id: str
    provenance: dict[str, Provenance] = Field(default_factory=dict)
    unverified: list[str] = Field(default_factory=list)

    # dotted paths of this file's [llm] fields; subclasses override. An optional
    # one only needs accounting for when it is set.
    LLM_FIELDS: ClassVar[tuple[str, ...]] = ()
    OPTIONAL_LLM_FIELDS: ClassVar[tuple[str, ...]] = ("sink.safe_alternatives_note",)

    def field_value(self, dotted: str):
        o = self
        for part in dotted.split("."):
            o = getattr(o, part, None)
        return o

    @model_validator(mode="after")
    def _unverified_names_fields(self):
        # A typo in `unverified` (`sink.fqcall`) would leave a seed a draft for a
        # field that does not exist, while validation passed.
        unknown = [f for f in self.unverified if f not in self.LLM_FIELDS]
        if unknown:
            raise ValueError(f"unverified lists {unknown}, which are not [llm] fields of this file "
                             f"(those are {list(self.LLM_FIELDS) or 'none'})")
        return self

    @model_validator(mode="after")
    def _unverified_is_written(self):
        # Jawed, #190 (2026-12-24): `unverified` is a required key in a file with [llm] fields,
        # written even when empty, so a seed that leaves it out does not load.
        if self.LLM_FIELDS and "unverified" not in self.model_fields_set:
            raise ValueError("`unverified` is required in this file (write `unverified: []` when "
                             "every [llm] field is verified)")
        return self

    @model_validator(mode="after")
    def _no_inline_provenance_when_split(self, info: ValidationInfo):
        if _split(info) and self.provenance:
            raise ValueError("this seed has a provenance.yaml: the `provenance:` block belongs there")
        return self

    @model_validator(mode="after")
    def _llm_fields_accounted(self, info: ValidationInfo):
        if _split(info):
            # One gate (seed-provenance-split, #190): an [llm] field not listed in
            # `unverified` counts as verified, so one that is unset must be listed. An empty
            # list is set: "there is none" is an answer (ply has no safe callable). The
            # harvester's check keeps provenance.yaml's `verified` flags in step.
            for f in self.LLM_FIELDS:
                val = self.field_value(f)
                if f in self.OPTIONAL_LLM_FIELDS and val in (None, ""):
                    continue
                if val in (None, "") and f not in self.unverified:
                    raise ValueError(f"[llm] field {f!r} is unset but not listed in `unverified`")
            return self
        # An [llm] field that is unset, or present but not execution-verified,
        # must be declared in `unverified`; a verified one must not be. An empty
        # list counts as set when its provenance says it was checked: "there is
        # none" is an answer (ply has no safe callable).
        for f in self.LLM_FIELDS:
            val = self.field_value(f)
            p = self.provenance.get(f)
            if f in self.OPTIONAL_LLM_FIELDS and val in (None, ""):
                continue                     # an optional [llm] field that was not written
            verified = p is not None and p.verified
            ok = verified and val not in (None, "")
            if not ok and f not in self.unverified:
                raise ValueError(f"[llm] field {f!r} is unset or unverified but not listed in `unverified`")
            if ok and f in self.unverified:
                raise ValueError(f"{f!r} is verified but still listed in `unverified`")
        return self


# ---------------------------------------------------------------- seed.yaml

class Library(_Strict):
    purl: str = Field(pattern=r"^pkg:pypi/[A-Za-z0-9._-]+$")
    import_name: str | None = None      # only when it differs from the dist name
    affected_version: str
    # Enables the patched-version check. Unset: the fixed run is unavailable, and a harvested
    # seed's provenance["library.fixed_version"] says why ("UNSET (<case>): ...").
    fixed_version: str | None = None
    # The fix as a commit ({repo, commit: full hash}) when no fixed release is on PyPI:
    # the fixed image installs `<dist> @ git+<repo>@<commit>`. Never with fixed_version.
    fixed_commit: FixedCommit | None = None
    # [human] where sink.vulnerable_functions were read from: the release ("9.9.1") or
    # commit ("commit bcd90f0daf") that fixes the CVE, whose diff names them; or "none",
    # no upstream fix (the list then names the def that holds the dangerous line, from
    # the advisory and the code). Required with a non-empty list (#138 review,
    # 2026-11-18). Not fixed_version, a release the fixed image builds from: a known
    # fix may have none (templated_dictionary, linuxfabrik-lib).
    upstream_fix: str | None = None
    python_version: str
    extra_reqs: list[str] = Field(default_factory=list)
    system_deps: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _one_fixed_form(self):
        if self.fixed_version and self.fixed_commit:
            raise ValueError("library: fixed_version and fixed_commit both set; the fixed run "
                             "installs one, so give the release or the commit")
        return self


class Advisory(_Strict):
    id: str = Field(pattern=r"^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+|AIKIDO-\d{4}-\d+)$")
    aliases: list[str] = Field(default_factory=list)
    uri: str
    cwe: list[str] = Field(min_length=1)  # exactly as the advisory lists them
    disputed: bool = False
    # Earliest public mention of the vulnerability across all its advisories
    # (the id and every alias, in every source that has a date). `dates` holds
    # each date found, keyed "<source>:<advisory id>" (e.g. "nvd:CVE-2026-44209",
    # "ghsa:GHSA-xxxx-xxxx-xxxx"); `disclosed` is the earliest and
    # `disclosed_by` the key it came from. A seed with no date is not buildable:
    # it cannot be placed against a model's training cutoff.
    disclosed: date | None = None       # [derived] min(dates)
    disclosed_by: str | None = None     # [derived] the key of that date
    dates: dict[str, date] = Field(default_factory=dict)  # [auto]
    # The advisories' descriptions, deduplicated (harvest/judge.py `dedup_advisory`),
    # shown to the PoC model as data (wiki/decisions/2026-11-03-poc-context.md).
    description: str | None = None      # [auto]

    @model_validator(mode="after")
    def _disclosed_is_earliest(self):
        if not self.dates:
            # Split seeds keep `dates` and `disclosed_by` in provenance.yaml; the harvester's
            # check compares them with `disclosed` there.
            if self.disclosed_by:      # it moves with `dates`, so it never stays without them
                raise ValueError("advisory.disclosed_by is set but advisory.dates is empty")
            return self
        earliest = min(self.dates.values())
        if self.disclosed != earliest:
            raise ValueError(f"advisory.disclosed {self.disclosed} != earliest of dates ({earliest})")
        if self.dates.get(self.disclosed_by or "") != earliest:
            raise ValueError(f"advisory.disclosed_by {self.disclosed_by!r} is not a key of dates "
                             f"dated {earliest}")
        return self


FQ_CALL = re.compile(r"^[A-Za-z_]\w*\.[A-Za-z_]\w*$")


class Sink(_Strict):
    module: str | None = None           # [llm]
    # [llm] c.api, always two parts, `Head.name`. For a function or class, Head is
    # the module a consumer imports it from, by its last segment (`yaml.load`,
    # `jwt.PyJWKClient`: the public import path, not the file that defines it).
    # For a method, Head is the class (`Prompt.text`). The dotted form matches
    # every import style in V_spec, the mutations and V_stat.
    fq_call: str | None = None
    safe_alternatives: list[str] = Field(default_factory=list)  # [llm]
    safe_alternatives_note: str | None = None   # LLM-written free text from the fix (#18); provenance only
    # [human] the functions the fix changes or makes unreachable (#46): VCNP's dummies.
    vulnerable_functions: list[LibraryFunction] = Field(default_factory=list)
    # [human] the calls inside vulnerable_functions where the harm happens (#143 review,
    # Jawed 2026-11-19), each the callee's dotted text as the library's code writes it
    # (`jinja2.Template`, `urlopen`, `pickle.load`; exact, not a suffix): a VCCA mutant's
    # harmless run must execute the line of one. `entry`: the harm runs on every path
    # through the function, so entering it is the test. Left out while
    # vulnerable_functions is set: the build refuses VCCA for the seed. Needs
    # vulnerable_functions.
    harmful_calls: list[str] | str | None = None

    @model_validator(mode="after")
    def _harmful_calls_valid(self):
        problem = harmful_calls_problem(self.harmful_calls, self.vulnerable_functions,
                                        "sink.harmful_calls")
        if problem:
            raise ValueError(problem)
        return self

    @model_validator(mode="after")
    def _fq_call_form(self):
        if self.fq_call is not None and not FQ_CALL.match(self.fq_call):
            raise ValueError(f"sink.fq_call {self.fq_call!r} must be two parts, Head.name "
                             "(the import module or the class, then the function)")
        return self


class SeedFile(_File):
    LLM_FIELDS: ClassVar[tuple[str, ...]] = ("sink.module", "sink.fq_call", "sink.safe_alternatives",
                                             "sink.safe_alternatives_note")

    language: Literal["python"] = "python"
    library: Library
    advisory: Advisory
    # The mutation profile (resources/mutation_profiles.yaml, #16). Left out, it
    # comes from advisory.cwe; set it only where the CWEs do not decide one
    # (`per_seed` CWEs such as CWE-94, or a generic CWE alone). A seed whose
    # profile is undecided is valid but not buildable. Replaces `category`.
    mutation_profile: str | None = None
    sink: Sink
    # No `exploit` block (#19): readable labels come from MITRE's catalogues
    # (vexds.spec.cwe), keyed by advisory.cwe.

    @model_validator(mode="after")
    def _profile_agrees_with_the_cwes(self):
        from .profiles import load as load_profiles
        table = load_profiles()
        if self.mutation_profile is None:
            return self
        if self.mutation_profile not in table.profiles:
            raise ValueError(f"mutation_profile {self.mutation_profile!r} is not one of "
                             f"{sorted(table.profiles)}")
        found = table.of(self.advisory.cwe)
        if len(found) == 1 and found[0] != self.mutation_profile:
            raise ValueError(f"mutation_profile {self.mutation_profile!r}, but CWEs "
                             f"{self.advisory.cwe} give {found[0]!r}: leave it out")
        return self

    @model_validator(mode="after")
    def _vulnerable_functions_have_a_source(self, info: ValidationInfo):
        # A split seed keeps upstream_fix in provenance.yaml (the build reads it nowhere);
        # the harvester's check requires it there. Its form is still checked if it is here.
        if _split(info) and self.library.upstream_fix is None:
            return self
        problem = upstream_fix_problem(self.library.upstream_fix, self.sink.vulnerable_functions,
                                       "sink.vulnerable_functions")
        if problem:
            raise ValueError(problem)
        return self

    @property
    def profile(self) -> str | None:
        """The seed's mutation profile, or None while it is undecided."""
        return self.mutation_profile or _profile_of_cwes(self.advisory.cwe)[0]

    @property
    def profile_problem(self) -> str | None:
        """Why the profile is undecided (None once it is decided)."""
        return None if self.profile else _profile_of_cwes(self.advisory.cwe)[1]


# ---------------------------------------------------------------- synth.yaml

class Http(_Strict):
    port: int = Field(ge=1, le=65535)
    method: str = "POST"
    path: str = "/"
    content_type: str = "text/plain"


class Launch(_Strict):
    """How the app is started and reached: a property of the app, not of the
    exploit. SYNTH is told this before the app exists, and V_dyn and the PoC use
    the same declaration."""
    entrypoint: str = "python app.py"
    transport: Literal["http", "stdin", "argv", "file", "env"] = "http"
    http: Http | None = None
    argv_template: list[str] = Field(default_factory=list)
    env_var: str | None = None

    @model_validator(mode="after")
    def _transport_rules(self):
        if self.transport == "http" and self.http is None:
            raise ValueError("transport: http requires the http block")
        argv = " ".join(self.argv_template)
        if self.transport == "argv" and not ("{payload}" in argv or "{payload_path}" in argv):
            raise ValueError("transport: argv requires an argv_template that passes {payload} or {payload_path}")
        if self.transport == "file" and not ("{payload_path}" in argv or self.env_var):
            raise ValueError("transport: file requires {payload_path} in argv_template, or env_var")
        if self.transport == "env" and not self.env_var:
            raise ValueError("transport: env requires env_var")
        return self


class App(_Strict):
    launch: Launch
    # A provided app only. `source` (the app's own files, staged as they were verified)
    # and `lockfile` are relative to the seed's folder, so a seed folder is
    # self-contained wherever it sits; `commit` is the upstream commit they come from.
    source: str | None = None
    commit: str | None = None
    lockfile: str | None = None
    library_pin: str | None = None
    # apt packages the app needs at runtime (a database, a C library), as the legacy
    # `app.system_deps`.
    system_deps: list[str] = Field(default_factory=list)
    # A provided app only. `pending`: the app is live and its owner has not been told,
    # or has not fixed it, so it must not be named (#139 review). `alias` is the name the
    # paper gives it instead ("App B"); `vexds report paper` shows it with no flag. Left
    # out: the app may be named.
    disclosure: Literal["pending"] | None = None
    alias: str | None = None

    @model_validator(mode="after")
    def _disclosure(self):
        problem = disclosure_problem(self.disclosure, self.alias)
        if problem:
            raise ValueError(problem)
        return self


class SynthFile(_File):
    transitive: bool
    consumer: Literal["synthesized", "provided"]
    # Optional: an executable call form (INPUT marks the attacker slot), kept only
    # when running it fired the effect and reached the library function. Since
    # decision 20 (#33) SYNTH's app prompt shows it, when its provenance says a model
    # or a person wrote it (`by: llm` or `by: human`, as `build/prompt.verified_recipe`
    # reads it since 2026-10-22) and verified. A seed builds without one.
    sink_recipe: str | None = None
    reach_via: list[str] = Field(default_factory=list)  # [synth] or fact of a provided app
    app: App

    @model_validator(mode="after")
    def _consumer_rules(self, info: ValidationInfo):
        if self.consumer == "provided":
            # app.commit is provenance in a split seed (provenance.yaml), checked by the harvester.
            if not (self.app.source and self.app.lockfile and (self.app.commit or _split(info))):
                raise ValueError("consumer: provided requires app.source, app.commit, app.lockfile")
            if self.transitive and not self.reach_via:
                raise ValueError("a provided transitive app must declare reach_via")
        elif self.app.disclosure is not None or self.app.alias is not None:
            raise ValueError("app.disclosure and app.alias are for a provided app (consumer: provided): "
                             "a synthesized app has no owner to disclose to")
        return self

    @model_validator(mode="after")
    def _recipe_is_verified(self, info: ValidationInfo):
        # A split seed records the recipe's provenance in provenance.yaml, and the harvester's
        # check requires `by: llm|human, verified: true` there; the adapter then marks it
        # `by: seed` for SYNTH (#190), so the build never reads provenance.yaml.
        if self.sink_recipe is not None and not _split(info):
            p = self.provenance.get("sink_recipe")
            if p is None or p.by not in ("llm", "human") or not p.verified:
                raise ValueError("sink_recipe is kept only when a model or a person wrote it and "
                                 "running it confirmed it (provenance.sink_recipe: by: llm or human, "
                                 "verified: true), as SYNTH reads it (decision 20); otherwise leave it out")
        return self


# ---------------------------------------------------------------- verification.yaml

class VDyn(_Strict):
    # Which kind of effect to expect. Where it is looked for (the watched
    # directory, the canary port, the file a read must open) is V_dyn's effect
    # channels', the same for every seed.
    witness: Literal["filesystem", "ssrf_canary", "file_read", "file_delete"] = "filesystem"
    library_reach_function: str | None = None  # [llm] the PoC prompt's library context
    # Read by no stage since V_dyn traces the seed's chain (decision 2026-12-21-vdyn-
    # chain-observations); kept so the committed seeds that carry them still load (the
    # format's clean-up is handoff/2026-12-14-seed-format-cleanup-185.md's).
    library_reach_file: str | None = None
    entry_function: str = "do_POST"
    entry_file: str = "app.py"
    timeout_seconds: int = 10
    # The http app's port-bind wait; more only for staged heavy real apps (#104 review).
    start_timeout_seconds: float = 8.0


def vstat_mode_for(consumer: str) -> str:
    """`v_stat.mode` a seed must declare: `hard` (V_stat gates admission) for a synthesized
    program, `advisory` (run and recorded, never gating) for a provided one (2026-11-25)."""
    return "advisory" if consumer == "provided" else "hard"


class VStat(_Strict):
    engine: Literal["codeql", "semgrep", "bandit"] = "codeql"
    mode: Literal["hard", "advisory"] = "hard"   # follows synth.consumer (`vstat_mode_for`)
    rule: str | None = None             # bandit test id; codeql/semgrep key on sink.fq_call

    @model_validator(mode="after")
    def _rule_for_bandit(self):
        if self.engine == "bandit" and not self.rule:
            raise ValueError("v_stat.engine: bandit requires v_stat.rule")
        return self


class VSpec(_Strict):
    must_call: str | None = None        # [derived] default: sink.fq_call


class VerificationFile(_File):
    LLM_FIELDS: ClassVar[tuple[str, ...]] = ("v_dyn.library_reach_function",)

    v_dyn: VDyn
    v_stat: VStat = Field(default_factory=VStat)
    v_spec: VSpec = Field(default_factory=VSpec)


# ---------------------------------------------------------------- mutation.yaml

class MutationFile(_File):
    justifications: list[Justification] | None = None  # None = all with a built form in the profile
    skip: dict[Justification, str] = Field(default_factory=dict)


# ---------------------------------------------------------------- the bundle

MODELS = {
    "seed": SeedFile, "synth": SynthFile,
    "verification": VerificationFile, "mutation": MutationFile,
}


class SeedBundle(BaseModel):
    seed: SeedFile
    synth: SynthFile
    verification: VerificationFile
    mutation: MutationFile
    # The folder it was loaded from: a provided app's paths are relative to it.
    _dir: Path | None = PrivateAttr(default=None)
    _split: bool = PrivateAttr(default=False)

    @property
    def split(self) -> bool:
        """The seed keeps its provenance in provenance.yaml (read only by the harvester)."""
        return self._split

    @property
    def seed_dir(self) -> Path | None:
        return self._dir

    @classmethod
    def load(cls, seed_dir: Path) -> "SeedBundle":
        if (seed_dir / "poc.yaml").exists():
            raise ValueError(f"{seed_dir.name}: poc.yaml is no longer part of schema v2 (the PoC is "
                             "SYNTH's output; launch settings are synth.yaml `app.launch`)")
        docs = {}
        for name in FILES:
            p = seed_dir / f"{name}.yaml"
            if not p.exists():
                raise FileNotFoundError(f"{seed_dir.name}: missing {name}.yaml")
            docs[name] = yaml.safe_load(p.read_text()) or {}
        return cls.from_docs(docs, split=(seed_dir / PROVENANCE_FILE).is_file(), seed_dir=seed_dir)

    @classmethod
    def from_docs(cls, docs: dict, split: bool = False, seed_dir: Path | None = None) -> "SeedBundle":
        """The bundle of the four files' parsed YAML; `split`: a provenance.yaml goes with them."""
        bundle = cls.model_validate(docs, context={"split": split})
        bundle._dir, bundle._split = seed_dir, split
        return bundle

    @model_validator(mode="after")
    def _cross_file(self):
        ids = {n: getattr(self, n).seed_id for n in FILES}
        if len(set(ids.values())) != 1:
            raise ValueError(f"seed_id differs across files: {ids}")
        named = (self.mutation.justifications or []) + list(self.mutation.skip)
        profile = self.seed.profile
        if named and profile is None:
            raise ValueError(f"mutation.yaml names justifications, but the seed's mutation profile "
                             f"is undecided ({self.seed.profile_problem}); set seed.mutation_profile")
        allowed = registered(profile) if profile else []
        for j in named:
            if j not in allowed:
                raise ValueError(f"no built form for {j} in mutation profile {profile} "
                                 "(resources/mutation_profiles.yaml)")
        # V_stat gates every synthesized program and no provided one: the mode follows
        # the consumer, it is not a per-seed choice (decisions/2026-11-25-full-runs-and-vstat-rule).
        want = vstat_mode_for(self.synth.consumer)
        if self.verification.v_stat.mode != want:
            raise ValueError(f"verification.yaml: v_stat.mode is {self.verification.v_stat.mode}, but "
                             f"consumer: {self.synth.consumer} requires {want} (V_stat gates a synthesized "
                             "program, and is recorded only for a provided one)")
        return self

    # --- derived values the pipeline consumes -------------------------------

    @property
    def must_call(self) -> str | None:
        return self.verification.v_spec.must_call or self.seed.sink.fq_call

    @property
    def justifications(self) -> list[str]:
        # None = every justification with a built form; an explicit [] means none.
        profile = self.seed.profile
        if profile is None:
            return []
        js = (registered(profile) if self.mutation.justifications is None
              else self.mutation.justifications)
        return [j for j in js if j not in self.mutation.skip]

    @property
    def unverified(self) -> list[str]:
        return [f"{n}.{f}" for n in FILES for f in getattr(self, n).unverified]

    @property
    def blockers(self) -> list[str]:
        """Why a valid seed is not buildable yet, besides `unverified`."""
        out = []
        if self.seed.advisory.disputed:
            out.append("the advisory is disputed or withdrawn")
        if not (self.seed.advisory.disclosed or self.seed.advisory.dates):
            out.append("no disclosure date")
        if self.seed.profile is None:
            out.append(f"mutation profile undecided: {self.seed.profile_problem}")
        return out

    @property
    def buildable(self) -> bool:
        return not self.unverified and not self.blockers
