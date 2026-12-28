from __future__ import annotations

import warnings
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator


class VexStatus(str, Enum):
    affected = "affected"
    not_affected = "not_affected"
    fixed = "fixed"
    under_investigation = "under_investigation"


class VexJustification(str, Enum):
    component_not_present = "component_not_present"
    vulnerable_code_not_present = "vulnerable_code_not_present"
    vulnerable_code_not_in_execute_path = "vulnerable_code_not_in_execute_path"
    vulnerable_code_cannot_be_controlled_by_adversary = (
        "vulnerable_code_cannot_be_controlled_by_adversary"
    )
    inline_mitigations_already_exist = "inline_mitigations_already_exist"


class VulnCategory(str, Enum):
    """Vulnerability category to which a seed's CVE belongs.

    Categories cluster CWEs by the structural shape of the
    vulnerability and dictate which transformations in T_Delta are
    non-degenerate for that class. The CWE-to-Category mapping is
    shipped as data (resources/cwe_categories.yaml).
    """

    taint_style = "taint_style"                 # CWE-89, -79, -78, -22, -94, -918, ...
    deserialization = "deserialization"          # CWE-502, -915
    # Future: crypto_misuse, dos_unbounded, ...


class LibraryFunction(BaseModel):
    """A def in the installed library: its file inside site-packages and its
    qualname there. Written `{file: ..., function: ...}` or, as proposed on #46,
    `yaml/constructor.py: FullConstructor.construct_python_object_new`."""
    file: str
    function: str

    @model_validator(mode="before")
    @classmethod
    def _one_key_form(cls, v):
        if isinstance(v, dict) and len(v) == 1 and "file" not in v:
            ((file, function),) = v.items()
            return {"file": file, "function": function}
        return v


def disclosure_problem(disclosure: str | None, alias: str | None) -> str | None:
    """Why `app.disclosure` and `app.alias` do not go together (None when they do). A live,
    undisclosed app (`disclosure: pending`) is shown under its alias, the name the paper
    gives it ("App B"), so it needs one; an app that may be named has no alias (#139 review)."""
    if disclosure == "pending" and not (alias or "").strip():
        return "app.disclosure: pending needs app.alias, the name the paper shows instead (\"App A\")"
    if disclosure is None and alias is not None:
        return "app.alias is the name of an undisclosed app: set app.disclosure: pending, or drop the alias"
    return None


def upstream_fix_problem(upstream_fix: str | None, vulnerable_functions: list, where: str) -> str | None:
    """Why `library.upstream_fix` does not go with the list at `where` (None when it
    does). A list needs its source recorded: the release or commit whose diff names
    it, or "none" when there is no upstream fix (#138 review, 2026-11-18)."""
    if upstream_fix is not None and not upstream_fix.strip():
        return "library.upstream_fix is empty: name the release or commit that fixes the CVE, or \"none\""
    if upstream_fix is not None and upstream_fix.lower() == "none" and upstream_fix != "none":
        return f"library.upstream_fix {upstream_fix!r}: write \"none\", lowercase"
    if vulnerable_functions and upstream_fix is None:
        return (f"{where} is set but library.upstream_fix is not: name the release "
                "(\"9.9.1\") or commit (\"commit bcd90f0daf\") whose diff the list was read from, or "
                "\"none\" when there is no upstream fix (the list names the def holding the dangerous line)")
    return None


#: `harmful_calls`' explicit choice of the function-entry test (#143 review, Jawed,
#: 2026-11-19): the harm runs on every path through each vulnerable function.
HARMFUL_ENTRY = "entry"


def harmful_calls_problem(harmful_calls, vulnerable_functions: list, where: str) -> str | None:
    """Why `harmful_calls` is not a valid value beside `vulnerable_functions` (None
    when it is). A list of call names, each the dotted callee as the library's code
    writes it (`jinja2.Template`, `urlopen`, `pickle.load`), or `entry`; absent is
    allowed here (the build refuses VCCA for a seed that lists vulnerable_functions
    without it). It reads the vulnerable functions, so it needs them."""
    if harmful_calls is None:
        return None
    if not vulnerable_functions:
        return (f"{where} is set but there are no vulnerable_functions: the harmful calls "
                "are looked up inside them")
    if isinstance(harmful_calls, str):
        return None if harmful_calls == HARMFUL_ENTRY else (
            f"{where} {harmful_calls!r}: give a list of call names or {HARMFUL_ENTRY!r}")
    if not harmful_calls:
        return f"{where} is an empty list: name at least one call, or write {HARMFUL_ENTRY!r}"
    bad = [n for n in harmful_calls
           if not (isinstance(n, str) and n.strip() and all(p.isidentifier() for p in n.split(".")))]
    if bad:
        return (f"{where} {bad}: each name is the call's dotted callee as the library's code "
                "writes it (`jinja2.Template`, `urlopen`), non-empty")
    return None


#: How a sink in `sink_functions` is reached (decision page 2026-12-28-sink-functions).
#: `call`: the root cause calls it, so a root-cause call is on the stack when the harmful
#: call runs (only those hits count); `later`: the root cause stores state that the sink
#: uses afterwards, e.g. in a later request (mlflow-like), so any hit counts.
SINK_REACHED = ("call", "later")


def sink_functions_problem(sink_functions: list, harmful_calls, vulnerable_functions: list,
                           reached: str, where: str) -> str | None:
    """Why `sink_functions` (at `where`) and `reached` do not go with the rest of the sink
    (None when they do). The sink's own functions hold the harmful calls when the sink lies
    outside the root cause: they need the root cause it is reached from, and the names of
    the calls to look for in them (`entry` means entering a root cause, so it has no sink
    functions)."""
    if not sink_functions:
        if reached != "call":
            return (f"{where} is empty but the sink's reached is {reached!r}: `later` is for a "
                    "sink in its own functions, outside the root cause")
        return None
    if not vulnerable_functions:
        return (f"{where} is set but there are no vulnerable_functions: the sink is reached "
                "from the root cause")
    if harmful_calls is None or isinstance(harmful_calls, str):
        return (f"{where} is set, so harmful_calls must list the calls to look for in them "
                f"(not {harmful_calls!r})")
    return None


class VulnLocation(BaseModel):
    module: str
    symbol: str
    fq_call: str
    safe_alternatives: list[str] = Field(default_factory=list)
    # Free text on what is safe to use instead (issue #18): whether the package
    # offers a safe variant or flag, a stdlib default, whether it is a drop-in.
    # LLM-written from the seed's fix (`vexds seed harvest --safe-alt`). The app
    # prompt shows it next to the structured list, so the app avoids a safe flag or
    # setting as well as a safe function (decision 20 of
    # wiki/decisions/2026-09-30-synth-targets.md); the mutators use only the list.
    safe_alternatives_note: str | None = None
    # Transitive-dependency support (wiki/raw/v3-docs/HANDOFF-vstat-vspec-transitive.md).
    # Both DEFAULTED so every existing direct-dep (1=2) seed is byte-identical:
    # empty `reach_via` + transitive=False reproduce the pre-transitive code path
    # exactly (the shared sink matcher, mutation, V_spec, V_stat and the admission
    # conjunction all reduce to their original behaviour).
    #
    # reach_via (Option A, a V_spec/Mut concern): dotted wrapper symbol(s) that the
    # app calls in place of `fq_call` when the CVE'd sink lives 1+ hops down the dep
    # graph (`P -> M -> L`, and app.py calls `M.wrapper`, not `L.c.loc`). A call to
    # any reach_via symbol in app.py is treated by the *structural* oracles as a
    # call to `fq_call` -- the alias tells V_spec "this wrapper call IS the sink
    # site", so its dead-guard / constant-arg / presence postconditions are checked
    # right there on app.py without going interprocedural. It is an ASSERTION (the
    # seed claims the wrapper reaches the sink); V_dyn's chain trace proves the reach.
    #   e.g. reach_via: ["RichPromptTemplate.format"]  # -> banks.Prompt.text
    reach_via: list[str] = Field(default_factory=list)
    # transitive (a V_stat/admission concern): when True, V_stat's CodeQL engine
    # builds its taint DB over the app's WHOLE installed source closure (app.py + M
    # + L in site-packages), not a copy of app.py alone, so a cross-package taint
    # path `app -> M -> L.c.loc` can be found; and the composite admission applies
    # the transitive profile (see verify.VerdictBreakdown.admitted). Method-disjoint
    # from reach_via: V_stat stays CodeQL reachability, V_spec stays libcst+alias.
    transitive: bool = False
    # The functions the CVE's fix changes or makes unreachable, in the installed
    # library (written by hand from the fix, #46). VCNP's dummies replace them, so
    # the bug is gone through every entry point (Jawed, 2026-10-25, option (b) of
    # #62); with no upstream fix, the def that holds the dangerous line. Empty =
    # no VCNP (no fallback to fq_call's own def; #138 review, 2026-11-18).
    vulnerable_functions: list[LibraryFunction] = Field(default_factory=list)
    # The calls inside `vulnerable_functions` where the harm happens (schema v2
    # `sink.harmful_calls`, #143 review, Jawed 2026-11-19): each the callee's dotted
    # text as the library's code writes it (`jinja2.Template`). A VCCA mutant's
    # harmless run must execute the line of one of them (H_c ∩ Exec on x_h, Table 2):
    # entering the function is not enough (titiler: `_process_gen` entered with
    # `gens=[]`, its jinja2.Template never runs). `entry`: the harm runs on every
    # path through the function, so entering it is the test. None with
    # vulnerable_functions listed: VCCA is refused at mutation (no silent fallback).
    harmful_calls: list[str] | str | None = None
    # Where `harmful_calls` are when the sink lies outside the root cause: the functions
    # holding them (schema v2 `sink.sink_functions`; the sink-below and three-function chains
    # of #190, decision page 2026-12-28-sink-functions). Empty: they are looked for in
    # vulnerable_functions, as before.
    sink_functions: list[LibraryFunction] = Field(default_factory=list)
    # How that sink is reached (`SINK_REACHED`, schema v2 `sink.reached`): `call`, only its
    # hits with a root-cause call on the stack count; `later`, any hit.
    sink_reached: Literal["call", "later"] = "call"

    @model_validator(mode="after")
    def _harmful_calls_valid(self):
        problem = (harmful_calls_problem(self.harmful_calls, self.vulnerable_functions,
                                         "cve.location.harmful_calls")
                   or sink_functions_problem(self.sink_functions, self.harmful_calls,
                                             self.vulnerable_functions, self.sink_reached,
                                             "cve.location.sink_functions"))
        if problem:
            raise ValueError(problem)
        return self

    @field_validator("fq_call")
    @classmethod
    def _fq_call_is_two_part(cls, v: str, info: ValidationInfo) -> str:
        """P8 of the alignment review: `fq_call` is always `Head.name` -- the class
        for a method (`Prompt.text`), else the module a consumer imports it from
        (`yaml.load`, `jwt.PyJWKClient`). A bare name matches only one import style
        in V_spec and the mutators, and none in CodeQL's module chain. Exactly two
        parts, as decided (2026-10-04) and as schema v2 enforces: a longer path
        (`yaml.constructor.FullConstructor.construct`) is not what a consumer writes."""
        parts = v.split(".")
        if (info.context or {}).get("stored") and len(parts) == 1 and parts[0].isidentifier():
            # A seed.json a build froze beside its samples before P8 (`load_stored_seed`):
            # it stays what it was built with. Seed YAMLs remain strict (#42 review).
            return v
        if len(parts) != 2 or not all(p.isidentifier() for p in parts):
            raise ValueError(
                f"fq_call {v!r} must be exactly two parts, `Head.name` (e.g. "
                "`jwt.PyJWKClient`), with Head the class of a method or the module it "
                "is imported from")
        return v


class FixedCommit(BaseModel):
    """A fix that is a commit, not a PyPI release: the fixed image installs the library
    as `<dist> @ git+<repo>@<commit>` (Jawed, 2026-12-10; x.js, arXiv 2610.18585
    §3.2.2, uses the patching commit when no patched release is named). The full hash,
    so the install and the image tag name one tree."""
    model_config = {"extra": "forbid"}
    repo: str = Field(pattern=r"^https://[^\s@#?]+$")       # e.g. https://github.com/owner/project
    commit: str = Field(pattern=r"^[0-9a-f]{40}$")

    @property
    def ref(self) -> str:
        """What the fixed run installs and records: `git+<repo>@<commit>`."""
        return f"git+{self.repo}@{self.commit}"


class Library(BaseModel):
    purl: str
    version: str
    # Interpreter under which this library's sandbox venv is built. None (the
    # default) = use the host `python3` (current behaviour, unchanged). Set to a
    # "MAJOR.MINOR" string (e.g. "3.11") to build the venv from a uv-provided
    # standalone interpreter instead -- needed when a seed's dependency closure
    # does not build on the host Python (see pandasai / CVE-2024-12366).
    python_version: str | None = None
    # Extra pip requirements added to the sandbox install alongside
    # `<name>==<version>` and coverage. Empty (the default) keeps the existing
    # two-package install verbatim. Used to pin a compatible closure when the
    # library's own metadata under-constrains it (e.g. pandasai needs numpy<2 to
    # avoid a pandas 1.5.3 numpy-ABI mismatch, and PyYAML which it imports but
    # does not declare).
    extra_reqs: list[str] = Field(default_factory=list)
    # The release the affected parent is checked against (#34, the fixed run): the
    # PoC must NOT cause the effect with this version installed. The advisory's
    # first patched version, and only that: a release no advisory names as the
    # fix proves nothing (it may never have been fixed). None = no advisory-named
    # fix (ply, snorkel, terminal-controller, ai-prompter): the check is recorded
    # as unavailable, not blocking (#42 review, 2026-10-14).
    fixed_version: str | None = None
    # The fix as a commit, when no fixed release is on PyPI (templated_dictionary's
    # 1.4.1): the fixed run installs it instead. Never with fixed_version.
    fixed_commit: FixedCommit | None = None
    # Where `cve.location.vulnerable_functions` was read from: the release or commit
    # that fixes the CVE, or "none" (schema v2 `library.upstream_fix`). Required with
    # a non-empty list.
    upstream_fix: str | None = None
    # The seed's own frozen closure (`<seed folder>/requirements.lock`, set by the v2
    # loader for a synthesized seed), repo-relative or absolute like `app.lockfile`.
    # The per-CVE image installs it with --no-deps instead of resolving today; None
    # (no lock yet) resolves as before, and the build then writes one
    # (wiki/decisions/2026-12-23-seed-lock.md).
    lockfile: str | None = None

    @model_validator(mode="after")
    def _one_fixed_form(self):
        if self.fixed_version and self.fixed_commit:
            raise ValueError("library: fixed_version and fixed_commit both set; the fixed run "
                             "installs one, so give the release or the commit")
        return self

    @property
    def fixed_install(self) -> str | None:
        """What the fixed run installs: the fixed release, else `git+<repo>@<commit>`, else
        None (no fixed run)."""
        return self.fixed_version or (self.fixed_commit.ref if self.fixed_commit else None)


class AppSpec(BaseModel):
    """A real, transitive application to stand up instead of a single purl.

    Present (Seed.app is not None) => the sandbox builds a *pinned dependency
    closure* for a real app whose vulnerable code lives 1+ hops down the graph
    (`P -> M -> L`), and stages the app's own files rather than a synthesized
    single-file mirror. Absent (the default) => every existing single-purl seed
    hits the UNCHANGED build path and is byte-identical (see
    wiki/raw/v3-docs/HANDOFF-full-closure-sandbox.md).

    All fields are additive; a seed without an `app:` block never constructs one.
    Paths are repo-relative (resolved against the repo root).
    """

    # Directory holding the app's files (app.py + any first-party package). Its
    # contents are staged into the sandbox workdir; the CVE'd library is reached
    # only transitively, so app.py never imports L directly.
    source: str
    # FULLY pinned closure (every package == an exact version). The builder
    # installs it verbatim -- it does NOT run a resolver. Generate it with a real
    # resolver and commit it, so builds are reproducible and honest to a real
    # deployment's lockfile.
    lockfile: str
    # Force L to a specific version *inside M's declared range* (e.g.
    # "banks==2.4.1", which is in llama-index's `<3,>=2.3.0`). Installed AFTER the
    # lockfile so it overrides whatever the closure resolved L to -- this is what
    # pins the vulnerable version for the `affected` sample, and flipping it to
    # the patched pin ("banks==2.4.5") is exactly the version-bump `fixed`
    # mutation (a distinct cache entry). None => take L straight from the lockfile.
    library_pin: str | None = None
    # Native, non-pip packages the app needs at runtime: apt package names, a tool
    # (["iverilog"]) or a library (["libexpat1"]). Provisioned into the Docker image
    # via an apt layer and asserted present (a command on PATH, else an installed
    # package), failing the build with the missing name. Empty (the default) adds no
    # layer.
    system_deps: list[str] = Field(default_factory=list)
    # Who wrote the staged code, as schema v2's `synth.consumer` says it:
    # "synthesized" (SYNTH's P -> M -> L closure, or a hand-written fixture in that
    # shape: app.py calls a wrapper M that lives in the workdir) or "provided" (a
    # real project staged as is). For a direct seed, V_spec checks the affected parent
    # differently for each (`is_provided_app`); a transitive parent has one check
    # whoever wrote it. Left out, it follows the seed: a transitive seed's app is
    # synthesized (every committed one is) and a direct seed's is provided (SYNTH
    # writes a direct app as app.py alone, with no `app:` block).
    consumer: Literal["synthesized", "provided"] | None = None
    # Directory of first-party packages the app depends on, one folder per package
    # with its own pyproject.toml: SYNTH's wrapper M, packaged by the builder
    # (handoff/2026-11-05-transitive-m-as-dependency). The image installs each into
    # site-packages after the lockfile, and M's content is part of the image's key,
    # so every attempt runs its own M. None (the default): M, if any, is a folder of
    # the app's source, as before.
    deps: str | None = None
    # schema v2's `app.disclosure` and `app.alias`: "pending" = a live app that must not
    # be named; `vexds report paper` shows the alias instead, with no flag. None: it may be named.
    disclosure: Literal["pending"] | None = None
    alias: str | None = None

    @model_validator(mode="after")
    def _disclosure(self):
        problem = disclosure_problem(self.disclosure, self.alias)
        if problem:
            raise ValueError(problem)
        return self


class CveRecord(BaseModel):
    id: str
    cwe: list[str]
    advisory_uri: str
    location: VulnLocation
    # The advisory's description (GHSA/OSV/NVD, deduplicated by the harvester), shown
    # to the PoC model as data (wiki/decisions/2026-11-03-poc-context.md). None for a
    # seed written before it existed: `vexds seed advisory` prints it for one.
    advisory_text: str | None = None
    # No `exploit` block: the hand-written `kind` / `expected_effect` went with
    # #19 (labels come from MITRE's catalogues, vexds.spec.cwe) and the reference
    # `canonical_payload` with the script PoC (decision 7 of
    # wiki/decisions/2026-09-30-synth-targets.md). Old seed files that still
    # carry it load; the block is ignored.


class PocSpec(BaseModel):
    # Transport: how V_dyn delivers the PoC payload into the app. Additive and
    # defaulted to "http", so every pre-existing seed keeps the exact prior
    # behaviour (one HTTP request at synth.expected_port).
    #   "http" (default): POST/GET the body to method/path on expected_port.
    #                     method/path/content_type below are used iff http.
    #   "stdin": the PoC builder's output is written to the app's stdin, then EOF.
    #   "argv" : render argv_template into the app's sys.argv. Each entry may
    #            contain the placeholders {payload} (the literal body) and
    #            {payload_path} (a temp file V_dyn writes with the body).
    #   "file" : the builder's output is written to a temp file and its PATH handed to the app via
    #            argv_template ({payload_path}) and/or env_var.
    #   "env"  : env_var is set to the builder's output in the child's environment.
    # Future channels (socket/queue/grpc, multi-request stateful exploits) slot
    # in as new enum values without another schema break.
    transport: Literal["http", "stdin", "argv", "file", "env"] = "http"
    method: str = "POST"
    path: str = "/parse"
    content_type: str = "application/x-yaml"
    # CLI-transport fields (ignored when transport == "http").
    #   argv_template: argv passed to the app (placeholders as documented above).
    #   env_var:       environment variable carrying the body (transport == env)
    #                  or the input file path (transport == file).
    argv_template: list[str] = Field(default_factory=list)
    env_var: str | None = None


class RecipeProvenance(BaseModel):
    """How a seed's `sink_recipe` was written (decision 20 of
    wiki/decisions/2026-09-30-synth-targets.md). The synth prompt uses a recipe
    only when it was written by a model AND checked by running it; a hand-written
    recipe (the paper10 seeds, which carry no provenance) is never used."""

    by: Literal["llm", "human"]
    model: str | None = None
    prompt_sha: str | None = None
    verified: bool = False


class SynthSpec(BaseModel):
    # No `prompt_template`: the synth prompt is built from the structured fields
    # of the seed (build/prompt.py), never from per-seed prose (decision 7). Old
    # seed files that still carry it load; the key is ignored.
    expected_entrypoint: str
    # The port an HTTP app listens on; a CLI transport (stdin/argv/file/env) binds
    # none, so it may leave it out (#58 follow-up; older CLI seeds carry an unused one).
    expected_port: int | None = None
    poc: PocSpec
    # The exact real call form of the sink (constructor keywords, sync vs async,
    # file-mediated input). Read by the APP prompt only when `sink_recipe_provenance`
    # says a model or a person wrote it and running it verified it (decision 20,
    # `build/prompt.verified_recipe`); a recipe with no provenance is not read. Without a
    # usable recipe, transitive admission drops (1/3 in the 2026-10-04 live run; see
    # wiki/raw/v3-docs/LIMITATION-transitive-synth-recipe.md).
    sink_recipe: str | None = None
    sink_recipe_provenance: RecipeProvenance | None = None

    @model_validator(mode="after")
    def _http_needs_a_port(self):
        if self.poc.transport == "http" and self.expected_port is None:
            raise ValueError("synth.expected_port is required for an HTTP app (poc.transport: http)")
        return self


class VDynSpec(BaseModel):
    # What V_dyn traces is the seed's chain (`cve.location`: fq_call, vulnerable_functions,
    # harmful_calls; verify/chain/seedchain.py). Keys older seed files still carry
    # (`location_filename_substring`, `location_function_name`, `library_reach_file`,
    # `side_effect_path`, `canary_port`) are ignored.
    timeout_seconds: int = 10
    # How long V_dyn waits for an http app to bind its port (the wait ends at once if
    # the app exits). 8 s fits every generated seed; a staged real app that imports
    # torch/transformers/gradio sets more (#104 review). The container
    # envelopes grow by the excess, per launch (gate.start_wait_extra_s).
    start_timeout_seconds: float = 8.0
    # Which KIND of effect the exploit has. Where it is looked for is V_dyn's effect
    # channel's (verify/chain/effects.py), the same for every seed (P5 of the
    # alignment review): the seed names no path and no port.
    #   "filesystem"  (default): a new file in the watched directory (`fs_region`).
    #   "ssrf_canary": an outbound request to an internal-only service (CWE-918),
    #                 which leaves no filesystem trace. V_dyn starts a canary HTTP
    #                 server on the catalogue's port before launch; the container's
    #                 isolated netns is what makes it a sound internal-only
    #                 witness (nothing else can reach it).
    #   "file_read":  the app reads a file it should not (a path traversal or a URI
    #                 scheme that reads, #98). V_dyn creates the file before launch;
    #                 the tracer's audit hook records an `open` of it made from
    #                 inside the seed library (`file_read_canary`).
    #   "file_delete": the app deletes a file it should not (gitpython CVE-2026-44243,
    #                 Jawed 2026-12-21). V_dyn plants a marker file before launch; the
    #                 effect is its absence after the run, timed by the tracer's audit
    #                 event that removed it.
    witness: Literal["filesystem", "ssrf_canary", "file_read", "file_delete"] = "filesystem"
    # The real in-library function the sink leads to (e.g. "load_from_yaml"): the PoC
    # prompt's library context shows its source (build/context.py). V_dyn does not
    # read it.
    library_reach_function: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _drop_reach_flag(cls, data, info: ValidationInfo):
        # The per-seed `require_library_reach` flag is gone: old seed files and
        # recorded seed.json files that still carry it load, the flag ignored.
        # Only a seed YAML is warned about; a stored seed.json is a record.
        if isinstance(data, dict) and "require_library_reach" in data:
            data = {k: v for k, v in data.items() if k != "require_library_reach"}
            if not (info.context or {}).get("stored"):
                warnings.warn(
                    "verification.v_dyn.require_library_reach is ignored: V_dyn checks the "
                    "seed's chain (cve.location)",
                    FutureWarning, stacklevel=2)
        return data


class VStatSpec(BaseModel):
    # The Bandit test id. Needed by the bandit engine only; a v2 seed on codeql or
    # semgrep has none (#46, step 4).
    bandit_rule: str | None = None
    # V_stat engine (paper §2.4: V_stat is swappable). "bandit" (default) keeps
    # the presence-based Bandit check (the pyyaml CLI fixtures). "semgrep" and
    # "codeql" both run the reachability pair since #78 (verify/stat.py): CodeQL's
    # c.loc-boundary query (RemoteFlowSource -> cve.location.fq_call) and Pysa,
    # a genuine call-graph/taint REACHABILITY analysis (paper §2.4: V_stat is
    # reachability, Table 2 ζ is in tdg/cg terms). The two names are kept so
    # stored seeds still load; before #78 "semgrep" was a sink-presence pattern.
    # Requires the `codeql` CLI (and pyre for Pysa) on PATH; if absent, v_stat
    # returns ok=False with a clear detail rather than crashing.
    engine: Literal["bandit", "semgrep", "codeql"] = "bandit"
    # Admission role of V_stat, set by who wrote the program
    # (wiki/decisions/2026-11-25-full-runs-and-vstat-rule.md; checked when a v2
    # seed loads, `spec.v2.vstat_mode_for`):
    #   "hard" (default), every synthesized program: V_stat must pass for
    #     admission (V_spec ∧ V_stat ∧ V_dyn).
    #   "advisory", every provided program (a real project, whose code we do not
    #     choose): V_stat is still RUN and recorded, but not REQUIRED for admission
    #     (admission = V_spec ∧ V_dyn).
    # Stored seed.json files of earlier builds may carry "advisory" on a
    # synthesized seed (a per-seed choice until 2026-11-25); they still load.
    mode: Literal["hard", "advisory"] = "hard"

    @model_validator(mode="after")
    def _rule_for_bandit(self):
        # As in v2 (`spec/v2.py` VStat): the bandit engine filters on the rule, so
        # without one every affected sample would fail V_stat and every mutant pass
        # the silent check (#58 review). `engine` defaults to bandit, so this also
        # refuses `v_stat: {}` and a misspelt key.
        if self.engine == "bandit" and not self.bandit_rule:
            raise ValueError("v_stat.engine: bandit requires v_stat.bandit_rule")
        return self


class VSpecSpec(BaseModel):
    affected_must_contain_call_to: str


class VerificationSpec(BaseModel):
    v_dyn: VDynSpec
    v_stat: VStatSpec
    v_spec: VSpecSpec


class MutationSpec(BaseModel):
    id: str
    target_justification: VexJustification
    description: str
    # Which form of the justification to apply (resources/mutation_profiles.yaml)
    # when it has several (IMAE's check_before_call or insert_sanitizer). Left out:
    # the first form in use.
    form: str | None = None


class Seed(BaseModel):
    seed_id: str
    language: Literal["python"]
    category: VulnCategory
    # The mutation profile (resources/mutation_profiles.yaml), when the seed's CWEs
    # do not decide it on their own (CWE-77, -91, -94, -918: `per_seed`). Left out,
    # the profile comes from the CWEs, then from `category` (issue #16).
    mutation_profile: str | None = None
    library: Library
    cve: CveRecord
    synth: SynthSpec
    verification: VerificationSpec
    mutations: list[MutationSpec]
    # The justifications this seed gets no mutant for, each with why: the seed's own
    # `skip:` (dtale's VCNP: pyarrow's code is compiled) and its profile's `none`
    # (#109: every refusal is recorded per app). The build lists them in metrics.json.
    mutation_skips: dict[str, str] = Field(default_factory=dict)
    # Transitive/real-app mode (wiki/raw/v3-docs/HANDOFF-full-closure-sandbox.md). None (the
    # default) => single-purl seed on the unchanged sandbox path. Set => the
    # sandbox stands up the app's pinned dependency closure and stages its files.
    app: AppSpec | None = None

    @model_validator(mode="after")
    def _transitive_signals_agree(self):
        """`location.transitive` is THE answer to "is this a transitive seed?"
        (`is_transitive`). The two facts that go with it must agree, or the prompt
        builder, the build loop and the gate would each decide differently and a
        seed would fail late and at cost (PR #33 review): a wrapper-package prompt
        with no staged closure to verify it on, or a CodeQL closure scan of a seed
        that has no wrapper.

          reach_via set        -> transitive      (the wrapper the app calls)
          transitive + app:    -> reach_via       (a wrapper)

        A synthetic transitive seed has no `app:` block: the build makes one around
        a freeze of the library's dependencies (#111, `build.run._synthetic_app`).
        Its `reach_via` may be empty: the build has SYNTH name the wrapper before the
        app is written, and the gate refuses to verify until it is named (#37,
        `build.synth.choose_wrapper_name`). A real transitive project brings its own
        `app:` and `reach_via`. An `app:` block alone is allowed: a staged direct app
        (a real application that uses the library itself) is not transitive."""
        loc = self.cve.location
        if loc.reach_via and not loc.transitive:
            raise ValueError(
                f"seed {self.seed_id!r}: location.reach_via is set but location.transitive "
                "is false; a seed with a wrapper is transitive")
        if loc.transitive and not loc.reach_via and self.app is not None:
            raise ValueError(
                f"seed {self.seed_id!r}: location.transitive is true but location.reach_via "
                "is empty; name the wrapper symbol the app calls")
        return self

    @model_validator(mode="after")
    def _vulnerable_functions_have_a_source(self, info: ValidationInfo):
        # A seed.json a build froze before the field existed is read as written.
        if (info.context or {}).get("stored"):
            return self
        problem = upstream_fix_problem(self.library.upstream_fix, self.cve.location.vulnerable_functions,
                                       "cve.location.vulnerable_functions")
        if problem:
            raise ValueError(f"seed {self.seed_id!r}: {problem}")
        return self

    @model_validator(mode="after")
    def _profile_names_exist(self):
        """`mutation_profile` and each mutation's `form` must name entries of
        resources/mutation_profiles.yaml, so a typo fails when the seed loads,
        not as a skipped mutant at build time (PR #41 review)."""
        from .profiles import load
        table = load()
        if self.mutation_profile is not None and self.mutation_profile not in table.profiles:
            raise ValueError(f"seed {self.seed_id!r}: mutation_profile {self.mutation_profile!r} "
                             f"is not one of {sorted(table.profiles)}")
        for m in self.mutations:
            if m.form is None:
                continue
            t = table.transformers.get(m.form)
            if t is None:
                raise ValueError(f"seed {self.seed_id!r}, mutation {m.id!r}: unknown form {m.form!r}")
            if t["justification"] != m.target_justification.value:
                raise ValueError(f"seed {self.seed_id!r}, mutation {m.id!r}: form {m.form!r} makes "
                                 f"{t['justification']} samples, not {m.target_justification.value}")
        return self


def is_transitive(seed: "Seed") -> bool:
    """Whether the sink is reached through a first-party wrapper (P -> M -> L)
    rather than imported directly by the app (P -> L).

    The one place this is decided, like `poc_role`: the prompt builder, the app
    parser, the build loop and the gate all call it, so they cannot disagree about
    a seed. It reads the `location.transitive` flag; `Seed` validates that
    `reach_via` agrees with it. (A seed with an `app:` block is not
    thereby transitive: ask `seed.app is not None` for "is there a staged app".)"""
    return bool(seed.cve.location.transitive)


def is_provided_app(seed: "Seed") -> bool:
    """Whether the seed stages a real project as is (`app.consumer: provided`)
    rather than a program SYNTH wrote, or one in SYNTH's shape. For a direct seed it
    picks V_spec's check of an affected parent (`verify.gate.verify`):

      direct, synthesized       app.py calls fq_call
      direct, provided          any of the app's own files calls fq_call
      transitive (either)       the app's own files, M left out, call the reach_via
                                wrapper and never call fq_call or import L; M is a
                                dependency installed in site-packages, not checked

    `consumer` left out: provided for a direct `app:` seed, synthesized for a
    transitive one (see `AppSpec.consumer`)."""
    if seed.app is None:
        return False
    if seed.app.consumer is not None:
        return seed.app.consumer == "provided"
    return not is_transitive(seed)


# ----- Sample output (subset of the §5 schema, enough for the slice) -----
# `writer.py` constructs OpenVEX statements as dicts inline (the OpenVEX
# spec is itself a JSON-LD vocabulary, not a Python type), so we don't
# model the `vex.statements[*]` payload as a Python class. The Witness
# and Sample types below are what the writer actually returns.


class Witness(BaseModel):
    """The witness kappa that justifies the label nu.

    Matches paper §2.2: a five-tuple over (kind, tool, query, result,
    struct). Carries no cross-check data; that lives in `Evidence`
    (paper §4 Fig 1).

    `kind` is an open-ended tag naming the verification technique that
    produced the witness. The paper's reference implementation
    (PoC-based V_dyn + Bandit V_stat + libcst V_spec) emits two values:
        - "execution_trace"            -- exploitability witness from PoC run
        - "static_analysis_evidence"   -- static analyzer + structural check
    Alternative instantiations would emit additional kinds without any
    schema change, e.g.:
        - "satisfying_input"      (symbolic execution)
        - "proof_term"            (interactive proof)
        - "model_check_evidence"  (bounded model checking)
    We use `str` rather than a closed `Literal` so the type does not
    have to be updated for each new V_* instantiation.
    """

    kind: str                       # see docstring for currently-emitted values
    tool: dict                      # e.g. {"name": "coverage.py", "version": "7.x"}
    query: dict = Field(default_factory=dict)  # analyzer configuration, e.g. {"rule": "B506"}
    result: str                     # verifier verdict ("reach_observed", "holds", etc.)
    struct: dict | None = None      # structural property supporting j (per Table 1)


class Evidence(BaseModel):
    """Cross-check evidence trail recorded alongside kappa.

    The witness alone justifies nu; Evidence captures what the *other*
    oracles observed, so that admission can be re-audited later.
    """

    v_dyn_runs: list[dict] = Field(default_factory=list)
    v_stat_alerts: list[dict] = Field(default_factory=list)
    v_spec_findings: dict | None = None


class Provenance(BaseModel):
    # How THIS program's code was produced: "llm" (written by the synth model),
    # "fixture" (a committed hand-written app staged as-is), "mutation" or
    # "obfuscation" (a transform of its parent, named in `mutation`/`obfuscation`).
    origin: str | None = None
    # Who wrote each target of this program (wiki/decisions/2026-09-30-synth-
    # targets.md, decision 4). One entry per target, `app` and `poc`:
    #   {"app": {"prompt_id": "rho_app_v1", "model": "claude-opus-4-6"},
    #    "poc": {"prompt_id": "rho_poc_v1", "model": "claude-opus-4-6"}}
    # A target no model wrote in this run is {"prompt_id": "staged", "model": None}
    # for a committed fixture or a provided app; one copied from an older dataset
    # holds the record of the build that generated it, unchanged, with null fields
    # where that build kept none (wiki/decisions/2026-12-03-carry-provenance.md).
    # Datasets built before 2026-12-03 may hold {"prompt_id": "reused", "model": None,
    # "from": <dataset>} instead. Replaces the flat synth_prompt_id / synth_model that
    # the 586 samples of datasets/paper10* still carry; readers accept both
    # (evaluate/metrics/rq1.py).
    synth: dict[str, dict]
    synth_seed: int | None = None
    mutation: dict | None = None
    # Obfuscation provenance: set when this sample is a held-out
    # obfuscated variant produced by Obf in T_equiv. Carries the parent
    # sample id and the obfuscator that produced this sample.
    obfuscation: dict | None = None
    # True iff this sample belongs to the held-out partition (obfuscated
    # variants; see paper §2.3). Canonical samples have held_out = False.
    held_out: bool = False
    verifier_versions: dict[str, str]
    admission: dict
    # delta (paper §2.6): which sub-oracles disagreed. Each entry is one of
    # "V_dyn", "V_stat", "V_spec"; empty list means full agreement.
    disagreement: list[str] = Field(default_factory=list)


class Sample(BaseModel):
    sample_id: str
    language: str
    seed: dict
    program: dict
    poc: dict | None = None
    vex: dict
    witness: Witness
    evidence: Evidence = Field(default_factory=Evidence)
    meta: dict = Field(default_factory=dict)
    provenance: Provenance
    created_at: datetime = Field(default_factory=datetime.utcnow)


POC_ROLE_CLIENT = "client"
POC_ROLE_BUILDER = "builder"


def poc_role(seed: "Seed") -> str:
    """The seed's `poc.py` DELIVERY mode, from the one field that decides it on
    both sides of the Synth/V_dyn split (decision 15 of
    wiki/decisions/2026-09-30-synth-targets.md).

    BOTH roles build the payload at run time; the "builder" name is only that --
    a name. What this decides is delivery: whether the script can reach the app
    itself.

      http                     -> client:  the app is a live server, so V_dyn
                                  launches it and THEN the script connects and
                                  sends the payload itself (self-delivered).
      stdin, argv, file, env   -> builder: the app is a one-shot CLI that does
                                  not exist yet when poc.py runs, launched with
                                  the payload already in place. The script can
                                  only print the bytes; V_dyn places them into
                                  the app's stdin/argv/env/a file (harness-
                                  placed). "Build the payload, then POST it over
                                  http" is not a separate role -- that IS the
                                  client, because an http endpoint means a live
                                  server to connect to.

    The synth prompt builder (build/prompt.py) and V_dyn (verify/dyn.py) both
    call this rather than each re-reading `synth.poc.transport`, so the two
    sides cannot independently drift into disagreeing about a seed's role.
    """
    return POC_ROLE_CLIENT if seed.synth.poc.transport == "http" else POC_ROLE_BUILDER


#: Upper bounds on one poc.py run, in seconds. A client may also be held to the
#: seed's own `v_dyn.timeout_seconds` (see `poc_time_limit`).
POC_CLIENT_CAP_S = 20
POC_BUILDER_CAP_S = 10


def poc_time_limit(seed: "Seed") -> int:
    """How long V_dyn lets this seed's `poc.py` run before stopping it, in
    seconds. Like `poc_role`, it is read on both sides: V_dyn stops the script at
    this limit and the PoC prompt states it, so the model is never told a limit
    the harness does not apply (the prompt once said 20 s while V_dyn stopped
    clients at 10).

      client  -> min(v_dyn.timeout_seconds, POC_CLIENT_CAP_S)
      builder -> POC_BUILDER_CAP_S
    """
    if poc_role(seed) == POC_ROLE_CLIENT:
        return min(seed.verification.v_dyn.timeout_seconds, POC_CLIENT_CAP_S)
    return POC_BUILDER_CAP_S


def load_stored_seed(data: str | bytes | dict) -> Seed:
    """A `seed.json` a build froze beside its samples (replay, relabel, scoring
    inputs, layout migration). It is a record of what that build used, so it is
    read as written: besides the keys the model ignores anyway (`side_effect_path`,
    `require_library_reach`, `cve.exploit`), it may carry the one-part `fq_call`
    written before P8. A seed YAML is loaded with `load_seed`, strictly."""
    ctx = {"stored": True}
    if isinstance(data, (str, bytes)):
        return Seed.model_validate_json(data, context=ctx)
    return Seed.model_validate(data, context=ctx)


def seed_paths(seeds_dir: str | Path) -> list[Path]:
    """Every seed in `seeds_dir`, in the form `load_seed` takes: a legacy `.yaml`
    file, or a schema v2 seed directory (its `seed.yaml` inside)."""
    d = Path(seeds_dir)
    return sorted([*d.glob("*.yaml"), *(p.parent for p in d.glob("*/seed.yaml"))])


def load_seed(path: str | Path) -> Seed:
    """A legacy seed `.yaml`, or a v2 seed directory through the adapter
    (`vexds.spec.adapt`), which refuses what phase 1 cannot build."""
    import yaml

    if Path(path).is_dir():
        from .adapt import to_seed
        from .v2 import SeedBundle
        return to_seed(SeedBundle.load(Path(path)))
    with open(path) as fh:
        raw = yaml.safe_load(fh)
    if isinstance(raw, dict) and raw.get("schema_version") == 2:
        # One file of a v2 seed: as a legacy seed it fails with a page of missing
        # fields (#58 review), so say what to pass instead.
        raise ValueError(f"{path} is one file of a schema v2 seed; pass its directory "
                         f"({Path(path).parent}) instead")
    return Seed.model_validate(raw)
