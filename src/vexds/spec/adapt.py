"""Seed schema v2 -> the legacy `Seed` the pipeline runs on (step 4 of #46).

`vexds build` and `verify/` read `vexds.spec.models.Seed`. Rather than teach them
v2, this turns a loaded `SeedBundle` into that `Seed`, so a v2 seed builds through
the unchanged pipeline and its build can be compared with the legacy build of the
same seed (wiki/decisions/2026-10-18-v2-migration.md, "The adapter").

Most fields map one to one. Derived here:
  - `mutations:` from `SeedBundle.justifications`, one per justification, with the
    profile's first built form and `id = <abbrev>_<form>` (`vcniep_dead_guard`),
    so a v2 build's `mut-<id>` names match a legacy build's. `mutation.yaml`
    `forms:` (step 3 of #46) is not read yet: a seed's choice between two forms
    is not carried until that step wires it here;
  - `category` from the profile (the inverse of `legacy_category`), until step 6
    removes it: mutate falls back from category to profile, so this gives the
    same profile back;
  - `sink_recipe_provenance` from `synth.provenance["sink_recipe"]`;
  - `cve.location.symbol`, read nowhere, as the name part of `fq_call`.

Refused in phase 1 (`AdaptError`, with the reason):
  - a seed that is not buildable (`unverified` fields, disputed, no date, profile
    undecided);
  - a provided app loaded without its seed folder (its paths are relative to it);
  - a transport other than http, and `library.system_deps`: the legacy `Seed`
    has a port for every transport and system deps only under `app:`; making
    them optional touches the build files of the mutation rework (#57), so it
    follows that PR.

Built since phase 2: a provided app (a real project, direct or transitive), whose
`app:` block becomes the legacy `AppSpec` with `source` and `lockfile` resolved
against the seed's folder (#112); and a synthesized transitive seed, which has no
`app:` block: the build makes one around a freeze of its library's dependencies
(#111).
"""

from __future__ import annotations

from ..paths import REPO_ROOT
from .models import (
    AppSpec, CveRecord, Library, MutationSpec, PocSpec, RecipeProvenance, Seed, SynthSpec,
    VDynSpec, VerificationSpec, VSpecSpec, VStatSpec, VulnLocation,
)
from .profiles import ProfileError, load as load_profiles
from .v2 import SeedBundle

# The legacy mutation ids' prefixes (`vcniep_dead_guard`, `vccnbca_constant_arg`).
ABBREV = {
    "component_not_present": "cnp",
    "vulnerable_code_not_present": "vcnp",
    "vulnerable_code_not_in_execute_path": "vcniep",
    "vulnerable_code_cannot_be_controlled_by_adversary": "vccnbca",
    "inline_mitigations_already_exist": "imae",
}


class AdaptError(ValueError):
    """A v2 seed the pipeline cannot build yet; the message says why."""


def refusals(b: SeedBundle) -> list[str]:
    """Why `b` cannot be built through the adapter (empty when it can)."""
    out = [f"unverified: {', '.join(b.unverified)}"] if b.unverified else []
    out += b.blockers
    if b.synth.consumer == "provided" and b.seed_dir is None:
        out.append("a provided app's paths are relative to its seed folder: load it with "
                   "SeedBundle.load(<folder>)")
    if b.seed.library.system_deps:
        out.append("library.system_deps: not carried for a synthesized seed yet (the per-CVE image "
                   "gets its apt layer after #67)")
    if (why := seed_lock_problem(b)) is not None:
        out.append(why)
    if (why := provided_pin_problem(b)) is not None:
        out.append(why)
    return out


def _seed_lock_path(b: SeedBundle):
    """The seed's own `requirements.lock` beside seed.yaml, for a synthesized seed (a
    provided app brings `app.lockfile`); None when there is none."""
    from vexds.sandbox import SEED_LOCK_FILE
    if b.seed_dir is None or b.synth.consumer == "provided":
        return None
    p = b.seed_dir / SEED_LOCK_FILE
    return p if p.is_file() else None


def seed_lock_problem(b: SeedBundle) -> str | None:
    """Why the seed's lock cannot stand for its library (None when it can, or there is
    none): it must pin the library at `affected_version`, every line `name==version`.
    A lock frozen from another version would install the wrong library."""
    from vexds.sandbox import SEED_LOCK_FILE, lock_pin, same_version
    path = _seed_lock_path(b)
    if path is None:
        return None
    lib = b.seed.library
    dist = lib.purl.removeprefix("pkg:pypi/")
    try:
        pinned = lock_pin(path.read_text(), dist)
    except ValueError as exc:
        return f"{SEED_LOCK_FILE}: {exc}"
    if pinned is None:
        return f"{SEED_LOCK_FILE} does not pin {dist}: it is not a freeze of this seed's library"
    if not same_version(pinned, lib.affected_version):
        return (f"{SEED_LOCK_FILE} pins {dist}=={pinned}, not affected_version "
                f"{lib.affected_version}: remove the lock (the next build writes it again) or "
                "fix affected_version")
    return None


def provided_pin_problem(b: SeedBundle) -> str | None:
    """Why a provided app's library is not the seed's affected release (None when it is,
    or for a synthesized seed, whose lock `seed_lock_problem` checks): `app.library_pin`
    must pin the library at `affected_version`, and so must the app's lock where it names
    the library with `==`. V's image installs the pin and asserts it won, so a pin of
    another release would build a sample of the wrong version (C3 audit M4). A real
    app's lock may hold other lines (a git URL, an index option): only the library's
    own line is read."""
    import re
    from vexds.sandbox import parse_library_pin, same_version
    if b.synth.consumer != "provided" or b.synth.app is None:
        return None
    lib, app = b.seed.library, b.synth.app
    dist = lib.purl.removeprefix("pkg:pypi/")
    canon = lambda n: re.sub(r"[-_.]+", "-", n).lower()  # noqa: E731
    want = f"{dist}=={lib.affected_version}"
    if not app.library_pin:
        return (f"app.library_pin is not set: a provided app pins its library ({want}), which "
                "V's image installs and checks")
    try:
        name, version = parse_library_pin(app.library_pin)
    except ValueError as exc:
        return f"app.library_pin: {exc}"
    if canon(name) != canon(dist):
        return f"app.library_pin {app.library_pin!r} is not a pin of the seed's library {dist} ({want})"
    if not same_version(version, lib.affected_version):
        return (f"app.library_pin {app.library_pin!r} is not affected_version {lib.affected_version} "
                f"({want}): the sample would be built on another release")
    lock = (b.seed_dir / app.lockfile) if (b.seed_dir is not None and app.lockfile) else None
    if lock is not None and lock.is_file():
        for line in lock.read_text().splitlines():
            m = re.fullmatch(r"\s*([A-Za-z0-9._-]+)\s*==\s*([^\s;#]+).*", line)
            if m and canon(m.group(1)) == canon(dist) and not same_version(m.group(2), lib.affected_version):
                return (f"app.lockfile pins {dist}=={m.group(2)}, not affected_version "
                        f"{lib.affected_version} ({want})")
    return None


def mutations(b: SeedBundle) -> list[MutationSpec]:
    table = load_profiles()
    profile = b.seed.profile
    out = []
    for j in b.justifications:
        form = table.form_for(profile, j)
        out.append(MutationSpec(
            id=f"{ABBREV[j]}_{form}", target_justification=j, form=form,
            description=f"{form} ({j}), from mutation profile {profile}"))
    return out


def mutation_skips(b: SeedBundle) -> dict[str, str]:
    """The justifications the seed gets no mutant for, with why (#109): its `skip:`
    reasons, and, when it takes every form its profile has, the profile's `none`
    reasons."""
    out = {str(getattr(j, "value", j)): reason for j, reason in b.mutation.skip.items()}
    profile = b.seed.profile
    if profile is None or b.mutation.justifications is not None:
        return out
    table = load_profiles()
    for j in table.justifications:
        if j in out or j in b.justifications:
            continue
        try:
            table.form_for(profile, j)
        except ProfileError as exc:
            out[j] = str(exc)
    return out


def _seed_path(b: SeedBundle, rel: str) -> str:
    """`rel` (relative to the seed folder) as the legacy seed writes paths: repo-relative
    when the folder is in the checkout, else absolute. A trailing "/" is kept."""
    p = (b.seed_dir / rel).resolve()
    try:
        out = str(p.relative_to(REPO_ROOT.resolve()))
    except ValueError:
        out = str(p)
    return out + "/" if rel.endswith("/") else out


def app_spec(b: SeedBundle) -> AppSpec | None:
    """The legacy `app:` block of a provided app; None for a synthesized one."""
    if b.synth.consumer != "provided":
        return None
    a = b.synth.app
    return AppSpec(source=_seed_path(b, a.source), lockfile=_seed_path(b, a.lockfile),
                   library_pin=a.library_pin, system_deps=list(a.system_deps), consumer="provided",
                   disclosure=a.disclosure, alias=a.alias)


def category(profile: str) -> str:
    inverse = {p: c for c, p in load_profiles().legacy_category.items()}
    return inverse[profile]


def to_seed(b: SeedBundle) -> Seed:
    """The legacy `Seed` for a v2 bundle; raises AdaptError when it is refused."""
    why = refusals(b)
    if why:
        raise AdaptError(f"{b.seed.seed_id}: not built from v2: " + "; ".join(why))
    s, launch, v = b.seed, b.synth.app.launch, b.verification
    rp = b.synth.provenance.get("sink_recipe")
    return Seed(
        seed_id=s.seed_id,
        language=s.language,
        category=category(s.profile),
        mutation_profile=s.mutation_profile,
        library=Library(
            purl=s.library.purl, version=s.library.affected_version,
            python_version=s.library.python_version, extra_reqs=s.library.extra_reqs,
            fixed_version=s.library.fixed_version, fixed_commit=s.library.fixed_commit,
            upstream_fix=s.library.upstream_fix,
            lockfile=None if (lock := _seed_lock_path(b)) is None else _seed_path(b, lock.name)),
        cve=CveRecord(
            id=s.advisory.id, cwe=s.advisory.cwe, advisory_uri=s.advisory.uri,
            advisory_text=s.advisory.description,
            location=VulnLocation(
                module=s.sink.module, symbol=s.sink.fq_call.split(".", 1)[1],
                fq_call=s.sink.fq_call, safe_alternatives=s.sink.safe_alternatives,
                safe_alternatives_note=s.sink.safe_alternatives_note,
                vulnerable_functions=s.sink.vulnerable_functions,
                harmful_calls=s.sink.harmful_calls,
                sink_functions=s.sink.sink_functions, sink_reached=s.sink.reached,
                reach_via=b.synth.reach_via, transitive=b.synth.transitive)),
        synth=SynthSpec(
            expected_entrypoint=launch.entrypoint,
            expected_port=launch.http.port if launch.http else None,
            poc=PocSpec(
                transport=launch.transport, argv_template=launch.argv_template, env_var=launch.env_var,
                **({"method": launch.http.method, "path": launch.http.path,
                    "content_type": launch.http.content_type} if launch.http else {})),
            sink_recipe=b.synth.sink_recipe,
            sink_recipe_provenance=None if rp is None else RecipeProvenance(
                by=rp.by, model=rp.model, prompt_sha=rp.prompt_sha, verified=rp.verified)),
        verification=VerificationSpec(
            v_dyn=VDynSpec(
                timeout_seconds=v.v_dyn.timeout_seconds, witness=v.v_dyn.witness,
                start_timeout_seconds=v.v_dyn.start_timeout_seconds,
                library_reach_function=v.v_dyn.library_reach_function),
            v_stat=VStatSpec(bandit_rule=v.v_stat.rule, engine=v.v_stat.engine, mode=v.v_stat.mode),
            v_spec=VSpecSpec(affected_must_contain_call_to=b.must_call)),
        mutations=mutations(b),
        mutation_skips=mutation_skips(b),
        app=app_spec(b),
    )
