"""Mutation profiles: CWE -> profile -> the forms of each justification.

The data is `resources/mutation_profiles.yaml`; this module loads it, checks
that it is complete, and answers the questions the pipeline asks: which profile
do these CWEs give, and what does that profile say for a justification. The
transformers themselves are in `vexds.build.mutate`, which looks them up here.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from ..paths import RESOURCES

PROFILES_FILE = RESOURCES / "mutation_profiles.yaml"
PER_SEED = "per_seed"     # a CWE whose profile the seed chooses (`mutation_profile`)


class ProfileError(ValueError):
    """The profile file is inconsistent, or CWEs do not give one profile."""


STATUSES = ("built", "planned", "retired")


@dataclass(frozen=True)
class Cell:
    """What a profile says for one justification: its forms in order of
    preference, or none with the reason."""
    forms: tuple[str, ...]      # names from `transformers`; empty when there is none
    reason: str | None          # why there is none


@dataclass(frozen=True)
class Profiles:
    justifications: tuple[str, ...]
    transformers: dict[str, dict]            # name -> {fn, status, replaced_by, ...}
    profiles: dict[str, dict[str, Cell]]     # profile -> justification -> Cell
    cwe: dict[str, str]                      # CWE id -> profile, or PER_SEED
    generic: frozenset[str]
    legacy_category: dict[str, str]          # old category -> profile

    def of(self, cwes: list[str] | tuple[str, ...]) -> list[str]:
        """The profiles the CWEs give, in file order of the CWEs; generic,
        unknown and per-seed CWEs give none."""
        out: list[str] = []
        for c in cwes:
            p = self.cwe.get(c)
            if p and p != PER_SEED and p not in out:
                out.append(p)
        return out

    def profile_of(self, cwes: list[str] | tuple[str, ...], legacy_category: str | None = None,
                   chosen: str | None = None) -> str:
        """The one profile for these CWEs. `chosen` is the seed's own
        `mutation_profile`, which wins; then the CWE map; then, until `category`
        leaves the seed format, the profile the old category stands for. Raises
        ProfileError when there is no profile, or more than one."""
        if chosen is not None:
            if chosen not in self.profiles:
                raise ProfileError(f"mutation_profile {chosen!r} is not a profile in {PROFILES_FILE.name}")
            return chosen
        found = self.of(cwes)
        if len(found) == 1:
            return found[0]
        if len(found) > 1:
            raise ProfileError(f"CWEs {list(cwes)} give more than one mutation profile: {found}")
        if legacy_category and legacy_category in self.legacy_category:
            return self.legacy_category[legacy_category]
        per_seed = [c for c in cwes if self.cwe.get(c) == PER_SEED]
        if per_seed:
            raise ProfileError(f"{per_seed} do not decide a mutation profile on their own: "
                               "set the seed's `mutation_profile`")
        unknown = [c for c in cwes if c not in self.cwe and c not in self.generic]
        if not unknown:
            # Only generic CWEs (CWE-20), which the file may not also map (#45 review).
            raise ProfileError(f"no mutation profile for CWEs {list(cwes)}: generic CWEs decide none, "
                               "set the seed's `mutation_profile`")
        raise ProfileError(f"no mutation profile for CWEs {unknown} "
                           f"(add one to {PROFILES_FILE.name})")

    def cell(self, profile: str, justification: str) -> Cell:
        try:
            return self.profiles[profile][justification]
        except KeyError:
            raise ProfileError(f"no profile {profile!r} or no entry for {justification!r}") from None

    def in_use(self, form: str) -> bool:
        """Only a built form is applied; planned and retired forms are refused."""
        return self.transformers[form]["status"] == "built"

    def why_not(self, form: str) -> str:
        t = self.transformers[form]
        if t["status"] == "planned":
            return f"{form} is planned, not built yet"
        return f"{form} is retired ({t['why']}), replaced by {', '.join(t['replaced_by'])}"

    def form_for(self, profile: str, justification: str, form: str | None = None) -> str:
        """The form to apply: `form` when the seed names one, else the first in
        use. Raises ProfileError with the reason when there is none to apply."""
        cell = self.cell(profile, justification)
        if not cell.forms:
            raise ProfileError(f"no {justification} sample for mutation profile {profile}: {cell.reason}")
        if form is not None and form not in cell.forms:
            raise ProfileError(f"form {form!r} is not one of the {justification} forms of "
                               f"{profile}: {list(cell.forms)}")
        candidates = [form] if form is not None else list(cell.forms)
        for f in candidates:
            if self.in_use(f):
                return f
        why = "; ".join(self.why_not(f) for f in candidates)
        raise ProfileError(f"no {justification} form to apply for {profile}: {why}")

    def valid(self, profile: str) -> list[str]:
        """The justifications this profile has a form in use for."""
        return [j for j in self.justifications
                if any(self.in_use(f) for f in self.profiles[profile][j].forms)]


def parse(raw: dict) -> Profiles:
    """Build and check the profile table. Every profile must give all the
    justifications, each as a list of its own forms or `none` with a reason."""
    js = tuple(raw.get("justifications") or ())
    transformers = dict(raw.get("transformers") or {})
    if not js or not transformers:
        raise ProfileError("`justifications` and `transformers` are required")
    for name, t in transformers.items():
        if not isinstance(t, dict):
            raise ProfileError(f"transformer {name!r} must be a mapping")
        t = transformers[name] = {"status": "built", "replaced_by": [], **t}
        if t["status"] not in STATUSES:
            raise ProfileError(f"transformer {name!r}: status must be one of {list(STATUSES)}")
        if t.get("justification") not in js:
            raise ProfileError(f"transformer {name!r}: `justification` must be one of {list(js)}")
        if t["status"] == "planned" and t.get("fn"):
            raise ProfileError(f"transformer {name!r} is planned but names `fn`")
        if t["status"] != "planned" and not t.get("fn"):
            raise ProfileError(f"transformer {name!r} needs `fn`")
        if t["status"] == "retired" and not (t["replaced_by"] and str(t.get("why") or "").strip()):
            raise ProfileError(f"retired transformer {name!r} needs `replaced_by` and `why`")
        if t["status"] != "retired" and t["replaced_by"]:
            raise ProfileError(f"transformer {name!r} is {t['status']} but has `replaced_by`")
    for name, t in transformers.items():
        unknown = [r for r in t["replaced_by"] if r not in transformers]
        if unknown:
            raise ProfileError(f"transformer {name!r}: replaced_by names unknown forms {unknown}")
    profiles: dict[str, dict[str, Cell]] = {}
    for pname, cells in (raw.get("profiles") or {}).items():
        if set(cells) != set(js):
            raise ProfileError(f"profile {pname!r} must give exactly the justifications {list(js)}; "
                               f"missing {sorted(set(js) - set(cells))}, extra {sorted(set(cells) - set(js))}")
        out = {}
        for j, v in cells.items():
            if isinstance(v, str):
                v = [v]
            if isinstance(v, list) and v and all(isinstance(x, str) for x in v):
                unknown = [x for x in v if x not in transformers]
                if unknown:
                    raise ProfileError(f"profile {pname!r}, {j}: unknown transformer {unknown[0]!r}")
                if len(set(v)) != len(v):
                    raise ProfileError(f"profile {pname!r}, {j}: a form is listed twice")
                wrong = [x for x in v if transformers[x]["justification"] != j]
                if wrong:
                    raise ProfileError(f"profile {pname!r}, {j}: {wrong[0]!r} makes "
                                       f"{transformers[wrong[0]]['justification']} samples")
                out[j] = Cell(tuple(v), None)
            elif (isinstance(v, dict) and set(v) == {"none"} and isinstance(v["none"], str)
                  and v["none"].strip()):
                out[j] = Cell((), str(v["none"]).strip())
            else:
                raise ProfileError(f"profile {pname!r}, {j}: give a list of forms, or "
                                   "`none: <reason>`")
        profiles[pname] = out
    if not profiles:
        raise ProfileError("no profiles defined")
    cwe = dict(raw.get("cwe") or {})
    legacy = dict(raw.get("legacy_category") or {})
    for kind, table in (("cwe", cwe), ("legacy_category", legacy)):
        for k, p in table.items():
            if p not in profiles and not (kind == "cwe" and p == PER_SEED):
                raise ProfileError(f"{kind} {k}: unknown profile {p!r}")
    generic = frozenset(raw.get("generic") or ())
    both = generic & set(cwe)
    if both:
        raise ProfileError(f"{sorted(both)} are listed as generic and mapped to a profile")
    return Profiles(js, transformers, profiles, cwe, generic, legacy)


@lru_cache(maxsize=1)
def load(path: Path | None = None) -> Profiles:
    return parse(yaml.safe_load((path or PROFILES_FILE).read_text()))
