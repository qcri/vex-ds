"""Lockfiles as dependency graphs (stage 2 of wiki/suggestions/transitive-crawl.md).

A lockfile with edges says which package requires which. That is what tells a
transitive case (P -> M -> L: the app never asks for L, another package pulls it
in) from a direct one. poetry.lock, uv.lock and pdm.lock carry edges; a
Pipfile.lock has versions only, so it is counted and not classified.

The app's own direct dependencies are in the lock for uv (the root package),
and in pyproject.toml for poetry and pdm.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field

from packaging.requirements import InvalidRequirement, Requirement

KINDS = ("poetry.lock", "uv.lock", "pdm.lock")


def norm(name: str) -> str:
    """PEP 503 name: `PyYAML` and `pyyaml` are the same package."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _req_name(spec: str) -> str | None:
    try:
        return norm(Requirement(spec).name)
    except InvalidRequirement:
        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
        return norm(m.group(1)) if m else None


@dataclass
class Graph:
    kind: str
    packages: dict[str, str] = field(default_factory=dict)          # name -> version (the last one listed)
    # name -> every version the lock lists: a universal lock (uv) can hold one per Python or
    # platform, and `packages` alone would keep whichever came last (#65 review)
    versions: dict[str, list[str]] = field(default_factory=dict)
    requires: dict[str, set[str]] = field(default_factory=dict)     # name -> names it requires
    direct: set[str] | None = None      # the app's own dependencies; None = unknown

    def parents(self, lib: str) -> list[str]:
        """The packages in the lock that require `lib`."""
        lib = norm(lib)
        return sorted(p for p, deps in self.requires.items() if lib in deps)

    def classify(self, lib: str) -> str:
        """`absent`, `direct` (the app asks for it), `transitive` (only other
        packages pull it in), `orphan` (in the lock, nothing requires it), or
        `unknown` (the app's own dependencies are not known)."""
        lib = norm(lib)
        if lib not in self.packages:
            return "absent"
        if self.direct is None:
            return "unknown"
        if lib in self.direct:
            return "direct"
        return "transitive" if self.parents(lib) else "orphan"


def _toml(text: str) -> dict:
    return tomllib.loads(text)


def parse_lock(kind: str, text: str) -> Graph:
    """Packages, versions and edges of a lockfile; `direct` is filled for uv only."""
    g = Graph(kind)
    doc = _toml(text)
    roots: set[str] = set()
    for p in doc.get("package", []):
        name, ver = norm(p["name"]), str(p.get("version", ""))
        deps: set[str] = set()
        if kind == "poetry.lock":
            deps |= {norm(d) for d in (p.get("dependencies") or {})}
            for extra in (p.get("extras") or {}).values():
                deps |= {n for n in map(_req_name, extra) if n}
        elif kind == "uv.lock":
            deps |= {norm(d["name"]) for d in p.get("dependencies", [])}
            for group in ("optional-dependencies", "dev-dependencies"):
                for ds in (p.get(group) or {}).values():
                    deps |= {norm(d["name"]) for d in ds}
            src = p.get("source") or {}
            if src.get("editable") == "." or src.get("virtual") == ".":
                roots.add(name)
        elif kind == "pdm.lock":
            deps |= {n for n in map(_req_name, p.get("dependencies", [])) if n}
        else:
            raise ValueError(f"no edges in {kind}")
        if name in roots:
            g.direct = deps
            continue        # the app itself is not a dependency
        g.packages[name] = ver
        if ver not in g.versions.setdefault(name, []):
            g.versions[name].append(ver)
        g.requires.setdefault(name, set()).update(deps)
    return g


def pyproject_direct(text: str) -> set[str]:
    """The app's own dependencies from pyproject.toml: PEP 621 (all extras and
    dependency groups) and poetry's tables (all groups)."""
    doc = _toml(text)
    out: set[str] = set()
    proj = doc.get("project") or {}
    specs = list(proj.get("dependencies") or [])
    for extra in (proj.get("optional-dependencies") or {}).values():
        specs += extra
    for group in (doc.get("dependency-groups") or {}).values():
        specs += [s for s in group if isinstance(s, str)]
    for group in ((doc.get("tool") or {}).get("pdm") or {}).get("dev-dependencies", {}).values():
        specs += group
    out |= {n for n in map(_req_name, specs) if n}
    poetry = (doc.get("tool") or {}).get("poetry") or {}
    tables = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}]
    tables += [g.get("dependencies") or {} for g in (poetry.get("group") or {}).values()]
    for t in tables:
        out |= {norm(n) for n in t if norm(n) != "python"}
    return out
