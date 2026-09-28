#!/usr/bin/env python3
"""Generator registry loader.

The single source of truth for *which* VEX generators we score and *how* is
`configs/generators.yml`. This module parses it into `GeneratorSpec` objects so
the experiment drivers (run_rq2, rq2_metrics, rq3_flips) never hard-code a
generator's identity. See registry.yml for the field docs and the coexistence
rationale.

Usage:
    from vexds.evaluate.generators.registry import load_generator
    spec = load_generator("nat-glm")
    spec.generator, spec.generator_model, spec.generator_version   # DB cache key
    spec.env                                                       # model wiring
    spec.metrics_path(dataset, "rq2")                              # output file
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from vexds.paths import CONFIGS  # noqa: E402

REGISTRY_PATH = CONFIGS / "generators.yml"

# Required per-entry fields (cache-key + reporting). Missing any -> hard error, so
# a typo can never silently score under the wrong identity.
_REQUIRED = ("tool", "generator", "generator_model", "generator_version")


@dataclass(frozen=True)
class GeneratorSpec:
    name: str                    # registry key, e.g. "nat-glm"
    tool: str                    # runner implementation, e.g. "nat"
    enabled: bool
    frozen: bool                 # True => the paper's run of record; do not re-score casually
    generator: str               # DB cache-key field
    generator_model: str         # DB cache-key field
    generator_version: str       # DB cache-key field (stored in the nat_version column)
    metrics_suffix: str          # "" -> rq2_metrics.json; "glm-4.6" -> rq2_metrics.glm-4.6.json
    env: dict                    # non-secret model wiring, applied over configs/nat/.env
    nothink_proxy: bool
    blueprint_commit: str | None
    provenance: dict = field(default_factory=dict)
    raw: dict = field(default_factory=dict)

    def metrics_path(self, dataset: Path, kind: str) -> Path:
        """Where this generator's metrics land. kind in {"rq2", "rq3"}.

        The empty-suffix entry keeps the historic bare filename (so the paper's
        `jq` reads and `make rq2-table` are unchanged); every other generator gets
        a distinct suffixed file so runs sit ALONGSIDE, never overwriting."""
        if kind not in ("rq2", "rq3"):
            raise ValueError(f"metrics kind must be rq2|rq3, got {kind!r}")
        base = f"{kind}_metrics"
        suffix = f".{self.metrics_suffix}" if self.metrics_suffix else ""
        return Path(dataset) / f"{base}{suffix}.json"


def load_registry(path: Path | None = None) -> dict[str, GeneratorSpec]:
    path = path or REGISTRY_PATH
    doc = yaml.safe_load(Path(path).read_text())
    if not isinstance(doc, dict) or "generators" not in doc:
        raise SystemExit(f"{path}: not a valid registry (missing 'generators')")
    specs: dict[str, GeneratorSpec] = {}
    for name, entry in (doc["generators"] or {}).items():
        missing = [k for k in _REQUIRED if not entry.get(k)]
        if missing:
            raise SystemExit(f"{path}: generator {name!r} missing required field(s): {missing}")
        specs[name] = GeneratorSpec(
            name=name,
            tool=entry["tool"],
            enabled=bool(entry.get("enabled", True)),
            frozen=bool(entry.get("frozen", False)),
            generator=entry["generator"],
            generator_model=entry["generator_model"],
            generator_version=entry["generator_version"],
            metrics_suffix=str(entry.get("metrics_suffix", "")),
            env={str(k): str(v) for k, v in (entry.get("env") or {}).items()},
            nothink_proxy=bool(entry.get("nothink_proxy", False)),
            blueprint_commit=entry.get("blueprint_commit"),
            provenance=entry.get("provenance") or {},
            raw=entry,
        )
    return specs


def default_generator_name(path: Path | None = None) -> str:
    doc = yaml.safe_load(Path(path or REGISTRY_PATH).read_text())
    name = doc.get("default")
    if not name:
        raise SystemExit(f"{path or REGISTRY_PATH}: no 'default' generator set")
    return name


def load_generator(name: str | None = None, path: Path | None = None) -> GeneratorSpec:
    """Resolve one generator by registry key (or the registry default if None)."""
    specs = load_registry(path)
    if name is None:
        name = default_generator_name(path)
    if name not in specs:
        raise SystemExit(
            f"unknown generator {name!r}; known: {', '.join(sorted(specs))}"
        )
    return specs[name]


if __name__ == "__main__":
    # `python -m vexds.evaluate.generators.registry` -> print the resolved table (a quick check).
    specs = load_registry()
    default = default_generator_name()
    print(f"registry: {REGISTRY_PATH}   default={default}")
    for name, s in specs.items():
        star = " *" if name == default else "  "
        flags = []
        if not s.enabled:
            flags.append("disabled")
        if s.frozen:
            flags.append("frozen")
        print(f"{star} {name:10s} tool={s.tool:4s} "
              f"model={s.generator_model:18s} ver={s.generator_version!r} "
              f"metrics={s.metrics_path(Path('<ds>'), 'rq2').name}"
              f"{'  [' + ','.join(flags) + ']' if flags else ''}")
