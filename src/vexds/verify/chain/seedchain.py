"""The chain of a seed: entry point -> root cause -> sink -> effect, read from the
existing seed fields through one accessor (wiki/decisions/2026-12-21-vdyn-chain-observations.md,
"The chain of a seed"; no seed format change).

    entry point  api_c  `cve.location.fq_call` (`Head.name`), traced as the module-qualified
                        path `entry_path` builds with `cve.location.module` (only its
                        own qualname counts; the constructor only when api_c is a class)
    root cause   F_c    `cve.location.vulnerable_functions` ({file, function} in site-packages)
    sink         H_c    `cve.location.harmful_calls`: the callee texts of the call lines
                        in the sink's functions, or `entry` (entering F_c is the sink). The
                        sink may lie outside F_c (Jawed, 12-21): the tracer takes its
                        functions apart from F_c; today's format can only place them in F_c,
                        so `seed_chain` gives the root-cause functions
    effect       eps_c  `verification.v_dyn.witness`

A seed with no `vulnerable_functions` or no `harmful_calls` has an incomplete chain and
is refused before any run, with the cause `chain_incomplete` (`chain_problem`).
"""

from __future__ import annotations

from dataclasses import dataclass

from vexds.spec.models import HARMFUL_ENTRY, Seed

#: The rejection cause of a seed whose chain cannot be checked.
CHAIN_INCOMPLETE = "chain_incomplete"
#: The sink spec meaning "entering a root-cause function is the sink".
SINK_ENTRY = HARMFUL_ENTRY
#: The tracer's caps (handoff interface): calls recorded per chain function, and the
#: characters kept of each argument's or result's repr.
CALLS_PER_FUNCTION = 50
REPR_CHARS = 300


@dataclass(frozen=True)
class ChainFunction:
    """A def in the installed library: its file inside site-packages and its qualname."""
    file: str
    function: str


@dataclass(frozen=True)
class Chain:
    """A seed's chain. `sink` is `SINK_ENTRY` or the callee texts of `harmful_calls`, looked
    for in `sink_functions` (None: the root-cause functions, all today's seed format can say;
    the sink may lie outside F_c, decision page 12-21 (later)). `entry` is api_c as the
    tracer resolves it, module-qualified (`entry_path`); `fq_call` is the seed's `Head.name`."""
    entry: str                                  # api_c, module-qualified (`pyarrow.parquet.read_table`)
    lib_top: str                                # Lib's top module (`yaml`)
    root_cause: tuple[ChainFunction, ...]       # F_c
    sink: str | tuple[str, ...]                 # H_c
    witness: str                                # eps_c: filesystem | ssrf_canary | file_read | file_delete
    fq_call: str = ""                           # the seed's `Head.name` (`parquet.read_table`)
    sink_functions: tuple[ChainFunction, ...] | None = None   # where H_c's calls are
    lib_dist: str = ""                          # Lib's distribution (`pyyaml`), its RECORD names Lib's files

    @property
    def sink_is_entry(self) -> bool:
        return self.sink == SINK_ENTRY


class ChainIncomplete(ValueError):
    """The seed's chain cannot be checked (`chain_problem`); `cause` is `chain_incomplete`."""
    cause = CHAIN_INCOMPLETE


def chain_problem(seed: Seed) -> str | None:
    """Why the seed's chain is incomplete (None when it is complete): no root cause, or
    no sink named. The seed is then refused before any run (`CHAIN_INCOMPLETE`)."""
    loc = seed.cve.location
    if not loc.vulnerable_functions:
        return (f"seed {seed.seed_id!r}: cve.location.vulnerable_functions is empty: the chain has "
                "no root cause F_c (when api_c is itself the root cause, list its def)")
    if loc.harmful_calls is None:
        return (f"seed {seed.seed_id!r}: cve.location.harmful_calls is not set: the chain has no "
                f"sink H_c (name the calls inside F_c, or {SINK_ENTRY!r})")
    return None


def entry_path(module: str | None, fq_call: str) -> str:
    """api_c as a module-qualified dotted path the tracer can resolve from Lib's source:
    the seed's `fq_call` is `Head.name`, Head a class (`FPDF.image`, `Prompt.text`) or the
    module a consumer imports it from (`yaml.load`, `parquet.read_table`), and
    `cve.location.module` the module that defines or exports it (`fpdf`, `pyarrow.parquet`).
    When Head is that module's last component, it is replaced by the module
    (`pyarrow.parquet` + `parquet.read_table` -> `pyarrow.parquet.read_table`, `yaml` +
    `yaml.load` -> `yaml.load`); otherwise the module is put in front (`fpdf` +
    `FPDF.image` -> `fpdf.FPDF.image`)."""
    if not module:
        return fq_call
    head, _, rest = fq_call.partition(".")
    if module == head or module.endswith("." + head):
        return f"{module}.{rest}" if rest else module
    return f"{module}.{fq_call}"


def lib_dist(seed) -> str:
    """The seed library's distribution name (`pkg:pypi/<name>`), "" for another purl."""
    purl = getattr(getattr(seed, "library", None), "purl", "") or ""
    return purl[len("pkg:pypi/"):] if purl.startswith("pkg:pypi/") else ""


def seed_chain(seed: Seed) -> Chain:
    """The one accessor of a seed's chain. Raises `ChainIncomplete` when `chain_problem`."""
    problem = chain_problem(seed)
    if problem:
        raise ChainIncomplete(problem)
    loc = seed.cve.location
    hc = loc.harmful_calls
    return Chain(entry=entry_path(loc.module, loc.fq_call), fq_call=loc.fq_call,
                 lib_top=loc.module.split(".")[0],
                 root_cause=tuple(ChainFunction(f.file, f.function) for f in loc.vulnerable_functions),
                 sink=SINK_ENTRY if hc == SINK_ENTRY else tuple(hc),
                 witness=seed.verification.v_dyn.witness, lib_dist=lib_dist(seed))


def tracer_config(chain: Chain, *, calls_per_function: int = CALLS_PER_FUNCTION,
                  repr_chars: int = REPR_CHARS) -> dict:
    """The tracer's config (handoff 2026-12-21-vdyn-chain, "Tracer config") without the
    paths the integration fills: `out` and `site_files`.

    `entry.class_ctor` is True: the constructor counts as a call of api_c when api_c
    resolves to a class, and only then (#188); a function has no constructor, so the
    tracer decides from the def it resolves with `ast`. The constructor of `Head` (for a
    method api_c) never counts."""
    def funcs(fs):
        return [{"file": f.file, "function": f.function} for f in fs]
    sink_in = chain.root_cause if chain.sink_functions is None else chain.sink_functions
    return {"lib_top": chain.lib_top, "lib_dist": chain.lib_dist,
            "entry": {"fq_call": chain.entry, "class_ctor": True},
            "root_cause": funcs(chain.root_cause),
            "sink": SINK_ENTRY if chain.sink_is_entry else {"functions": funcs(sink_in),
                                                           "calls": list(chain.sink)},
            "caps": {"calls_per_function": calls_per_function, "repr_chars": repr_chars}}
