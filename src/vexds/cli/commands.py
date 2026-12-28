"""Module-backed `vexds` subcommands.

Each command hands its arguments, untouched, to the argparse `main(argv)` of
the module that implements it, so `vexds <cmd> --help` shows that module's own
options. The table below is the whole command surface besides `run`, `db`,
`replay` and `export` (defined in vexds.cli).
"""

from __future__ import annotations

import importlib
import sys

import click

# group -> [(command, "module:function [fixed trailing args]", one-line help)]
COMMANDS: dict[str | None, list[tuple[str, str, str]]] = {
    None: [
        ("build", "vexds.build.run:main",
         "Build a dataset: synthesize, verify, mutate and obfuscate every seed."),
        ("synth", "vexds.build.synth_cmd:main",
         "Run one synthesis target (app or poc) for one seed."),
        ("baseline", "vexds.build.baseline:main",
         "Run the RQ1 coding-agent baseline (OpenCode) on seeds; V judges its PoCs unchanged."),
        ("reaggregate", "vexds.build.reaggregate:main",
         "Recompute a dataset's build metrics from its per-seed metrics.json."),
        ("score", "vexds.evaluate.score:main",
         "Score a VEX generator (from configs/generators.yml) over a dataset."),
        ("migrate-layout", "vexds.store.migrate:main",
         "Convert a dataset built by vexds 0.2 to the lineage-named layout."),
        ("migrate-stores", "vexds.store.migrate_stores:main",
         "Copy a dataset built before the stores into the D / D_obf / D_rej / refused layout."),
    ],
    "seed": [
        ("harvest", "vexds.harvest.cli:harvest_main",
         "Harvest draft seeds from CVE ids (current format and schema v2)."),
        ("validate", "vexds.harvest.cli:validate_main",
         "Validate seed files (current format) and v2 seed directories."),
        ("transitive", "vexds.harvest.transitive:main",
         "Write the transitive setting of v2 direct seeds (<seed_id>-transitive/, #37)."),
        ("recipe", "vexds.harvest.cli:recipe_main",
         "Write a run-verified sink_recipe for an existing seed (#54)."),
        ("advisory", "vexds.harvest.cli:advisory_main",
         "Print an existing seed's advisory text, shown to the PoC prompt."),
        ("vulnerable-functions", "vexds.harvest.vulnfuncs:main",
         "Propose a seed's vulnerable_functions and upstream_fix from the fix diff (#146)."),
        ("pool", "vexds.harvest.pool:main",
         "The CVEs to harvest: OSV PyPI CVEs with one package, a fix and a class V can observe."),
        ("sink-find", "vexds.harvest.sinkdriver:main",
         "LLM-written driver + sink-effects: find the seed's sink and witness by running it."),
        ("sink-effects", "vexds.harvest.sinkrun:main",
         "Run a driver on the affected and the fixed release; the effects only the affected one has."),
        ("entry-points", "vexds.harvest.entry:main",
         "Walk up from a seed's root cause to the public entry points of the release (chain step 4)."),
        ("db-engines", "vexds.harvest.dbengine:main",
         "The database engines a CWE-89 seed's library uses or supports (requires_dist, imports, URLs)."),
        ("chain-check", "vexds.harvest.chaincheck:main",
         "V_stat for the library: static paths entry point -> root cause -> sink; logs what it saw if none."),
        ("verify-chain", "vexds.harvest.chainstep:main",
         "Run sink-find on v2 seeds; mark the chain entry -> root cause -> sink verified where it ran."),
        ("sink-functions", "vexds.harvest.chainstep:sink_functions_main",
         "Write a sink found without a run (found.json) below the root cause into v2 seeds, as drafts."),
        ("import-cwe", "vexds.spec.cwe:import_main",
         "Rebuild resources/cwe_catalog.json from MITRE's CWE and CAPEC catalogues."),
    ],
    "relabel": [
        ("direct", "vexds.relabel.direct:main",
         "Semgrep/OpenGrep re-labeler for direct-import samples, plus kappa."),
        ("pysa", "vexds.relabel.pysa:main",
         "Pysa re-labeler for transitive samples, plus kappa."),
        ("pysa-report", "vexds.relabel.pysa_report:main",
         "Per-seed breakdown of a Pysa re-label run (reads the DB)."),
        ("validity-table", "vexds.relabel.validity_table:main",
         "Label-validity table per justification (Markdown or LaTeX)."),
    ],
    "crawl": [
        ("locks", "vexds.crawl.lockfiles:main",
         "Lockfiles holding a vulnerable library, direct or through another package (stage 2)."),
        ("callers", "vexds.crawl.callers:main",
         "Whether the package that pulls the library in calls its vulnerable function (stage 2b)."),
        ("codefirst", "vexds.crawl.codefirst:main",
         "Code where an outside input meets the vulnerable call, then the pinned version and the maintained bar."),
    ],
    "dataset": [
        ("merge", "vexds.store.merge:main",
         "Merge several built datasets into one folder (copies; ids kept, collisions refused)."),
        ("carry-provenance", "vexds.store.carry_provenance:main",
         "Copy a dataset with the generation records of its reused consumers and PoCs carried in."),
    ],
    "audit": [
        ("fixed", "vexds.verify.audit:main",
         "Fixed-release audit (#186): each seed's admitted PoC on Lib@fix, harmless input then attack."),
    ],
    "report": [
        ("rq1", "vexds.evaluate.metrics.rq1:main", "RQ1 table + FROZEN.json from a built dataset."),
        ("rq2", "vexds.evaluate.metrics.rq2:main", "RQ2 generator metrics from stored verdicts."),
        ("rq3", "vexds.evaluate.metrics.rq3:main", "RQ3 obfuscation robustness (scopes + paired flips)."),
        ("rq3-flips", "vexds.evaluate.metrics.rq3_flips:main", "RQ3 paired flips and McNemar only."),
        ("rq3-tables", "vexds.evaluate.metrics.rq3_tables:main",
         "RQ3 paper tables and figures (.tex) from `report rq3` JSON, one per build."),
        ("realism", "vexds.evaluate.metrics.realism:main", "Structural realism metrics, synthetic vs real programs."),
        ("nat-failures", "vexds.evaluate.metrics.nat_failures:main",
         "Why a nat3 generator fails: failure modes counted from its run logs and reports."),
        ("owasp-failures", "vexds.evaluate.metrics.owasp_failures:main",
         "Why OWASP's SBOM-VEX tool fails: failure causes counted from its run logs (both versions)."),
        ("paper", "vexds.evaluate.metrics.paper:main",
         "Paper tables and figures: per-CVE results, Sankeys, complexity, SYNTH failure causes."),
        ("rejections", "vexds.evaluate.metrics.rejections:main",
         "Why SYNTH attempts were rejected (per attempt, patterns) and why mutation forms were refused or skipped."),
        ("fixed-audit", "vexds.evaluate.metrics.fixed_audit:main",
         "The fixed-release audit's RQ: per seed, the fixed release, outcome and evidence, plus counts."),
        ("seed-set", "vexds.evaluate.metrics.seed_set:main",
         "Paper seed tables (.tex): the seed set by class and kind, and the list of its CVEs with api_c."),
        ("figure", "vexds.evaluate.figures.cli:main", "One Evaluation figure/table (TikZ) from report JSON named by an inputs file."),
    ],
    "nat": [
        ("plan", "vexds.evaluate.generators.nat.runner:main plan",
         "Print the docker/nat commands a run would issue (no Docker needed)."),
        ("preflight", "vexds.evaluate.generators.nat.runner:main preflight", "Check NAT prerequisites."),
        ("up", "vexds.evaluate.generators.nat.runner:main up", "Bring the NAT Docker stack up."),
        ("down", "vexds.evaluate.generators.nat.runner:main down", "Take the NAT Docker stack down."),
        ("run", "vexds.evaluate.generators.nat.runner:main run", "Run NAT on one staged input (--input)."),
        ("inputs", "vexds.evaluate.inputs:main", "Build NAT input JSONs for a dataset's samples."),
    ],
    "nat3": [
        ("images", "vexds.evaluate.generators.nat3.images:main",
         "Build one clean, label-free container image per sample (optionally export + scan)."),
        ("remap", "vexds.evaluate.generators.nat3.remap:main",
         "Re-apply the nat3 CISA mapping to stored NAT 3.0.0 verdicts (no re-run)."),
        ("recategorize", "vexds.evaluate.generators.nat3.recategorize:main",
         "Re-run only NAT 3.0.0's categorizer, with a CISA prompt, on stored reports."),
        ("run", "vexds.evaluate.generators.nat3.run:main",
         "Score datasets with a nat3 entry, one sample at a time, resumable (replaces the run scripts)."),
    ],
}

GROUP_HELP = {
    "seed": "Seed harvesting (CVE -> draft seed) and seed validation.",
    "relabel": "Independent, tool-disjoint re-labelers (label validity).",
    "crawl": "The transitive crawl: real apps that reach a vulnerable library through another package.",
    "dataset": "Operations on built dataset folders.",
    "audit": "Audit a built dataset's admitted samples, writing only a report (Docker); "
             "`fixed` is the fixed-release audit (#186).",
    "report": "Metrics and tables computed from a dataset (no LLM or analyzer calls).",
    "nat": "NVIDIA NAT generator: Docker stack and input building.",
    "nat3": "NVIDIA vulnerability-analysis (3.0.0, or a pinned commit): one clean image per "
            "sample; score with `vexds nat3 run --generator nat3-...`.",
}


def _passthrough(name: str, target: str, help_text: str, prog: str) -> click.Command:
    @click.command(
        name,
        help=help_text + f"\n\nAll options belong to {target.split(':')[0]}; run `{prog} --help`.",
        short_help=help_text,
        add_help_option=False,
        context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
    )
    @click.argument("args", nargs=-1, type=click.UNPROCESSED)
    def cmd(args: tuple[str, ...]) -> None:
        ref, *fixed = target.split()
        mod_name, func = ref.split(":")
        fn = getattr(importlib.import_module(mod_name), func)
        old = sys.argv[0]
        sys.argv[0] = prog  # argparse uses it as the usage prefix
        try:
            rc = fn(list(args) + fixed)
        finally:
            sys.argv[0] = old
        # A module's main() may return an exit status (e.g. `vexds seed validate`
        # returns 1 for invalid seeds); pass it on so scripts and CI can see it.
        if isinstance(rc, int) and rc != 0:
            raise SystemExit(rc)

    return cmd


def register(main: click.Group) -> None:
    for group, entries in COMMANDS.items():
        if group is None:
            parent, prefix = main, "vexds"
        else:
            parent = click.Group(group, help=GROUP_HELP[group])
            main.add_command(parent)
            prefix = f"vexds {group}"
        for name, target, help_text in entries:
            parent.add_command(_passthrough(name, target, help_text, f"{prefix} {name}"))
