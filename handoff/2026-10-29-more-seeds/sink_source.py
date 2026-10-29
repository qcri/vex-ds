"""EXPERIMENT (2026-10-29): the installed library's source around each seed's sink, for the PoC prompt.

usage (from a worktree, PYTHONPATH=src): python3 sink_source.py <out dir> <seed dir> [<seed dir> ...]
Writes <out dir>/<CVE>.txt: the sink's source, the reach function's and the library functions the
sink calls, read by the same probe `vexds seed recipe` uses (harvest/recipe.py, `recipe_source`).
"""
import sys
from pathlib import Path

import yaml

from vexds.harvest import recipe as RC
from vexds.harvest import resolve as R

out = Path(sys.argv[1]).expanduser()
out.mkdir(parents=True, exist_ok=True)
for d in map(Path, sys.argv[2:]):
    seed = yaml.safe_load((d / "seed.yaml").read_text())
    ver = yaml.safe_load((d / "verification.yaml").read_text())
    lib, sink = seed["library"], seed["sink"]
    fq = f"{sink['module']}.{sink['fq_call']}" if not sink["fq_call"].startswith(sink["module"] + ".") \
        else sink["fq_call"]
    R.EXTRA_REQS = tuple(lib.get("extra_reqs") or [])
    info = R.resolve(lib["purl"], str(lib["affected_version"]), fq)
    if not info.get("found"):
        print(f"{d.name}: {fq} not resolved", flush=True)
        continue
    module = info.get("defining_module") or info.get("module")
    qual = info.get("qualname") or fq.split(".")[-1]
    reach = (ver.get("v_dyn") or {}).get("library_reach_function") or ""
    src = R._probe(lib["purl"], str(lib["affected_version"]), "recipe_source", RC._SOURCE, module, qual,
                   str(RC.SOURCE_CHARS), str(RC.INIT_CHARS), str(RC.CALLEE_CHARS), reach)
    parts = [f"# {module}.{qual}\n{src.get('source') or ''}"]
    if src.get("owner_init_source"):
        parts.append(f"# {src['owner_class']}.__init__\n{src['owner_init_source']}")
    if src.get("reach_source") and src["reach_source"] != src.get("source"):
        parts.append(f"# {src['reach_name']}\n{src['reach_source']}")
    parts += [f"# {k}\n{v}" for k, v in (src.get("callees") or {}).items()]
    text = "\n\n".join(p for p in parts if p.strip())
    (out / f"{seed['advisory']['id']}.txt").write_text(text)
    print(f"{d.name}: {len(text)} chars ({', '.join(['sink'] + list((src.get('callees') or {}).keys()))})",
          flush=True)
