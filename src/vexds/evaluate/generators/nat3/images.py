#!/usr/bin/env python3
r"""One clean container image per sample, for the vulnerability-analysis 3.0.0 VEX tool.

NAT 3.0.0 analyses a container's filesystem (installed packages, the app, its entry
point), so each sample becomes the image a deployer would ship: the environment V_dyn
verified the sample in (store/progstore.assemble_context), minus everything that
belongs to the benchmark:

  - base python:<pyver>-slim (the harness base's own parent), pyver from the sample;
  - the frozen closure (shared/requirements.lock) installed --no-deps --no-cache-dir;
  - transitive: the seed's system deps, its library_pin, then shared/deps/<M>/;
  - component_not_present: L uninstalled, as `uninstall_from_image`;
  - vulnerable_code_not_present: library/ written over site-packages by progstore's
    own sha256-checked installer;
  - the sample's code/ and its dependency manifests at /srv/app.

Nothing that names or hints at the label reaches the image or its name: no
sample.json, seed.json, metrics.json, library.json, harness, PoC, pip cache, Docker
label or git history, and every image is `vexds-target/app:<opaque>`, the opaque tag
a hash of (dataset, sample id). `scan_rootfs` checks a built image for all of that.

    vexds nat3 images --dataset datasets/<name> [--sample-id ...] [--seed ...] [--include-held-out]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from vexds.evaluate import inputs as biv
from vexds.evaluate.generators.nat import layout
from vexds.sandbox.docker import deps_names, docker_build, effective_pyver
from vexds.spec.models import load_stored_seed
from vexds.store import db as dbmod
from vexds.store import progstore

log = logging.getLogger("nat3.images")

TARGET_REPO = "vexds-target/app"
APP_DIR = "/srv/app"
#: Inside a rootfs (no leading slash), for scans.
APP_REL = APP_DIR.lstrip("/")

#: Files that must never be in an image: the benchmark's records and scaffolding.
FORBIDDEN_FILES = layout.SCAFFOLDING_DENYLIST | {
    "metrics.json", progstore.LIBRARY_FILE, "rq1_metrics.json", "vexds.db", "FROZEN.json"}
#: Directories that must never be in an image: build contexts, VCS, caches.
FORBIDDEN_DIRS = {".git", "_vcnp_lib", progstore.DEPS_CONTEXT_DIR,
                  progstore.REPLAY_LOCK_CONTEXT_DIR, "root/.cache/pip"}
#: Words that name how a sample was made or what its label is.
FORM_TOKENS = ("mut-", ".obf-", "obf-", "cnp_", "vcnp", "vcniep", "vccnbca", "vcca",
               "component_not_present", "vulnerable_code_", "not_affected",
               "inline_mitigations", "dummy_function", "dead_guard", "uninstall_from_image")


def opaque_id(dataset: Path, sample_id: str) -> str:
    """The neutral per-sample tag: a hash NAT cannot map back to a sample or a form."""
    key = f"{Path(dataset).resolve().name}\x00{sample_id}"
    return "t" + hashlib.sha256(key.encode()).hexdigest()[:12]


def image_tag(dataset: Path, sample_id: str) -> str:
    return f"{TARGET_REPO}:{opaque_id(dataset, sample_id)}"


def _sample_pyver(program_dir: Path, seed) -> str:
    """The interpreter the sample was verified with: its sample.json runtime
    (`cpython-3.11`), else the seed's python_version, as the harness base chose it."""
    sample = Path(program_dir) / progstore.SAMPLE_FILE
    if sample.is_file():
        runtime = (json.loads(sample.read_text()).get("program", {})
                   .get("config", {}).get("runtime", ""))
        m = re.fullmatch(r"cpython-(\d+\.\d+)", runtime or "")
        if m:
            return m.group(1)
    return effective_pyver(seed.library.python_version)


def build_context(program_dir: Path, justification: str | None, dest: Path) -> Path:
    """Write the sample's clean build context into `dest` (Dockerfile, app/, deps)."""
    program_dir = Path(program_dir)
    progstore.refuse_pre_rework_program(program_dir)
    seed = load_stored_seed(progstore.seed_file_for(program_dir).read_text())
    shared = progstore.seed_dir_of(program_dir) / progstore.SHARED_DIR
    dest = Path(dest)
    if dest.exists():
        shutil.rmtree(dest)
    app = dest / "app"
    app.mkdir(parents=True)
    # The app's manifests as V_dyn's /app had them (pyproject.toml, uv.lock, ...),
    # never the exploit scripts.
    if shared.is_dir():
        for entry in sorted(shared.iterdir()):
            if (entry.is_file() and entry.name != progstore.LOCK_FILE
                    and entry.name not in FORBIDDEN_FILES):
                shutil.copy2(entry, app / entry.name)
    shutil.copytree(progstore.code_dir(program_dir), app, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__", *FORBIDDEN_FILES))
    name, content = progstore.program_requirements(program_dir, seed)
    (app / name).write_text(content)

    lock = shared / progstore.LOCK_FILE
    if seed.app is not None:
        for override in (progstore.code_dir(program_dir) / progstore.LOCK_FILE, lock):
            if override.is_file():
                lock = override
                break
    lines = [f"FROM python:{_sample_pyver(program_dir, seed)}-slim"]
    if seed.app is not None and seed.app.system_deps:
        pkgs = " ".join(shlex.quote(d) for d in seed.app.system_deps)
        lines.append("RUN apt-get update && apt-get install -y --no-install-recommends "
                     f"{pkgs} && rm -rf /var/lib/apt/lists/*")
    if lock.is_file():
        shutil.copy2(lock, dest / "closure.lock")
        lines += ["COPY closure.lock /tmp/closure.lock",
                  "RUN PIP_NO_CACHE_DIR=1 pip install --disable-pip-version-check --no-cache-dir --no-deps "
                  "-r /tmp/closure.lock && rm /tmp/closure.lock"]
    else:  # a sample built before the frozen lock: its manifest, resolved as then
        lines += [f"COPY app/{name} /tmp/{name}",
                  "RUN PIP_NO_CACHE_DIR=1 pip install --disable-pip-version-check --no-cache-dir "
                  f"-r /tmp/{name} && rm /tmp/{name}"]
    if seed.app is not None and seed.app.library_pin:
        lines.append("RUN PIP_NO_CACHE_DIR=1 pip install --disable-pip-version-check --no-cache-dir "
                     f"{shlex.quote(seed.app.library_pin)}")
    packages = deps_names(shared / progstore.DEPS_DIR) if seed.app is not None else ()
    if packages:
        shutil.copytree(shared / progstore.DEPS_DIR, dest / "deps",
                        ignore=shutil.ignore_patterns("__pycache__"))
        # As sandbox.docker.deps_install, without its build cache.
        lines += ["COPY deps/ /tmp/deps/",
                  "RUN PIP_NO_CACHE_DIR=1 pip install --disable-pip-version-check --no-cache-dir --no-deps "
                  "/tmp/deps/*/ && rm -rf /tmp/deps"]
    if justification == "component_not_present":
        lines.append("RUN pip uninstall -y "
                     f"{shlex.quote(progstore._purl_pkg_name(seed.library.purl))}")
    library = progstore.read_library(program_dir)
    if library:
        files, vcnp, _site = library
        originals = (vcnp or {}).get("originals") or {}
        lib = dest / "lib"
        lib.mkdir()
        order = sorted(files.items())
        for i, (_rel, text) in enumerate(order):
            (lib / f"{i}.py").write_text(text, encoding="utf-8")
        (lib / "files.json").write_text(json.dumps(
            [[rel, progstore._sha256(text), originals.get(rel)] for rel, text in order]))
        (lib / "install.py").write_text(progstore._VCNP_INSTALL)
        lines += ["COPY lib /tmp/lib", "RUN python /tmp/lib/install.py && rm -rf /tmp/lib"]
    entry = progstore._entry_point_filename(None)
    sample = program_dir / progstore.SAMPLE_FILE
    if sample.is_file():
        entry = json.loads(sample.read_text()).get("program", {}).get("entry_point") or entry
    lines += [f"COPY app/ {APP_DIR}/",
              f"WORKDIR {APP_DIR}",
              f'CMD ["python", "{APP_DIR}/{entry}"]']
    (dest / "Dockerfile").write_text("\n".join(lines) + "\n")
    return dest


@dataclass
class BuiltImage:
    tag: str
    digest: str
    opaque: str


#: The lineage of every CNP mutant and of its twins (mut-cnp_uninstall_from_image.obf-<id>).
CNP_LINEAGE = "mut-cnp_uninstall_from_image"


def built_justification(sample: dict) -> str | None:
    """The justification the image is built for. A CNP mutant whose label is
    under_investigation has no justification, yet its image must still lack the
    library, as the one V_dyn checked; so CNP is read from the lineage too."""
    if Path(sample.get("repo_path", "")).name.split(".")[0] == CNP_LINEAGE:
        return "component_not_present"
    return sample.get("justification")


def build_image(dataset: Path, sample: dict, *, context_root: Path | None = None) -> BuiltImage:
    """Build (or rebuild) the sample's clean image; returns its tag and digest."""
    dataset = Path(dataset)
    sid = sample["sample_id"]
    pdir = (dataset / sample["repo_path"]).resolve()
    tag = image_tag(dataset, sid)
    with tempfile.TemporaryDirectory(dir=context_root) as tmp:
        ctx = build_context(pdir, built_justification(sample), Path(tmp) / "ctx")
        cp = docker_build(["-q", "-t", tag, str(ctx)],
                          capture_output=True, text=True)
    if cp.returncode != 0:
        raise RuntimeError(f"image build failed for {sid}:\n{cp.stderr[-2000:]}")
    digest = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", tag],
                            capture_output=True, text=True, check=True).stdout.strip()
    return BuiltImage(tag=tag, digest=digest, opaque=tag.rsplit(":", 1)[1])


def export_rootfs(tag: str, dest: Path) -> tuple[Path, Path]:
    """Flatten the image into dest/rootfs and write its runtime config (OCI shape:
    {"architecture", "os", "config": {Env, Cmd, WorkingDir, ...}}, labels dropped)."""
    dest = Path(dest)
    rootfs = dest / "rootfs"
    if rootfs.exists():
        shutil.rmtree(rootfs)
    rootfs.mkdir(parents=True)
    cid = subprocess.run(["docker", "create", tag], capture_output=True, text=True,
                         check=True).stdout.strip()
    try:
        exp = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        subprocess.run(["tar", "-x", "-C", str(rootfs), "--no-same-owner",
                        "--exclude=dev/*"], stdin=exp.stdout, capture_output=True)
        exp.wait()
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    info = json.loads(subprocess.run(["docker", "image", "inspect", tag], capture_output=True,
                                     text=True, check=True).stdout)[0]
    keep = ("User", "ExposedPorts", "Env", "Cmd", "Entrypoint", "WorkingDir", "StopSignal")
    config = {k: info["Config"][k] for k in keep if info["Config"].get(k) is not None}
    cfg_path = dest / "config.json"
    cfg_path.write_text(json.dumps({"architecture": info["Architecture"], "os": info["Os"],
                                    "config": config}, indent=1))
    if not (rootfs / APP_REL).is_dir():
        raise RuntimeError(f"export of {tag} has no {APP_DIR}")
    return rootfs, cfg_path


def leak_tokens(sample: dict, seed_id: str | None) -> list[str]:
    """Words that must not appear in the app's paths or texts, the config or the tag."""
    lineage = Path(sample.get("repo_path", "")).name
    words = [sample["sample_id"], *FORM_TOKENS]
    if seed_id:
        words.append(seed_id)
    # "synth" (the unmutated parent, also the first part of its twins' lineage,
    # synth.obf-<id>) is a common word in real apps' code and names no form.
    words += [w for w in re.split(r"[.]", lineage) if w and w != "synth"]
    return sorted(set(words))


def scan_rootfs(rootfs: Path, config: Path | None, tag: str, tokens: list[str]) -> list[str]:
    """Every leak found: a forbidden file or dir anywhere in the image, or a forbidden
    word in the app's paths and file texts, the image config or the tag."""
    rootfs = Path(rootfs)
    problems = []
    for p in rootfs.rglob("*"):
        rel = p.relative_to(rootfs).as_posix()
        if p.is_symlink():
            continue
        if p.name in FORBIDDEN_FILES and p.is_file() and (
                rel.startswith(APP_REL + "/") or not rel.startswith(("usr/", "lib/"))):
            problems.append(f"forbidden file: /{rel}")
        if p.is_dir() and any(rel == d or rel.endswith("/" + d) for d in FORBIDDEN_DIRS):
            problems.append(f"forbidden dir: /{rel}")
    lowered = [t.lower() for t in tokens]
    app = rootfs / APP_REL
    for p in [app, *app.rglob("*")] if app.is_dir() else []:
        rel = p.relative_to(rootfs).as_posix().lower()
        for t in lowered:
            if t in rel:
                problems.append(f"forbidden word {t!r} in path /{rel}")
        if p.is_file() and p.stat().st_size < 2_000_000:
            text = p.read_text(errors="replace").lower()
            for t in lowered:
                if t in text:
                    problems.append(f"forbidden word {t!r} in /{rel}")
    texts = {"image tag": tag.lower()}
    if config is not None and Path(config).is_file():
        texts["image config"] = Path(config).read_text().lower()
    for where, text in texts.items():
        for t in lowered:
            if t in text:
                problems.append(f"forbidden word {t!r} in the {where}")
    return sorted(set(problems))


def seed_id_of(conn, sample_id: str) -> str | None:
    row = conn.execute(
        "SELECT ru.seed_id FROM samples s JOIN programs p ON s.program_id = p.program_id "
        "JOIN runs ru ON p.run_id = ru.run_id WHERE s.sample_id = ?", (sample_id,)).fetchone()
    return row[0] if row else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--sample-id", action="append", help="only these samples (repeatable)")
    ap.add_argument("--seed", action="append", help="only these seeds (repeatable)")
    ap.add_argument("--include-held-out", action="store_true")
    ap.add_argument("--export", type=Path,
                    help="also export each rootfs + config under this dir and scan it")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)-5s %(name)s :: %(message)s")

    conn = dbmod.connect(args.dataset / "vexds.db")
    samples = biv.selected_samples(conn, args.include_held_out, None)
    if args.sample_id:
        samples = [s for s in samples if s["sample_id"] in set(args.sample_id)]
    if args.seed:
        samples = [s for s in samples if seed_id_of(conn, s["sample_id"]) in set(args.seed)]
    if not samples:
        raise SystemExit("no samples selected")
    bad = 0
    for s in samples:
        img = build_image(args.dataset, s)
        line = f"{s['sample_id']} -> {img.tag}  {img.digest[:19]}"
        if args.export:
            rootfs, cfg = export_rootfs(img.tag, args.export / img.opaque)
            problems = scan_rootfs(rootfs, cfg, img.tag,
                                   leak_tokens(s, seed_id_of(conn, s["sample_id"])))
            line += "  scan: " + ("clean" if not problems else f"{len(problems)} LEAKS")
            for p in problems:
                log.error("%s: %s", s["sample_id"], p)
            bad += bool(problems)
        print(line)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
