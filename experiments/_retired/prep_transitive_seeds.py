"""Prepare transitive (app:-mode) seeds for run10 RQ1/2/3 from the faithful
P->M->L fixtures produced by transitive_synth_faithful7.py.

For each of the 10 passed seeds it:
  1. locates the seed's FAITHFUL fixture (app.py = P + the local wrapper package M),
  2. copies it to apps/transitive/<seed>/  (a stable repo-relative AppSpec.source),
  3. extracts reach_via  = the wrapper symbol app.py calls (P -> M.wrapper),
  4. writes a fully-pinned requirements.lock (pip freeze of the generation venv),
  5. emits seeds/<seed>_transitive.yaml with an app: block + reach_via + transitive:true,
     reusing the direct seed's cve/verification/mutations blocks.

run_rq1.py (app: mode) then stages this closure in Docker and runs the mutate/
obfuscate/verify pipeline over P -- the RQ1 metrics on the TRANSITIVE fixtures.
"""

from __future__ import annotations

import ast
import json
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "pipeline"))

# the 10 seeds that passed + which dataset holds their faithful fixture + venv name
F7 = REPO / "datasets" / "transitive_synth_f7"
ORIG = REPO / "datasets" / "transitive_synth"
SEEDS = {
    # seed_slug: (direct_seed_yaml, fixture_root, venv_dirname)
    "ai-prompter-cve-2026-10478":       ("ai_prompter_cve_2026_10478",       F7, "ai-prompter@0.3.2"),
    "banks-cve-2026-44209":             ("banks_cve_2026_44209",             F7, "banks@2.4.1"),
    "giskard-agents-cve-2026-34172":    ("giskard_agents_cve_2026_34172",    F7, "giskard-agents@0.3.3"),
    "monai-cve-2025-58757":             ("monai_cve_2025_58757",             F7, "monai@1.4.0"),
    "ply-cve-2025-56005":               ("ply_cve_2025_56005",               F7, "ply@3.11"),
    "pyyaml-cve-2020-14343":            ("pyyaml_cve_2020_14343",            F7, "pyyaml@5.3.1"),
    "snorkel-cve-2026-31223":           ("snorkel_cve_2026_31223",           F7, "snorkel@0.10.0"),
    "terminal-controller-cve-2025-61492":("terminal_controller_cve_2025_61492", F7, "terminal-controller@0.1.7"),
    "utcp-cli-cve-2026-45369":          ("utcp_cli_cve_2026_45369",          F7, "utcp-cli@1.1.1"),
    "pyjwt-cve-2026-48522":             ("pyjwt_cve_2026_48522",             ORIG, "pyjwt@2.12.1"),
}


def _faithful_attempt(fixture_root: Path, seed_name: str) -> int | None:
    res = fixture_root / "results.json"
    if not res.exists():
        return None
    recs = [r for r in json.loads(res.read_text()) if r["seed"] == seed_name]
    for r in recs:
        if r.get("faithful"):
            return r.get("attempt", 0)
    return None


def _wrapper_pkgs(fixture: Path) -> set[str]:
    """Local first-party package dirs (the wrapper M) = subdirs with __init__.py."""
    return {p.name for p in fixture.iterdir()
            if p.is_dir() and (p / "__init__.py").exists()}


def _extract_reach_via(fixture: Path, wrappers: set[str]) -> list[str]:
    """The wrapper symbol app.py calls (P -> M.wrapper). Find names imported from a
    wrapper package and used as a call in app.py; return their dotted last-2 form."""
    app = (fixture / "app.py").read_text()
    tree = ast.parse(app)
    imported = {}  # local name -> dotted path
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module and n.module.split(".")[0] in wrappers:
            for a in n.names:
                imported[a.asname or a.name] = f"{n.module}.{a.name}"
        elif isinstance(n, ast.Import):
            for a in n.names:
                if a.name.split(".")[0] in wrappers:
                    imported[a.asname or a.name] = a.name
    called = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            f = n.func
            name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else None)
            if name and name in imported:
                dotted = imported[name]
                called.append(".".join(dotted.split(".")[-2:]))
            elif isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in wrappers:
                called.append(f"{f.value.id}.{f.attr}")
    # dedupe, keep order
    seen = []
    for c in called:
        if c not in seen:
            seen.append(c)
    return seen[:3]


def _resolve_str(node, assigns):
    """Best-effort resolve an AST node to a string: literal, Name->assignment,
    string '+' concatenation, implicit adjacency, f-string constants."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in assigns:
        return _resolve_str(assigns[node.id], assigns)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l = _resolve_str(node.left, assigns)
        r = _resolve_str(node.right, assigns)
        if l is not None and r is not None:
            return l + r
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values
                       if isinstance(v, ast.Constant) and isinstance(v.value, str))
    return None


def _extract_poc(fixture: Path) -> dict:
    """Extract the fixture's REAL exploit request from poc.py (AST) so V_dyn — which
    fires the seed's poc spec (body sent to method+path), not poc.py — reproduces the
    actual endpoint/body/content-type/side-effect. Handles json={...} vs data=<str>,
    concatenated payloads, and picks the request that carries the sentinel."""
    import re
    src = (fixture / "poc.py").read_text() if (fixture / "poc.py").exists() else ""
    info = {}
    # side-effect sentinel (no trailing punctuation): /tmp/vexds..._f7_N or _pwned
    sm = re.search(r"(/tmp/vexds[\w/_-]*?_f7_\d+)", src) or re.search(r"(/tmp/vexds_pwned)", src)
    sentinel = sm.group(1) if sm else None
    if sentinel:
        info["side_effect_path"] = sentinel
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return info
    assigns = {t.id: n.value for n in ast.walk(tree) if isinstance(n, ast.Assign)
               for t in n.targets if isinstance(t, ast.Name)}
    # collect requests.<method>(url, ...) calls; prefer the one whose body has the sentinel
    candidates = []
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr in ("post", "put", "get")):
            continue
        url = _resolve_str(n.args[0], assigns) if n.args else None
        if not url or "/health" in url or "/readyz" in url:
            continue
        kw = {k.arg: k.value for k in n.keywords}
        body, ctype = None, "text/plain"
        if "json" in kw and isinstance(kw["json"], ast.Dict):
            d = {}
            for k, v in zip(kw["json"].keys, kw["json"].values):
                key = _resolve_str(k, assigns)
                val = _resolve_str(v, assigns)
                if key is not None:
                    d[key] = val if val is not None else ""
            body, ctype = json.dumps(d), "application/json"
        elif "data" in kw:
            body = _resolve_str(kw["data"], assigns)
        has_sent = bool(sentinel and body and sentinel in body)
        candidates.append((has_sent, n.func.attr.upper(), url, body, ctype))
    # prefer a request whose body carries the sentinel (the exploit), else the first
    candidates.sort(key=lambda c: not c[0])
    if candidates:
        _, method, url, body, ctype = candidates[0]
        pm = re.search(r"https?://[^/]+(/[^'\"\s]*)", url)
        info["method"] = method
        info["path"] = pm.group(1) if pm else "/"
        if body is not None:
            info["payload"] = body
            info["content_type"] = ctype
    # the fixture hardcodes its own listen port; poc.py builds URLs from a literal
    # 127.0.0.1:PORT, OR from a `PORT = 7199` / `SERVER = "...:8070"` constant. Try
    # all forms.
    port = (re.search(r"127\.0\.0\.1:(\d{2,5})", src)
            or re.search(r"localhost:(\d{2,5})", src)
            or re.search(r"\bPORT\s*=\s*(\d{2,5})", src)
            or re.search(r"\bSERVER\s*=\s*['\"]https?://[^:]+:(\d{2,5})", src))
    if port:
        info["port"] = int(port.group(1))
    return info


def _lockfile(venv_dirname: str) -> str:
    venv = REPO / ".venvs" / f"pkg_pypi_{venv_dirname}+py3.11"
    pip = venv / "bin" / "pip"
    if not pip.exists():
        return ""
    out = subprocess.run([str(pip), "freeze"], capture_output=True, text=True, timeout=120)
    # drop editable/local + coverage tooling; keep pinned deps
    lines = [l for l in out.stdout.splitlines()
             if "==" in l and not l.startswith(("-e ", "coverage", "pip==", "setuptools==", "wheel=="))]
    return "\n".join(sorted(lines)) + "\n"


def prep_seed(slug: str) -> dict:
    direct_yaml, root, venv = SEEDS[slug]
    seed_name = slug.rsplit("-cve-", 1)[0]  # e.g. ai-prompter
    att = _faithful_attempt(root, seed_name)
    if att is None:
        return {"slug": slug, "ok": False, "why": "no faithful attempt"}
    fixture = root / seed_name / f"attempt_{att}" / "fixture"
    if not fixture.exists():
        return {"slug": slug, "ok": False, "why": f"no fixture {fixture}"}
    wrappers = _wrapper_pkgs(fixture)
    reach_via = _extract_reach_via(fixture, wrappers)

    # 1) stage the closure under apps/transitive/<slug>/
    dest = REPO / "apps" / "transitive" / slug
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for item in fixture.iterdir():
        if item.name == "poc.py":
            shutil.copy2(item, dest / "poc.py")
        elif item.is_dir():
            shutil.copytree(item, dest / item.name)
        else:
            shutil.copy2(item, dest / item.name)
    (dest / "requirements.lock").write_text(_lockfile(venv))

    # 2) build the transitive seed yaml from the direct seed + app: block
    direct = yaml.safe_load((REPO / "seeds" / f"{direct_yaml}.yaml").read_text())
    lib = direct["library"]
    # the P->M->L fixtures were all generated for Python 3.11 (Flask 2.2.5 etc.);
    # pin the closure interpreter so the docker image doesn't default to 3.12+
    # (where pkgutil.get_loader is gone and Flask 2.2.5 crashes at import).
    lib["python_version"] = "3.11"
    direct["seed_id"] = slug + "-transitive"
    direct["app"] = {
        "source": f"apps/transitive/{slug}/",
        "entrypoint": "python app.py",
        "lockfile": f"apps/transitive/{slug}/requirements.lock",
        "library_pin": f"{lib['purl'].split('/')[-1]}=={lib['version']}",
        "system_deps": [],
    }
    loc = direct.get("location") or direct.get("cve", {}).get("location", {})
    loc["reach_via"] = reach_via
    loc["transitive"] = True
    # For "indirect-in-library" seeds the seed's c.loc is a RAW dependency sink
    # (asyncio.create_subprocess_exec, urllib...urlopen) reached THROUGH the
    # library; the boundary V_stat must target the library's ENTRY API instead, so
    # app -> L is provable (same reason pyjwt's fq_call is PyJWKClient, not urlopen).
    BOUNDARY_ENTRY = {
        "utcp-cli-cve-2026-45369": ("utcp_cli", "call_tool"),
    }
    if slug in BOUNDARY_ENTRY:
        loc["module"], loc["fq_call"] = BOUNDARY_ENTRY[slug]
        loc["symbol"] = BOUNDARY_ENTRY[slug][1]
    if "location" in direct:
        direct["location"] = loc
    else:
        direct["cve"]["location"] = loc

    # transitive V_stat MUST use the CodeQL closure engine (Bandit/Semgrep over
    # app.py can't see the sink, which lives in M/L). verify stages app.py + the
    # local wrapper M + L and runs VstatTaint.ql over the closure. bandit_rule is
    # a required field kept for provenance (not consulted when engine=codeql).
    prev_stat = (direct.get("verification") or {}).get("v_stat") or {}
    direct.setdefault("verification", {})["v_stat"] = {
        "engine": "codeql",
        "bandit_rule": prev_stat.get("bandit_rule", "B000"),
    }

    # 3) rewrite the poc spec + side-effect to match the FIXTURE's real exploit
    poc = _extract_poc(fixture)
    if poc.get("path"):
        direct.setdefault("synth", {}).setdefault("poc", {})
        direct["synth"]["poc"]["method"] = poc.get("method", "POST")
        direct["synth"]["poc"]["path"] = poc["path"]
        direct["synth"]["poc"]["content_type"] = poc.get("content_type", "text/plain")
    if poc.get("port"):
        direct.setdefault("synth", {})["expected_port"] = poc["port"]
    if poc.get("payload"):
        direct.setdefault("cve", {}).setdefault("exploit", {})["canonical_payload"] = poc["payload"] + "\n"
    if poc.get("side_effect_path"):
        direct.setdefault("verification", {}).setdefault("v_dyn", {})["side_effect_path"] = poc["side_effect_path"]
    result_poc = poc
    out_yaml = REPO / "seeds" / f"{slug.replace('-', '_')}_transitive.yaml"
    out_yaml.write_text("# AUTO-GENERATED transitive seed (prep_transitive_seeds.py) — "
                        "app:-mode closure over the faithful P->M->L fixture.\n"
                        + yaml.safe_dump(direct, sort_keys=False))
    return {"slug": slug, "ok": True, "reach_via": reach_via,
            "wrappers": sorted(wrappers), "attempt": att, "seed_yaml": str(out_yaml.name),
            "poc": result_poc}


def main() -> int:
    which = sys.argv[1:] or list(SEEDS)
    results = [prep_seed(s) for s in which]
    print(json.dumps(results, indent=2))
    ok = sum(1 for r in results if r["ok"])
    print(f"\nprepped {ok}/{len(results)} transitive seeds -> seeds/*_transitive.yaml + apps/transitive/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
