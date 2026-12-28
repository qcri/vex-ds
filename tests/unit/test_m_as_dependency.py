"""SYNTH's wrapper M as a real dependency (handoff/2026-11-05-transitive-m-as-dependency):
the builder packages M, the image installs it into site-packages, every M gets its own
image, and a CNP image accepts only M's need of the uninstalled L."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from vexds.paths import REPO_ROOT
from vexds.spec.models import Seed, load_seed

SEED = REPO_ROOT / "tests/fixtures/seeds/pyyaml_cve_2020_14343_transitive.yaml"   # a transitive seed with `app:`
APP = "from config_ingest import parse_config\n\ndef handle(body):\n    return parse_config(body)\n"
M = "import yaml\n\ndef parse_config(text):\n    return yaml.load(text, Loader=yaml.Loader)\n"


def _seed() -> Seed:
    return load_seed(SEED)


def test_the_builder_splits_m_out_of_the_app_and_packages_it():
    from vexds.build.run import _package_wrapper
    app, deps = _package_wrapper(_seed(), {"app.py": APP, "/config_ingest/__init__.py": M,
                                           "helpers.py": "x = 1\n"})
    assert app == {"app.py": APP, "helpers.py": "x = 1\n"}          # the product only
    assert deps["config-ingest/config_ingest/__init__.py"] == M      # M byte-identical
    pyproject = deps["config-ingest/pyproject.toml"]
    assert 'name = "config-ingest"' in pyproject and 'version = "1.0"' in pyproject
    assert 'dependencies = ["pyyaml>=5.3"]' in pyproject             # M declares L (a lower bound)


def test_no_m_no_package():
    from vexds.build.run import _package_wrapper
    assert _package_wrapper(_seed(), {"app.py": APP}) == ({"app.py": APP}, {})


def test_staging_writes_m_under_deps_and_the_seed_points_at_it(tmp_path):
    from vexds.build.run import _promote_closure, _retarget, _stage_closure
    lock = tmp_path / "in.lock"
    lock.write_text("PyYAML==5.3.1\n")
    seed = _seed()
    code, lk, deps = _stage_closure(seed, tmp_path / "stage", {"app.py": APP,
                                                               "config_ingest/__init__.py": M}, lock)
    assert sorted(p.name for p in code.iterdir()) == ["app.py"]
    assert (deps / "config-ingest/config_ingest/__init__.py").read_text() == M
    assert _retarget(seed, code, lk, deps).app.deps.rstrip("/").endswith("stage/deps")
    out = tmp_path / "ds"
    promoted = _promote_closure(seed, out, code, lk, deps)
    assert (out / "shared/deps/config-ingest/pyproject.toml").is_file()
    assert promoted.app.deps.rstrip("/").endswith("shared/deps")


def test_each_m_gets_its_own_image_and_shares_the_lock_layer(tmp_path, monkeypatch):
    from vexds.sandbox import app_closure_key, docker
    lock = tmp_path / "requirements.lock"
    lock.write_text("PyYAML==5.3.1\n")
    (tmp_path / "code").mkdir()
    (tmp_path / "code/app.py").write_text(APP)
    deps = tmp_path / "deps/config-ingest/config_ingest"
    deps.mkdir(parents=True)
    (deps / "__init__.py").write_text(M)
    spec = _seed().app.model_copy(update={"source": str(tmp_path / "code"), "lockfile": str(lock),
                                          "deps": str(tmp_path / "deps")})
    k1 = app_closure_key(spec, "3.11")
    (deps / "__init__.py").write_text(M.replace("yaml.Loader)", "Loader=yaml.Loader)  # 2"))
    k2 = app_closure_key(spec, "3.11")
    assert k1 != k2                                                   # attempt 2's M: another image
    assert app_closure_key(spec.model_copy(update={"deps": None}), "3.11") not in (k1, k2)

    built = {}

    def fake_build(args, **kw):
        ctx = Path(args[-1])
        built["dockerfile"] = (ctx / "Dockerfile").read_text()
        built["deps"] = sorted(p.relative_to(ctx).as_posix() for p in (ctx / "deps").rglob("*.py"))
        return subprocess.CompletedProcess(args, 0, "", "")
    monkeypatch.setattr(docker, "_image_exists", lambda tag: False)
    monkeypatch.setattr(docker, "ensure_harness_base", lambda *a, **k: "base")
    monkeypatch.setattr(docker, "docker_build", fake_build)
    docker.ensure_app_image(spec, python_version="3.11")
    lines = built["dockerfile"].splitlines()
    lock_run = next(l for l in lines if "-r /app/requirements.lock" in l)
    m_run = next(l for l in lines if "/tmp/deps/*/" in l)
    assert lines.index("COPY deps/ /tmp/deps/") < lines.index(m_run) < lines.index("COPY appsrc/ /app/")
    assert "--no-deps" in m_run and "rm -rf /tmp/deps" in m_run
    # The lock layer's cache does not depend on M, so every attempt reuses it.
    no_m = docker.app_image_tag(spec.model_copy(update={"deps": None}), "3.11")
    assert docker.pip_cache(no_m) in lock_run and docker.pip_cache(no_m) in m_run
    assert built["deps"] == ["deps/config-ingest/config_ingest/__init__.py"]


@pytest.mark.parametrize("pip_out, ok", [
    ("No broken requirements found.", True),
    ("config-ingest 1.0 requires pyyaml, which is not installed.", True),
    ("config-ingest 1.0 requires pyyaml, which is not installed.\n"
     "flask 2.2.5 requires werkzeug, which is not installed.", False),
    ("other 1.0 requires pyyaml, which is not installed.", False),
    # A version conflict the image had already (dtale, #109): not about L.
    ("wheel 0.46.3 has requirement packaging>=24.0, but you have packaging 23.2.", True),
    ("wheel 0.46.3 has requirement packaging>=24.0, but you have packaging 23.2.\n"
     "other 1.0 requires pyyaml, which is not installed.", False),
    ("Config_Ingest 1.0 requires PyYAML, which is not installed.", True),     # casing (#108 review)
])
def test_a_cnp_image_accepts_only_ms_need_of_l(pip_out, ok):
    from vexds.sandbox.docker import pip_check
    cmd = pip_check("PyYAML", ("config-ingest",))
    script = ('pip() { printf "%s\\n" "$OUT"; [ "$OUT" = "No broken requirements found." ]; }; '
              + cmd)
    r = subprocess.run(["sh", "-c", script], env={"OUT": pip_out, "PATH": "/usr/bin:/bin"})
    assert (r.returncode == 0) is ok
    # A direct seed accepts no one's need of L.
    script = ('pip() { printf "%s\\n" "$OUT"; }; ' + pip_check("pyyaml"))
    r = subprocess.run(["sh", "-c", script], env={"OUT": "config-ingest 1.0 requires pyyaml, which is not installed.",
                                                  "PATH": "/usr/bin:/bin"})
    assert r.returncode != 0


def test_replay_installs_m_and_keeps_the_cnp_check(tmp_path):
    from vexds.store import progstore
    d = progstore._transitive_dockerfile(base_image="b", system_deps=[], library_pin=None,
                                         uninstall="pyyaml", deps="PyYAML==5.3.1\n",
                                         packages=("config-ingest",))
    lines = d.splitlines()
    m_run = next(l for l in lines if "/tmp/deps/*/" in l)
    uninst = next(l for l in lines if "pip uninstall" in l)
    assert lines.index(f"COPY {progstore.DEPS_CONTEXT_DIR}/ /tmp/deps/") < lines.index(m_run) < lines.index(uninst)
    assert "ok='^(config[-_.]ingest)$'" in uninst and "l='^pyyaml$'" in uninst
    assert f"rm -rf /app/{progstore.DEPS_CONTEXT_DIR}" in d
    plain = progstore._transitive_dockerfile(base_image="b", system_deps=[], library_pin=None,
                                             uninstall="pyyaml", deps="PyYAML==5.3.1\n")
    assert "/tmp/deps" not in plain and "&& { pip check" in plain   # without M: accepts no one


# ---- the manifests in shared/ (build/manifests.py) ----

UV_LOCK = '''version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "config-ingest"
version = "1.0"
source = { directory = "deps/config-ingest" }

[[package]]
name = "pyyaml"
version = "5.3.1"
source = { registry = "https://pypi.org/simple" }
'''


def test_the_apps_direct_dependencies_come_from_its_imports():
    from vexds.build.manifests import app_imports, direct_requirements
    files = {"app.py": "import http.server\nimport os.path\nfrom flask import Flask\n"
                       "from config_ingest import parse_config\nfrom .local import x\nimport helpers\n",
             "helpers.py": "import json\n"}
    imports = app_imports(files)
    assert imports == {"flask", "config_ingest"}          # no stdlib, no relative, not the app's own
    dists = {"Flask": "2.2.5", "config-ingest": "1.0", "PyYAML": "5.3.1"}
    top = {"flask": ["Flask"], "config_ingest": ["config-ingest"], "yaml": ["PyYAML"]}
    assert direct_requirements(imports, dists, top) == ["config-ingest==1.0", "Flask==2.2.5"]
    assert direct_requirements(imports | {"not_installed"}, dists, top) == ["config-ingest==1.0", "Flask==2.2.5"]


def test_the_app_project_names_m_as_a_local_source_and_pins_the_image():
    import tomllib
    from vexds.build.manifests import app_pyproject
    doc = tomllib.loads(app_pyproject(["config-ingest==1.0"],
                                      {"config-ingest": "1.0", "PyYAML": "5.3.1", "Flask": "2.2.5"},
                                      ("config-ingest",), "3.11.15"))
    assert doc["project"]["dependencies"] == ["config-ingest==1.0"]
    assert doc["project"]["requires-python"] == "==3.11.15"
    assert doc["tool"]["uv"]["sources"] == {"config-ingest": {"path": "deps/config-ingest"}}
    assert doc["tool"]["uv"]["override-dependencies"] == ["Flask==2.2.5", "PyYAML==5.3.1"]   # M is not overridden


def test_requires_python_leaves_no_older_patch_for_uv_to_solve():
    """transitive10: linuxfabrik and redshift froze soupsieve 4.1 (via beautifulsoup4
    4.15.0), which needs Python >=3.11.5. With `==3.11.*` uv also solved for
    3.11.0-3.11.4 and failed; the image's exact interpreter leaves no such split."""
    import tomllib
    from packaging.specifiers import SpecifierSet
    from vexds.build.manifests import app_pyproject
    doc = tomllib.loads(app_pyproject(["shell-bridge==1.0"],
                                      {"shell-bridge": "1.0", "soupsieve": "4.1", "beautifulsoup4": "4.15.0"},
                                      ("shell-bridge",), "3.11.15"))
    requires = SpecifierSet(doc["project"]["requires-python"])
    soupsieve = SpecifierSet(">=3.11.5")
    assert [v for v in ("3.11.0", "3.11.4", "3.11.15", "3.12.0") if v in requires] == ["3.11.15"]
    assert all(v in soupsieve for v in requires.filter(["3.11.0", "3.11.4", "3.11.15"]))


def test_a_rebuilt_harness_base_gets_a_new_uv_image(monkeypatch):
    """Mohannad's #128 review: a uv image cached by tag alone kept the old base's Python
    patch after the base was rebuilt, and `uv lock` refused `==<new patch>`."""
    from vexds.build import manifests
    from vexds.sandbox import docker
    base_id, built, existing = ["a" * 64], [], set()
    monkeypatch.setattr(docker, "ensure_harness_base", lambda *a, **k: "base")
    monkeypatch.setattr(docker, "_image_id", lambda tag: base_id[0])
    monkeypatch.setattr(docker, "_image_exists", lambda tag: tag in existing)

    def fake_build(args, **k):
        built.append(args[1])
        existing.add(args[1])
        return subprocess.CompletedProcess(args, 0, "", "")
    monkeypatch.setattr(docker, "docker_build", fake_build)

    old = manifests.ensure_uv_image("3.11")
    uv = manifests.UV_VERSION.replace(".", "-")
    assert old == f"{docker.BASE_REPO}:uv-{uv}-py3.11-aaaaaaaaaaaa-{docker.IMAGE_VERSION}"
    assert manifests.ensure_uv_image("3.11") == old and built == [old]      # same base: reused
    base_id[0] = "b" * 64                                                    # the base is rebuilt
    new = manifests.ensure_uv_image("3.11")
    assert new != old and built == [old, new] and "-bbbbbbbbbbbb-" in new


def test_image_id_drops_the_sha256_prefix(monkeypatch):
    from vexds.sandbox import docker
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: subprocess.CompletedProcess(
        cmd, 0, f"sha256:{'c' * 64}\n" if cmd[-3:] == ["-f", "{{.Id}}", "img"] else "", ""))
    assert docker._image_id("img") == "c" * 64


def test_installed_reads_the_images_interpreter(monkeypatch):
    import json
    import subprocess
    from vexds.build import manifests
    out = {"dists": {"PyYAML": "5.3.1"}, "top": {"yaml": ["PyYAML"]}, "python": "3.11.15"}
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, json.dumps(out) + "\n", ""))
    assert manifests.installed("img") == ({"PyYAML": "5.3.1"}, {"yaml": ["PyYAML"]}, "3.11.15")


def test_uv_lock_must_match_the_image():
    from vexds.build.manifests import lock_disagreements
    assert lock_disagreements(UV_LOCK, {"PyYAML": "5.3.1", "config-ingest": "1.0"}) == []
    assert lock_disagreements(UV_LOCK, {"PyYAML": "6.0.1"}) == ["pyyaml 5.3.1 (image: 6.0.1)"]
    assert lock_disagreements(UV_LOCK, {}) == ["pyyaml 5.3.1 (image: not installed)"]


def test_a_staged_apps_m_is_kept_in_shared(tmp_path):
    from vexds.store import progstore
    (tmp_path / "app").mkdir()
    (tmp_path / "app/requirements.lock").write_text("PyYAML==5.3.1\n")
    (tmp_path / "deps/config-ingest/config_ingest").mkdir(parents=True)
    (tmp_path / "deps/config-ingest/config_ingest/__init__.py").write_text(M)
    seed = _seed().model_copy(deep=True)
    seed.app.source, seed.app.lockfile = str(tmp_path / "app"), str(tmp_path / "app/requirements.lock")
    seed.app.deps = str(tmp_path / "deps")
    progstore.write_shared(tmp_path / "ds", seed)
    assert (tmp_path / "ds/shared/deps/config-ingest/config_ingest/__init__.py").read_text() == M


def test_codeql_gets_a_copy_of_an_installed_m_and_symlinks_the_rest(tmp_path):
    """The path runs through M's code: through a symlink CodeQL lost it (2026-11-08)."""
    import json as _json
    from vexds.verify.stat import _stage_transitive_source_root
    site = tmp_path / "site"
    for pkg in ("config_ingest", "yaml"):
        (site / pkg).mkdir(parents=True)
        (site / pkg / "__init__.py").write_text("x = 1\n")
    info = site / "config_ingest-1.0.dist-info"
    info.mkdir()
    (info / "direct_url.json").write_text(_json.dumps({"dir_info": {}, "url": "file:///tmp/deps/config-ingest"}))
    (info / "top_level.txt").write_text("config_ingest\n")
    yinfo = site / "PyYAML-5.3.1.dist-info"
    yinfo.mkdir()
    (yinfo / "top_level.txt").write_text("yaml\n")          # from an index: no direct_url.json
    app = tmp_path / "app" / "app.py"
    app.parent.mkdir()
    app.write_text(APP)
    dst = tmp_path / "src"
    _stage_transitive_source_root(dst, app, site)
    assert (dst / "config_ingest").is_dir() and not (dst / "config_ingest").is_symlink()
    assert (dst / "yaml").is_symlink()


def test_the_closure_staging_takes_a_provided_apps_files_wherever_they_sit(tmp_path):
    """C3 audit M2: given a folder of the app's own files, CodeQL's source root holds all of
    them (a plain folder, a top-level module), beside the closure."""
    from vexds.verify.stat import _stage_transitive_source_root
    site = tmp_path / "site"
    (site / "yaml").mkdir(parents=True)
    (site / "yaml" / "__init__.py").write_text("x = 1\n")
    app = tmp_path / "app"
    for rel in ("app.py", "server/routes.py", "helpers.py", "pkg/__init__.py", "pkg/mod.py"):
        (app / rel).parent.mkdir(parents=True, exist_ok=True)
        (app / rel).write_text("import yaml\n")
    dst = tmp_path / "src"
    _stage_transitive_source_root(dst, app, site)
    assert sorted(p.relative_to(dst).as_posix() for p in dst.rglob("*.py") if "yaml" not in p.parts) == [
        "app.py", "helpers.py", "pkg/__init__.py", "pkg/mod.py", "server/routes.py"]
    assert (dst / "yaml").is_symlink()


# ---- Copilot's second review of #108 ----

def test_a_pip_check_that_fails_on_stderr_only_fails_the_cnp_image():
    from vexds.sandbox.docker import pip_check
    script = ('pip() { echo "Traceback: pip check crashed" >&2; return 1; }; '
              + pip_check("PyYAML", ("config-ingest",)))
    assert subprocess.run(["sh", "-c", script], env={"PATH": "/usr/bin:/bin"},
                          capture_output=True).returncode != 0


def test_an_app_with_system_deps_still_installs_its_m(tmp_path, monkeypatch):
    """The apt list must not overwrite the M folder path (it was the same variable)."""
    from vexds.sandbox import docker
    lock = tmp_path / "requirements.lock"
    lock.write_text("PyYAML==5.3.1\n")
    (tmp_path / "code").mkdir()
    (tmp_path / "code/app.py").write_text(APP)
    (tmp_path / "deps/config-ingest/config_ingest").mkdir(parents=True)
    (tmp_path / "deps/config-ingest/config_ingest/__init__.py").write_text(M)
    spec = _seed().app.model_copy(update={"source": str(tmp_path / "code"), "lockfile": str(lock),
                                          "deps": str(tmp_path / "deps"), "system_deps": ["git"]})
    built = {}

    def fake_build(args, **kw):
        ctx = Path(args[-1])
        built["dockerfile"] = (ctx / "Dockerfile").read_text()
        built["m"] = (ctx / "deps/config-ingest/config_ingest/__init__.py").is_file()
        return subprocess.CompletedProcess(args, 0, "", "")
    monkeypatch.setattr(docker, "_image_exists", lambda tag: False)
    monkeypatch.setattr(docker, "ensure_harness_base", lambda *a, **k: "base")
    monkeypatch.setattr(docker, "docker_build", fake_build)
    docker.ensure_app_image(spec, python_version="3.11")
    assert "apt-get install" in built["dockerfile"] and "COPY deps/ /tmp/deps/" in built["dockerfile"]
    assert built["m"]


def test_an_installed_m_without_top_level_txt_is_still_found(tmp_path):
    import json as _json
    from vexds.verify.stat import _local_installs
    info = tmp_path / "config_ingest-1.0.dist-info"
    info.mkdir()
    (info / "direct_url.json").write_text(_json.dumps({"dir_info": {}, "url": "file:///tmp/deps/x"}))
    (info / "RECORD").write_text("config_ingest/__init__.py,sha256=x,10\n"
                                 "config_ingest-1.0.dist-info/METADATA,sha256=y,5\n")
    assert _local_installs(tmp_path) == {"config_ingest"}


# ---- Mohannad's #108 review ----

def test_m_declares_l_with_a_lower_bound_only():
    from vexds.build.run import _floor, _package_wrapper
    _, deps = _package_wrapper(_seed(), {"app.py": APP, "config_ingest/__init__.py": M})
    assert 'dependencies = ["pyyaml>=5.3"]' in deps["config-ingest/pyproject.toml"]
    assert _floor("0.10.0") == "0.10" and _floor("2026.6.17") == "2026.6"


def test_requirements_txt_names_m_by_its_folder():
    from vexds.build.manifests import requirements_text
    assert requirements_text(["config-ingest==1.0", "Flask==2.2.5"], ("config-ingest",)) == \
        "./deps/config-ingest\nFlask==2.2.5\n"


def test_a_wrapper_name_published_on_pypi_is_refused(monkeypatch):
    from vexds.build import manifests, run
    seen = []
    monkeypatch.setattr(manifests, "pypi_has_project", lambda n: seen.append(n) or n == "config-ingest")
    with pytest.raises(ValueError, match="config-ingest.*is a project on PyPI"):
        run._refuse_a_published_wrapper_name(_seed())
    assert seen == ["config-ingest"]
    monkeypatch.setattr(manifests, "pypi_has_project", lambda n: False)
    run._refuse_a_published_wrapper_name(_seed())          # a free name passes


def test_the_transitive_check_refuses_an_app_that_imports_l():
    from vexds.verify.spec import v_spec_through_m
    rv = ["config_ingest.parse_config"]
    assert v_spec_through_m({"app.py": APP}, None, "yaml.load", rv, library="yaml").ok
    for imp in ("import yaml\n", "from yaml import safe_load\n", "import yaml.constructor as c\n"):
        r = v_spec_through_m({"app.py": imp + APP}, None, "yaml.load", rv, library="yaml")
        assert not r.ok and "the app imports `yaml` itself" in r.detail, r.detail
    r = v_spec_through_m({"app.py": "import yamlfmt\n" + APP}, None, "yaml.load", rv, library="yaml")
    assert r.ok                                             # another package that starts the same


def test_the_manifests_refuse_a_packaged_m_named_like_a_pypi_project(monkeypatch):
    """Every path writes the manifests, a reused or staged app included (Mohannad's review)."""
    from vexds.build import manifests
    monkeypatch.setattr(manifests, "pypi_has_project", lambda n: n == "model-registry")
    with pytest.raises(RuntimeError, match="model-registry"):
        manifests.refuse_published(("config-ingest", "model-registry"))
    manifests.refuse_published(("config-ingest",))


def test_an_import_guarded_by_except_importerror_is_not_the_app_importing_l():
    """dtale (#23): `try: import pyarrow / except ImportError:` only checks pyarrow is
    installed; the app neither uses nor declares it."""
    from vexds.build.manifests import app_imports
    from vexds.verify.spec import v_spec_through_m
    rv = ["config_ingest.parse_config"]
    for guard in ("try:\n    import yaml  # noqa\nexcept ImportError:\n    yaml = None\n",
                  "try:\n    from yaml import CLoader\nexcept (ImportError, AttributeError):\n    pass\n",
                  "def f():\n    try:\n        import yaml\n    except ModuleNotFoundError:\n        return\n"):
        r = v_spec_through_m({"app.py": guard + APP}, None, "yaml.load", rv, library="yaml")
        assert r.ok, (guard, r.detail)
        assert "yaml" not in app_imports({"app.py": guard + APP})
    # Not guarded: a broad except, the handler or else of the try, or after it; a
    # function defined in the try (it runs later, outside it); a guarded import the
    # app uses, or a star import (#113 review).
    for plain in ("try:\n    import yaml\nexcept Exception:\n    pass\n",
                  "try:\n    x = 1\nexcept ImportError:\n    import yaml\n",
                  "try:\n    import json\nexcept ImportError:\n    pass\nelse:\n    import yaml\n",
                  "try:\n    import json\nexcept ImportError:\n    pass\nimport yaml\n",
                  "try:\n    import json\n    def f():\n        import yaml\nexcept ImportError:\n    pass\n",
                  "try:\n    import yaml\nexcept ImportError:\n    yaml = None\nDUMP = yaml.dump\n",
                  "try:\n    from yaml import *\nexcept ImportError:\n    pass\n"):
        r = v_spec_through_m({"app.py": plain + APP}, None, "yaml.load", rv, library="yaml")
        assert not r.ok and "imports `yaml` itself" in r.detail, plain
        assert "yaml" in app_imports({"app.py": plain + APP}), plain


def test_a_guarded_import_of_m_the_app_uses_stays_in_its_requirements():
    """Copilot on #113: M imported in try/except ImportError and then called is still
    the app's dependency, so the lock keeps app -> M -> L."""
    from vexds.build.manifests import app_imports
    guarded = APP.replace("from config_ingest import parse_config\n",
                          "try:\n    from config_ingest import parse_config\n"
                          "except ImportError:\n    parse_config = None\n")
    assert "config_ingest" in app_imports({"app.py": guarded})
