"""The poc.py client: one delivery path for every seed, and the transitive gap.

Two things are covered here that nothing covered before.

**The transitive fixtures.** `tests/integration/` never mentioned "transitive",
which is exactly how the fixture double-launch bug
(`handoff/archive/2026-09-29-fixture-poc-double-launch.md`) survived: a green
`make test-slow` was no evidence at all about the `app:`-mode path. The slow
test below drives the pyyaml P->M->L fixture through the *real* gate.

**The delivery collapse.** V_dyn used to pick between four delivery branches;
it now always runs a `poc.py` CLIENT -- the app's own script when it ships one,
otherwise one generated from the stored payload + transport. See
`wiki/suggestions/poc-form.md` and the "poc.py client contract" section of
`wiki/concepts/vdyn-flow.md`.

The fast tests here run under `make test`; the `slow` ones need Docker and
build the app-closure image on first use, so they need `make test-slow`.

Not covered, deliberately: the **banks** transitive fixture. Its
`requirements.lock` pins `litellm==1.51.1`, which is gone from PyPI, so
`ensure_app_image` cannot build that closure from scratch any more (see
`wiki/concepts/vdyn-flow.md`, "Gotchas when re-running the transitive
fixtures"). Re-pinning the lockfile is a separate piece of work; the test skips
with that reason rather than pretending to pass.
"""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path

import pytest

from vexds.sandbox import open_sandbox
from vexds.sandbox.docker import docker_available
from vexds.spec.models import load_seed
from vexds.store import progstore
from vexds.verify import dyn, verify


HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
SEEDS = REPO_ROOT / "tests" / "fixtures" / "seeds"
FIXTURE_APPS = REPO_ROOT / "tests" / "fixtures" / "apps" / "transitive"

SEED_PYYAML_TRANSITIVE = SEEDS / "pyyaml_cve_2020_14343_transitive.yaml"
SEED_BANKS_TRANSITIVE = SEEDS / "banks_cve_2026_44209_transitive.yaml"
SEED_PYYAML_HTTP = SEEDS / "pyyaml_cve_2020_14343.yaml"


# ---- the generated client (fast) ------------------------------------------


def test_generated_client_is_valid_python():
    ast.parse(dyn._GENERATED_POC_CLIENT)


#: Modules a PoC client must not import. `subprocess`/`multiprocessing` are how
#: the double-launch bug was written; `requests` breaks the stdlib-only rule.
#: Checked over the AST, not the text, so a comment or docstring *explaining*
#: why not to start the app (as both fixtures now do) is not a false positive.
_FORBIDDEN_IMPORTS = {"subprocess", "multiprocessing", "requests"}
#: os functions that spawn a process, which is the other way to launch an app.
_SPAWNING_OS_CALLS = {
    "system", "popen", "fork", "forkpty",
    "spawnl", "spawnle", "spawnlp", "spawnlpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe",
    "execl", "execle", "execlp", "execlpe",
    "execv", "execve", "execvp", "execvpe",
    "posix_spawn", "posix_spawnp",
}


def _imported_roots(tree: ast.AST) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            roots.add(node.module.split(".")[0])
    return roots


def _assert_client_not_driver(src: str, who: str) -> None:
    """V_dyn owns the launch, because its coverage runner is what produces
    `library_function_reached`. A poc.py that starts its own app.py races the
    port bind; if the fixture's copy ever won, the exploit would fire untraced
    and a correct sample would be rejected for a misleading reason."""
    tree = ast.parse(src)
    bad = _imported_roots(tree) & _FORBIDDEN_IMPORTS
    assert not bad, f"{who} must not import {sorted(bad)}"
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Attribute) and fn.attr in _SPAWNING_OS_CALLS:
            base = fn.value
            if isinstance(base, ast.Name) and base.id == "os":
                pytest.fail(f"{who} must not spawn a process (os.{fn.attr})")


def test_generated_client_is_a_client_not_a_driver():
    _assert_client_not_driver(dyn._GENERATED_POC_CLIENT, "the generated poc.py")
    # stdlib only -- the same "pinned library + stdlib" rule the synth prompt
    # enforces. urllib.request, never requests.
    roots = _imported_roots(ast.parse(dyn._GENERATED_POC_CLIENT))
    assert roots <= {"json", "os", "sys", "urllib"}, roots


@pytest.mark.parametrize(
    "fixture", sorted(p.name for p in FIXTURE_APPS.iterdir() if p.is_dir()))
def test_fixture_poc_scripts_are_clients_not_drivers(fixture):
    """Regression guard for the double-launch bug, for every fixture that ships
    a poc.py -- not just the two that exist today."""
    poc = FIXTURE_APPS / fixture / "poc.py"
    if not poc.is_file():
        pytest.skip(f"{fixture} ships no poc.py")
    _assert_client_not_driver(poc.read_text(), f"{fixture}/poc.py")


def test_client_script_name_is_excluded_from_program_code():
    """V_dyn now writes a poc.py into the workdir for EVERY seed. The name must
    stay in POC_SCRIPTS so it is never a mutation target and is never part of
    the code a VEX generator is shown."""
    assert dyn.POC_CLIENT in progstore.POC_SCRIPTS


def test_delivery_declaration_reads_the_seed():
    """The one accessor over the frozen seed schema: when `app.launch` lands it
    replaces this function's body and nothing else in the deliver region."""
    seed = load_seed(SEED_PYYAML_HTTP)
    decl = json.loads(json.dumps(dyn._delivery_declaration(seed)))
    assert decl["transport"] == "http"
    assert decl["port"] == seed.synth.expected_port
    assert decl["path"] == seed.synth.poc.path
    assert decl["method"] == seed.synth.poc.method
    assert decl["content_type"] == seed.synth.poc.content_type


def test_materialize_generates_for_a_seed_without_one(tmp_path):
    from types import SimpleNamespace

    sb = SimpleNamespace(workdir=tmp_path)
    seed = load_seed(SEED_PYYAML_HTTP)
    assert seed.app is None
    script = dyn._materialize_poc_client(sb, seed)
    assert script == tmp_path / "poc.py"
    assert script.read_text() == dyn._GENERATED_POC_CLIENT


def test_materialize_never_overwrites_an_app_shipped_client(tmp_path):
    """An `app:` seed's own script is the proven exploit that screened the
    fixture faithful -- many build their payload at run time in a way no static
    poc.body can carry. It must survive untouched."""
    from types import SimpleNamespace

    sb = SimpleNamespace(workdir=tmp_path)
    seed = load_seed(SEED_PYYAML_TRANSITIVE)
    assert seed.app is not None
    (tmp_path / "poc.py").write_text("# the fixture's own script\n")
    script = dyn._materialize_poc_client(sb, seed)
    assert script.read_text() == "# the fixture's own script\n"


def test_generated_client_substitutes_the_nonce(tmp_path, monkeypatch):
    """The nonce is injected at RUN time rather than baked into a stored
    payload, which is why old datasets still replay unchanged."""
    body = tmp_path / "poc.body"
    body.write_text(f'touch /tmp/m-{dyn.NONCE_TOKEN}')
    ns: dict = {}
    exec(compile(dyn._GENERATED_POC_CLIENT, "poc.py", "exec"), ns)
    monkeypatch.setenv("VEXDS_POC_BODY", str(body))
    monkeypatch.setenv("VEXDS_NONCE", "cafef00d")
    assert ns["payload"]() == "touch /tmp/m-cafef00d"


def test_stored_payloads_do_not_contain_the_nonce_token():
    """The substitution is only inert for existing datasets while no stored
    payload carries the token. Assert that, rather than assuming it."""
    datasets = REPO_ROOT / "datasets"
    if not datasets.is_dir():
        pytest.skip("no committed datasets in this checkout")
    hits = [
        p for p in datasets.rglob("poc.txt")
        if dyn.NONCE_TOKEN in p.read_text(errors="replace")
    ]
    assert not hits, hits


# ---- end-to-end over the real gate (slow) ---------------------------------


def _skip_without_docker():
    if not docker_available():
        pytest.skip("Docker-only sandbox; docker not available")


@pytest.mark.slow
def test_transitive_pyyaml_fixture_is_admitted_through_the_real_gate():
    """The `app:`-mode path end to end: V_dyn launches the staged fixture under
    its coverage runner, the fixture's OWN poc.py fires as a client, and the
    sample is admitted.

    Nothing in tests/integration/ exercised this before, which is how the
    fixture double-launch bug survived a green suite.
    """
    _skip_without_docker()
    seed = load_seed(SEED_PYYAML_TRANSITIVE)
    assert seed.app is not None
    with open_sandbox(
        seed.library.purl, seed.library.version,
        python_version=seed.library.python_version, app_spec=seed.app,
    ) as sb:
        app_py = (sb.workdir / "app.py").read_text()
        # The fixture ships its own poc.py; it must have been staged.
        assert (sb.workdir / "poc.py").is_file()
        (sb.workdir / "poc.body").write_text(seed.cve.exploit.canonical_payload or "")
        res = verify(sb, seed, app_py, expect_affected=True)
    assert res.v_dyn.side_effect_observed, res.v_dyn.detail
    assert res.v_dyn.location_reached, res.v_dyn.detail
    assert res.v_dyn.ok, res.v_dyn.detail
    assert res.admitted, (res.v_spec.detail, res.v_stat.detail, res.v_dyn.detail)


@pytest.mark.slow
def test_transitive_banks_fixture_is_admitted_through_the_real_gate():
    """Same, for the banks fixture. Skipped by default: its requirements.lock
    pins litellm==1.51.1, which is gone from PyPI, so the closure cannot be
    built from scratch. Set VEXDS_BANKS_IMAGE_OK=1 once a usable image is
    tagged (see wiki/concepts/vdyn-flow.md) to run it."""
    _skip_without_docker()
    if os.environ.get("VEXDS_BANKS_IMAGE_OK") != "1":
        pytest.skip(
            "banks closure cannot be rebuilt: requirements.lock pins "
            "litellm==1.51.1, which is no longer on PyPI. See "
            "wiki/concepts/vdyn-flow.md 'Gotchas when re-running the transitive "
            "fixtures'; set VEXDS_BANKS_IMAGE_OK=1 with a usable image tagged."
        )
    seed = load_seed(SEED_BANKS_TRANSITIVE)
    with open_sandbox(
        seed.library.purl, seed.library.version,
        python_version=seed.library.python_version, app_spec=seed.app,
    ) as sb:
        app_py = (sb.workdir / "app.py").read_text()
        (sb.workdir / "poc.body").write_text(seed.cve.exploit.canonical_payload or "")
        res = verify(sb, seed, app_py, expect_affected=True)
    assert res.v_dyn.side_effect_observed, res.v_dyn.detail
    # banks sets require_library_reach, so the exploit must provably have run
    # inside V_dyn's traced process.
    assert res.v_dyn.library_function_reached, res.v_dyn.detail
    assert res.admitted, (res.v_spec.detail, res.v_stat.detail, res.v_dyn.detail)


@pytest.mark.slow
def test_http_seed_gets_a_generated_client_and_its_output_is_captured():
    """A plain `poc_body`-carrying http seed is now delivered by a generated
    poc.py, and what that client saw is captured beside it -- the plumbing the
    response-reading probes need."""
    _skip_without_docker()
    from tests.integration.test_cli_transport import HTTP_POC, HTTP_VULN_APP

    seed = load_seed(SEED_PYYAML_HTTP)
    with open_sandbox(seed.library.purl, seed.library.version) as sb:
        (sb.workdir / "poc.body").write_text(HTTP_POC)
        res = verify(sb, seed, HTTP_VULN_APP, expect_affected=True)
        # The container writes into the bind-mounted workdir, so the capture is
        # visible on the host after the run.
        out = (sb.workdir / dyn.POC_STDOUT).read_text()
        assert (sb.workdir / dyn.POC_STDERR).is_file()
        assert (sb.workdir / dyn.POC_NONCE).read_text().strip()
        assert (sb.workdir / dyn.POC_CLIENT).read_text() == dyn._GENERATED_POC_CLIENT
    assert "response 200" in out, out
    assert res.admitted, (res.v_spec.detail, res.v_stat.detail, res.v_dyn.detail)
