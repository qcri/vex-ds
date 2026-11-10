"""The poc.py client: one delivery path for every seed, and the transitive gap.

Two things are covered here that nothing covered before.

**The transitive fixtures.** `tests/integration/` never mentioned "transitive",
which is exactly how the fixture double-launch bug
(`handoff/archive/2026-09-29-fixture-poc-double-launch.md`) survived: a green
`make test-slow` was no evidence at all about the `app:`-mode path. The slow
test below drives the pyyaml P->M->L fixture through the *real* gate.

**The delivery collapse.** V_dyn used to pick between four delivery branches;
it now always runs the program's own `poc.py` -- a client for an http seed, a
payload builder for the CLI transports. There is no generated fallback. See
`wiki/decisions/2026-09-30-synth-targets.md` and the "poc.py client contract"
section of `wiki/concepts/vdyn-flow.md`.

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
import hashlib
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


# ---- the fixture scripts (fast) ------------------------------------------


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
        res = verify(sb, seed, app_py, expect_affected=True, baseline=True)
    assert res.v_dyn.side_effect_observed, res.v_dyn.detail
    # the fixture's own script ran under the audit hook and stayed a client
    pc = res.v_dyn.probe("poc_client")
    assert pc is not None and pc.measured and pc.triggered, pc
    # The fixture's script handles `--benign` (2026-10-29): the harmless run is
    # measured, shows no effect, and the app handles the request.
    base = res.v_dyn.probe("benign_no_effect")
    assert base is not None and base.measured and base.triggered, base
    handled = res.v_dyn.probe("benign_handled")
    assert handled is not None and handled.measured and handled.triggered, handled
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
        res = verify(sb, seed, app_py, expect_affected=True)
    assert res.v_dyn.side_effect_observed, res.v_dyn.detail
    # library_reach is decisive for banks, so the exploit must provably have run
    # inside V_dyn's traced process.
    assert res.v_dyn.library_function_reached, res.v_dyn.detail
    assert res.admitted, (res.v_spec.detail, res.v_stat.detail, res.v_dyn.detail)


@pytest.mark.slow
def test_http_client_script_runs_after_launch_and_its_output_is_captured():
    """An http seed's `poc.py` is a CLIENT run after V_dyn launches the app; what
    it saw is captured beside it -- the plumbing response-reading probes need."""
    _skip_without_docker()
    from tests.integration.test_cli_transport import HTTP_POC, HTTP_VULN_APP, http_client

    seed = load_seed(SEED_PYYAML_HTTP)
    with open_sandbox(seed.library.purl, seed.library.version) as sb:
        (sb.workdir / "poc.py").write_text(http_client(seed, HTTP_POC))
        res = verify(sb, seed, HTTP_VULN_APP, expect_affected=True)
        # The container writes into the bind-mounted workdir, so the capture is
        # visible on the host after the run.
        out = (sb.workdir / dyn.POC_STDOUT).read_text()
        assert (sb.workdir / dyn.POC_STDERR).is_file()
        assert (sb.workdir / dyn.POC_NONCE).read_text().strip()
    assert "response 200" in out, out
    pc = res.v_dyn.probe("poc_client")
    assert pc is not None and pc.measured and pc.triggered, pc
    assert res.admitted, (res.v_spec.detail, res.v_stat.detail, res.v_dyn.detail)


@pytest.mark.slow
def test_the_benign_run_records_the_sink_value_in_a_threaded_http_server():
    """D5 on the http path: a ThreadingHTTPServer handles the harmless request in
    a new thread, and the runner still records what `yaml.load` received (the
    client sends an empty body with --benign)."""
    _skip_without_docker()
    from tests.integration.test_cli_transport import HTTP_POC, HTTP_VULN_APP, http_client

    app = HTTP_VULN_APP.replace("HTTPServer", "ThreadingHTTPServer")
    assert "ThreadingHTTPServer(" in app
    seed = load_seed(SEED_PYYAML_HTTP)
    with open_sandbox(seed.library.purl, seed.library.version) as sb:
        (sb.workdir / "poc.py").write_text(http_client(seed, HTTP_POC))
        res = verify(sb, seed, app, expect_affected=True, baseline=True)
    sink = res.v_dyn.probe("benign_sink_args")
    assert sink is not None and sink.measured and sink.triggered, sink
    stream = sink.evidence["calls"][0]["args"][0]
    # The hash of the whole repr is what VCCA's check compares (#124 review).
    assert stream.pop("sha256") == hashlib.sha256(b"''").hexdigest(), sink.evidence
    assert stream == {"name": "stream", "repr": "''", "literal": True}, sink.evidence


@pytest.mark.slow
def test_a_cnp_mutant_is_admitted_in_an_image_without_the_library():
    """wiki/concepts/mutation-cnp.md end to end on PyYAML: the manifest keeps
    declaring pyyaml, the mutant's image lacks it (the pipeline's own venv is
    apart, so the oracle still runs), the app guards its import and still
    answers, the PoC has no effect."""
    _skip_without_docker()
    from tests.integration.test_cli_transport import HTTP_POC, HTTP_VULN_APP, http_client
    from vexds.build.mutate import apply_mutation
    from vexds.build.run import parent_output, uninstalled_sandbox
    from vexds.spec.models import MutationSpec, VexJustification
    from vexds.store.progstore import build_manifest

    cnp = VexJustification.component_not_present
    seed = load_seed(SEED_PYYAML_HTTP)
    with open_sandbox(seed.library.purl, seed.library.version) as sb:
        (sb.workdir / "poc.py").write_text(http_client(seed, HTTP_POC))
        parent = verify(sb, seed, HTTP_VULN_APP, expect_affected=True, baseline=True)
        assert parent.admitted, parent.v_dyn.detail
        mut = apply_mutation(HTTP_VULN_APP, MutationSpec(id="cnp", description="x",
                                                         target_justification=cnp),
                             seed, manifest=build_manifest(seed, sb.workdir))
        assert mut.uninstall == "pyyaml"
        na = verify(uninstalled_sandbox(sb, mut.uninstall), seed, mut.new_source,
                    expect_affected=False, justification=cnp, baseline=True,
                    parent_output=parent_output(parent))
    comp = na.v_dyn.probe("component_absent")
    assert comp is not None and comp.measured and comp.triggered, comp
    assert comp.role == "decides_not_affected"
    assert na.v_spec.ok, na.v_spec.detail
    assert na.admitted, (na.v_spec.detail, na.v_stat.detail, na.v_dyn.detail)
