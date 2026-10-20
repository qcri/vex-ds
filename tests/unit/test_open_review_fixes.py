"""Regression tests for the PR #7 open-review code fixes
(wiki/raw/v3-docs/HANDOFF-open-review-fixes.md).

All tests here are PURE PYTHON -- no Docker, no per-CVE venv, no LLM -- so they
run under the default `make test`. They cover:

  * sink-shape: a no-op VCNP callable-swap fails fast (mutate._apply_remove).
  * B1: the boundary V_stat sink predicate is RECEIVER-ANCHORED (not bare method
        name).           (vstat_boundary.translate_sink / boundary_query)
  * B2: a V_stat subprocess timeout is fail-CLOSED, not fail-crash.
        (verify._v_stat_semgrep / _v_stat_codeql)
  * B3: library-reach file matching is anchored to a package boundary, so a
        local look-alike module is not credited as the CVE'd library.
        (the _is_library_file helper inside verify._COVERAGE_RUNNER)
  * B4: only a CLEAN SystemExit counts as "the app ran to completion"; a nonzero
        exit before any app logic is non-runnable. (verify._COVERAGE_RUNNER)
  * CR-1/CR-2: the fixture's poc.py reaches the replay context and a transitive
        program replays its full closure. (progstore.materialize/assemble_context)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from vexds.store import progstore as progstore
from vexds.verify import dyn as verify_dyn
from vexds.verify import stat as verify_stat
from vexds.spec.models import VulnLocation, load_seed
from vexds.store.progstore import build_harness_spec, materialize
from vexds.verify.boundary import boundary_query, translate_sink


HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]


# --------------------------------------------------------------------------
# sink-shape: no-op VCNP callable-swap fails fast
# --------------------------------------------------------------------------

def test_vcnp_noop_swap_raises():
    """A safe_alternative that resolves to the SAME call (the `ply` shape) must
    raise at mutation time, not silently report rewrites while changing nothing."""
    loc = VulnLocation(
        module="mymod", symbol="mymod.parse", fq_call="mymod.parse",
        safe_alternatives=["mymod.parse"],
    )
    src = "import mymod\nmymod.parse(user_input)\n"
    with pytest.raises(ValueError, match="no-op"):
        from vexds.build.mutate import _apply_remove
        _apply_remove(src, loc)


def test_vcnp_genuine_swap_still_applies():
    """Control: a DIFFERENT safe alternative rewrites the call and does not raise."""
    from vexds.build.mutate import _apply_remove
    loc = VulnLocation(
        module="mymod", symbol="mymod.parse", fq_call="mymod.parse",
        safe_alternatives=["mymod.safe_parse"],
    )
    src = "import mymod\nmymod.parse(user_input)\n"
    code, n = _apply_remove(src, loc)
    assert n == 1
    assert code != src
    assert "safe_parse" in code


# --------------------------------------------------------------------------
# B1: boundary sink predicate is receiver-anchored
# --------------------------------------------------------------------------

@pytest.mark.parametrize("module,fq_call", [
    ("yaml", "yaml.load"),
    ("ply.yacc", "yacc.yacc"),
    ("docling_core.types.doc.document", "DoclingDocument.load_from_yaml"),
    ("", "requests.get"),
])
def test_boundary_sink_is_receiver_anchored(module, fq_call):
    pred = translate_sink(module, fq_call)
    # The method-name disjunct must carry the receiver anchor: a bare
    # `getMethodName() = "x"` with no module anchor is the B1 bug.
    assert "getMethodName()" in pred
    assert ".getAValueReachableFromSource()" in pred
    top = (module.split(".")[0] if module else fq_call.split(".")[0])
    assert f'API::moduleImport("{top}").getAMember*()' in pred


def test_boundary_query_wellformed():
    q = boundary_query("yaml.load", "yaml", ["CWE-502"])
    assert "module Cfg implements DataFlow::ConfigSig" in q
    assert 'getMethodName() = "load"' in q
    assert ".getAValueReachableFromSource()" in q


@pytest.mark.parametrize("module,fq_call", [
    # utcp-cli: `proto = CliCommunicationProtocol(); proto.call_tool(...)`
    ("utcp_cli", "call_tool"),
    # snorkel: `lm = LabelModel(); lm.load(path)`
    ("snorkel.labeling.model.label_model", "LabelModel.load"),
])
def test_boundary_sink_matches_instance_method_receivers(module, fq_call):
    """A method sink invoked on an INSTANCE constructed from the seed's package
    must still be anchored (not just module/class-object receivers).

    `getAMember*()` walks member edges only; an instance is the RETURN of calling
    the class, so without an explicit `.getReturn()` step the receiver anchor
    matched NOTHING for this shape -- the sink was never resolved and V_stat
    reported 0 paths for a reason unrelated to taint. Confirmed with a sink-only
    CodeQL probe: utcp-cli 0 -> 4 matches, snorkel 0 -> 1, while the
    module-shaped seeds (yaml.load, algo_from_pickle) stayed unchanged and
    decoys stayed rejected.
    """
    pred = translate_sink(module, fq_call)
    top = (module.split(".")[0] if module else fq_call.split(".")[0])
    assert (
        f'API::moduleImport("{top}").getAMember*().getReturn()'
        f'.getAValueReachableFromSource()'
    ) in pred
    # ... and the module/class-object arm is still there (B1 not reverted).
    assert (
        f'API::moduleImport("{top}").getAMember*().getAValueReachableFromSource()'
    ) in pred


def test_boundary_sink_instance_arm_is_still_receiver_anchored():
    """The instance arm must not degrade into the pre-B1 bare-name match: every
    method-name disjunct stays guarded by an anchor rooted at the seed's own
    top-level import, so an unrelated `FakeModel().load(...)` cannot match."""
    pred = translate_sink("yaml", "yaml.load")
    assert 'getMethodName() = "load"' in pred
    # No unanchored method-name disjunct: each one is followed by a moduleImport
    # anchor on the seed's own package, never a bare `and (k = m.getArg(_))`.
    assert 'getMethodName() = "load" and (k = m.getArg(_)' not in pred
    assert pred.count('API::moduleImport("yaml").getAMember*()') == 2


# --------------------------------------------------------------------------
# B2: V_stat subprocess timeout is fail-closed, not fail-crash
# --------------------------------------------------------------------------

def _raise_timeout(*a, **k):
    raise subprocess.TimeoutExpired(cmd="analyzer", timeout=1)


def test_semgrep_vstat_timeout_fails_closed(monkeypatch, tmp_path):
    src = tmp_path / "app.py"
    src.write_text("import yaml\nyaml.load('x')\n")
    monkeypatch.setattr(verify_stat, "_semgrep_bin", lambda: "/usr/bin/semgrep")
    monkeypatch.setattr(verify_stat.subprocess, "run", _raise_timeout)
    res = verify_stat._v_stat_semgrep(src, "yaml.load", expect_alert=True)
    assert res.ok is False
    assert "timed out" in res.detail


def test_codeql_vstat_timeout_fails_closed(monkeypatch, tmp_path):
    src = tmp_path / "app.py"
    src.write_text("import yaml\nyaml.load('x')\n")
    monkeypatch.setattr(verify_stat, "_codeql_bin", lambda: "/usr/bin/codeql")
    monkeypatch.setattr(verify_stat.subprocess, "run", _raise_timeout)
    res = verify_stat._v_stat_codeql(src, "yaml.load", expect_alert=True)
    assert res.ok is False
    assert "timed out" in res.detail


# --------------------------------------------------------------------------
# B3/B4: exercise the real _COVERAGE_RUNNER against crafted apps
# --------------------------------------------------------------------------

def _run_coverage_runner(
    tmp_path: Path,
    app_src: str,
    *,
    location_func: str = "main",
    libreach_file: str = "",
    libreach_func: str = "",
    extra_syspath: list[Path] | None = None,
) -> dict:
    """Run verify._COVERAGE_RUNNER over `app_src` in a subprocess and return the
    parsed trace dict. This exercises the REAL runner code (B3/B4 both live inside
    that exec'd string), no Docker/venv needed -- just coverage on PATH."""
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    (work / "app.py").write_text(app_src)
    runner = work / "_runner.py"
    runner.write_text(verify_dyn._COVERAGE_RUNNER)
    trace = work / "trace.json"
    env = dict(os.environ)
    env.update({
        "VEXDS_APP_PATH": str(work / "app.py"),
        "VEXDS_TRACE_PATH": str(trace),
        "VEXDS_LOCATION_FILE_SUB": "app.py",
        "VEXDS_LOCATION_FUNC": location_func,
        "VEXDS_LIBREACH_FILE_SUB": libreach_file,
        "VEXDS_LIBREACH_FUNC": libreach_func,
    })
    if extra_syspath:
        env["PYTHONPATH"] = os.pathsep.join(
            [str(p) for p in extra_syspath] + [env.get("PYTHONPATH", "")]
        )
    subprocess.run([sys.executable, str(runner)], cwd=str(work), env=env,
                   capture_output=True, text=True, timeout=60)
    assert trace.exists(), "runner did not emit a trace"
    return json.loads(trace.read_text())


def test_b4_clean_exit_is_runnable(tmp_path):
    app = "import sys\n\ndef main():\n    print('ran')\n\nmain()\nsys.exit(0)\n"
    tr = _run_coverage_runner(tmp_path, app)
    assert tr["app_started"] is True


def test_b4_nonzero_exit_before_app_logic_is_not_runnable(tmp_path):
    # argparse-style death: nonzero exit at import, main() never runs -> the
    # location function is never reached and the exit is dirty -> NOT runnable.
    app = "import sys\nsys.exit(2)\n\ndef main():\n    print('never')\n"
    tr = _run_coverage_runner(tmp_path, app)
    assert tr["app_started"] is False


def test_b4_nonzero_exit_after_reaching_app_logic_is_runnable(tmp_path):
    # The app reached its own logic (main ran) and THEN exits nonzero -- e.g. a
    # CLI exploit that crashes the interpreter after firing. Still runnable via
    # the location-reached disjunct, independent of exit code.
    app = "import sys\n\ndef main():\n    x = 1\n    sys.exit(3)\n\nmain()\n"
    tr = _run_coverage_runner(tmp_path, app)
    assert tr["location_reached"] is True
    assert tr["app_started"] is True


def test_b3_site_packages_library_is_credited(tmp_path):
    sp = tmp_path / "site-packages"
    (sp / "fakelib502").mkdir(parents=True)
    (sp / "fakelib502" / "__init__.py").write_text(
        "def vuln(x):\n    return x + 1\n")
    app = (
        "import fakelib502\n\n"
        "def main():\n    fakelib502.vuln(41)\n\nmain()\n"
    )
    tr = _run_coverage_runner(
        tmp_path, app, libreach_file="fakelib502", libreach_func="vuln",
        extra_syspath=[sp])
    assert tr["library_file_reached"] is True
    assert tr["library_function_reached"] is True


def test_b3_local_lookalike_is_not_credited(tmp_path):
    # A LOCAL module whose path contains the substring but is NOT under
    # site-packages must not be credited as the CVE'd library (the B1/B3 bare
    # substring bug: "fakelib502" in "/local/fakelib502.py").
    local = tmp_path / "localmod"
    local.mkdir()
    (local / "fakelib502.py").write_text("def vuln(x):\n    return x + 1\n")
    app = (
        "import fakelib502\n\n"
        "def main():\n    fakelib502.vuln(41)\n\nmain()\n"
    )
    tr = _run_coverage_runner(
        tmp_path, app, libreach_file="fakelib502", libreach_func="vuln",
        extra_syspath=[local])
    assert tr["library_file_reached"] is False
    assert tr["library_function_reached"] is False


# --------------------------------------------------------------------------
# CR-1 / CR-2: materialize() archives poc.py + full-closure replay context
# --------------------------------------------------------------------------

TRANSITIVE_SEED = REPO_ROOT / "tests" / "fixtures" / "seeds" / "banks_cve_2026_44209_transitive.yaml"
DIRECT_SEED = REPO_ROOT / "tests" / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"


def _materialize(seed_path: Path, tmp_path: Path) -> Path:
    """Store one program of `seed_path` the way the build does and return its
    assembled build context."""
    seed = load_seed(seed_path)
    seed_dir = tmp_path / "ds" / seed.seed_id
    progstore.write_shared(seed_dir, seed, None)
    pdir = materialize(seed_dir / "synth", source="import app_placeholder\n", seed=seed)
    return progstore.assemble_context(pdir, tmp_path / "ctx",
                                      expect_affected=True, justification=None)


@pytest.mark.skipif(
    not TRANSITIVE_SEED.exists(), reason="transitive seed fixture missing")
def test_cr1_transitive_program_archives_poc_py(tmp_path):
    ctx = _materialize(TRANSITIVE_SEED, tmp_path)
    # CR-1: the fixture's proven exploit script poc.py reaches the replay context...
    assert (ctx / "poc.py").exists(), "poc.py not in the replay context"
    # the wrapper package M is staged too (existing behaviour, kept).
    assert (ctx / "prompt_service").is_dir()
    # ...but it is kept once per seed in shared/, never in a program's code/.
    seed_dir = tmp_path / "ds" / load_seed(TRANSITIVE_SEED).seed_id
    assert (seed_dir / "shared" / "poc.py").exists()
    assert not (seed_dir / "synth" / "code" / "poc.py").exists()
    assert (seed_dir / "synth" / "code" / "prompt_service").is_dir()


@pytest.mark.skipif(
    not TRANSITIVE_SEED.exists(), reason="transitive seed fixture missing")
def test_cr2_transitive_program_installs_full_closure(tmp_path):
    ctx = _materialize(TRANSITIVE_SEED, tmp_path)
    # CR-2: the full pinned closure is in the context and the Dockerfile installs
    # it (plus the library_pin override), not just the single CVE'd purl.
    lock = ctx / "requirements.lock"
    assert lock.exists(), "requirements.lock not in the transitive replay context"
    dockerfile = (ctx / "Dockerfile").read_text()
    assert "requirements.lock" in dockerfile
    assert "banks==2.4.1" in dockerfile           # the library_pin override layer
    assert "COPY requirements.txt" not in dockerfile  # not the single-purl path


def test_direct_seed_keeps_single_purl_replay(tmp_path):
    # A direct-import seed (no app: block) is UNCHANGED: single requirements.txt
    # + the standard Dockerfile.
    ctx = _materialize(DIRECT_SEED, tmp_path)
    assert (ctx / "requirements.txt").exists()
    assert not (ctx / "requirements.lock").exists()
    dockerfile = (ctx / "Dockerfile").read_text()
    assert "COPY requirements.txt" in dockerfile


def test_a_client_hanging_up_is_not_an_unhandled_error(tmp_path):
    """#42 review (small): BrokenPipeError / ConnectionResetError reach
    socketserver's handle_error when the client hangs up; the app did not fail."""
    app = ("import socketserver\n"
           "class S(socketserver.BaseServer):\n"
           "    def __init__(self):\n        pass\n"
           "def main():\n"
           "    for exc in (BrokenPipeError(), ConnectionResetError(), ValueError()):\n"
           "        try:\n            raise exc\n"
           "        except Exception:\n            S().handle_error(None, ('x', 0))\n"
           "main()\n")
    tr = _run_coverage_runner(tmp_path, app)
    assert tr["unhandled_errors"] == ["ValueError"]


def test_an_app_losing_its_own_upstream_is_an_unhandled_error(tmp_path):
    """#42 review, round 2: http.client.RemoteDisconnected subclasses
    ConnectionResetError, but it is the app (as a client) that lost a connection."""
    app = ("import http.client, socketserver\n"
           "class S(socketserver.BaseServer):\n"
           "    def __init__(self):\n        pass\n"
           "def main():\n"
           "    for exc in (ConnectionResetError(), http.client.RemoteDisconnected('gone')):\n"
           "        try:\n            raise exc\n"
           "        except Exception:\n            S().handle_error(None, ('x', 0))\n"
           "main()\n")
    tr = _run_coverage_runner(tmp_path, app)
    assert tr["unhandled_errors"] == ["RemoteDisconnected"]
