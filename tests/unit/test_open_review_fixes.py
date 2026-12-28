"""Regression tests for the PR #7 open-review code fixes
(wiki/raw/v3-docs/HANDOFF-open-review-fixes.md).

All tests here are PURE PYTHON -- no Docker, no per-CVE venv, no LLM -- so they
run under the default `make test`. They cover:

  * B1: the boundary V_stat sink predicate is RECEIVER-ANCHORED (not bare method
        name).           (vstat_boundary.translate_sink / boundary_query)
  * B2: a V_stat subprocess timeout is fail-CLOSED, not fail-crash.
        (verify.stat_pysa.run_pysa / _v_stat_codeql)
  (B3/B4, the coverage runner's library-file match and exit rule, went with the runner:
  the chain tracer finds Lib with find_spec, tests/unit/test_chain_tracer.py, and the
  bootstrap's launch wiring is tests/unit/test_chain_bootstrap.py.)
  * CR-1/CR-2: the fixture's poc.py reaches the replay context and a transitive
        program replays its full closure. (progstore.materialize/assemble_context)
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from vexds.store import progstore as progstore
from vexds.verify import stat as verify_stat
from vexds.spec.models import VulnLocation, load_seed
from vexds.store.progstore import build_harness_spec, materialize
from vexds.verify.boundary import boundary_query, translate_sink


HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]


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


def test_pysa_vstat_timeout_gives_no_verdict(monkeypatch, tmp_path):
    from vexds.verify import stat_pysa
    src = tmp_path / "app.py"
    src.write_text("import yaml\nyaml.load('x')\n")
    monkeypatch.setattr(stat_pysa, "pyre_bin", lambda: "/usr/bin/pyre")
    monkeypatch.setattr(stat_pysa.subprocess, "run", _raise_timeout)
    res = stat_pysa.run_pysa(src, "yaml.load")
    assert res.issues is None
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


