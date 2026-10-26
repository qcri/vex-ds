"""Transitive-dependency support (wiki/raw/v3-docs/HANDOFF-vstat-vspec-transitive.md).

Covers the two opt-in mechanisms and the golden-parity contract that they leave
every direct-dep (1=2) seed byte-identical:

  * V_spec + Mut `reach_via` alias  -- a call to the M-wrapper in app.py is
    treated as a call to the transitive sink `L.c.loc`.
  * the transitive admission profile -- V_dyn's proven library reach can stand in
    for the V_stat presence half so a provably-exploitable transitive app is
    admissible.

CodeQL is not required to run these tests: the reach_via/alias legs and the
admission composition are pure libcst/dataclass logic. The `_v_stat_codeql`
full-tree source-root is unit-tested at the staging-helper level (it does not
invoke the `codeql` CLI).
"""

from __future__ import annotations

from pathlib import Path

from vexds.spec.models import VSpecSpec, VulnLocation, VexJustification, load_seed
from vexds.verify import (
    VerdictBreakdown,
    VSpecResult,
    VStatResult,
    VDynResult,
    resolve_wrapper_file,
    v_spec,
)
from vexds.verify.spec import _all_location_calls
from vexds.verify.stat import _stage_transitive_source_root
from vexds.build.mutate import (
    _apply_constant_arg,
    _apply_dead_guard,
    _matches_location,
    apply_mutation_transitive,
)
import libcst as cst
import pytest


HERE = Path(__file__).resolve().parent
SEEDS_DIR = HERE.parent / "fixtures" / "seeds"

# App 2 shape from FINDINGS: calls the M-wrapper, never names banks/Prompt/jinja2.
TRANSITIVE_APP = '''\
from llama_index.core.prompts import RichPromptTemplate
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        rendered = RichPromptTemplate(body).format()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(rendered.encode())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8234), H).serve_forever()
'''

REACH_VIA = ["llama_index.core.prompts.RichPromptTemplate.format"]
SINK = "Prompt.text"


# ---- golden parity: shipped seeds unchanged -------------------------------


def test_all_shipped_seeds_declare_transitivity_consistently():
    """A direct (1=2) seed must leave BOTH transitive markers unset, so the
    transitive machinery cannot alter its verdict; a transitive closure must
    set BOTH (reach_via routes V_spec/Mut through the wrapper, transitive
    routes V_stat/admission). A half-declared seed would take one wrapper-aware
    path but not the other -- exactly the inconsistency behind review A1."""
    for path in sorted(SEEDS_DIR.glob("*.yaml")):
        if path.name in {"cwe_categories.yaml", "xi_cwe.yaml"}:
            continue
        loc = load_seed(path).cve.location
        if loc.transitive:
            assert loc.reach_via, f"{path.name}: transitive but no reach_via"
        else:
            assert loc.reach_via == [], f"{path.name}: reach_via without transitive"


def test_call_matches_empty_reach_via_is_pure_target_match():
    """With the default (empty) reach_via, `_call_matches` matches iff the call
    resolves to the target -- identical to the pre-transitive matcher."""
    tree = cst.parse_module("import yaml\nresult = yaml.load(body)\n")
    calls = _all_location_calls(tree, "yaml.load")
    assert len(calls) == 1
    # The wrapper alias is NOT consulted when reach_via is empty.
    assert not _matches_location(
        calls[0].func, VulnLocation(module="x", symbol="Foo.bar", fq_call="Foo.bar")
    )


# ---- V_spec reach_via alias -----------------------------------------------


def test_v_spec_without_reach_via_misses_transitive_sink():
    """Reproduces the FINDINGS bug: today V_spec returns 0 on a transitive app."""
    spec = VSpecSpec(affected_must_contain_call_to=SINK)
    r = v_spec(TRANSITIVE_APP, spec, expect_present=True)
    assert r.ok is False
    assert r.location_calls_found == 0


def test_v_spec_with_reach_via_sees_transitive_sink():
    spec = VSpecSpec(affected_must_contain_call_to=SINK)
    r = v_spec(TRANSITIVE_APP, spec, expect_present=True, reach_via=REACH_VIA)
    assert r.ok is True
    assert r.location_calls_found == 1


def test_mutator_shares_matcher_and_sees_wrapper():
    """Mut must recognize the wrapper call exactly as V_spec does (shared
    `_call_matches` + the seed's reach_via), or the not_affected mutants would be
    inapplicable on transitive seeds."""
    loc = VulnLocation(module="banks", symbol=SINK, fq_call=SINK, reach_via=REACH_VIA)
    tree = cst.parse_module(TRANSITIVE_APP)
    from vexds.verify.spec import _receiver_maps

    alias, var = _receiver_maps(tree)
    hits = [
        c for c in _all_location_calls(tree, SINK, REACH_VIA)
        if _matches_location(c.func, loc, alias, var)
    ]
    assert len(hits) == 1


# ---- not_affected polarity on a transitive seed ---------------------------


def test_transitive_dead_guard_mutant_correct_polarity():
    loc = VulnLocation(module="banks", symbol=SINK, fq_call=SINK, reach_via=REACH_VIA)
    guarded, n = _apply_dead_guard(TRANSITIVE_APP, loc)
    assert n == 1
    assert "if False:" in guarded
    spec = VSpecSpec(affected_must_contain_call_to=SINK)
    r = v_spec(
        guarded, spec, expect_present=False,
        justification=VexJustification.vulnerable_code_not_in_execute_path,
        reach_via=REACH_VIA,
    )
    assert r.ok is True, r.detail


def test_transitive_constant_arg_mutant_correct_polarity():
    loc = VulnLocation(module="banks", symbol=SINK, fq_call=SINK, reach_via=REACH_VIA)
    const, n = _apply_constant_arg(TRANSITIVE_APP, loc)
    assert n == 1
    # The fluent constructor's attacker arg was constant-ified.
    assert 'RichPromptTemplate(b"")' in const or "RichPromptTemplate(b'')" in const
    spec = VSpecSpec(affected_must_contain_call_to=SINK)
    r = v_spec(
        const, spec, expect_present=False,
        justification=VexJustification.vulnerable_code_cannot_be_controlled_by_adversary,
        reach_via=REACH_VIA,
    )
    assert r.ok is True, r.detail


# ---- transitive admission profile -----------------------------------------


def _bd(vspec_ok, vstat_ok, side_effect, lib_reach, v_stat_required=True):
    return VerdictBreakdown(
        v_spec=VSpecResult(ok=vspec_ok, location_calls_found=1, detail=""),
        v_stat=VStatResult(ok=vstat_ok, rule="codeql", issues_for_rule=0, raw={}, detail=""),
        v_dyn=VDynResult(
            ok=side_effect, location_reached=True, side_effect_observed=side_effect,
            runnable=True, server_exit_code=0, duration_s=0.0, detail="",
            library_function_reached=lib_reach,
        ),
        v_stat_required=v_stat_required,
    )


def test_direct_conjunction_rejects_exploitable_transitive_app():
    """The FINDINGS ⚠ row: with the plain conjunction, an app V_dyn proves is
    exploitable is still rejected because V_stat can't see through M."""
    assert _bd(True, False, True, True).admitted is False


def test_transitive_hard_gate_rejects_without_vstat():
    """Post boundary-query design (`admitted` docstring): BOTH gates are hard
    for transitive seeds too -- the c.loc-boundary V_stat passes on its own for
    a faithful fixture, so V_dyn's proven library reach no longer stands in for
    a failing V_stat (hard-gate overlap). The only exception is the
    seed-declared advisory mode, below."""
    assert _bd(True, False, True, True).admitted is False


def test_advisory_vstat_admits_file_mediated_exploitable_app():
    """`v_stat.mode: advisory` (file-mediated sink -- static in-process taint is
    provably blind): admission rests on V_spec ∧ V_dyn; V_stat recorded, not
    gating."""
    assert _bd(True, False, True, True, v_stat_required=False).admitted is True


def test_transitive_profile_does_not_loosen_not_affected():
    """A not_affected mutant produces no side-effect, so the V_dyn substitute
    term is False and the gate stays a strict conjunction."""
    assert _bd(True, False, False, False).admitted is False


def test_transitive_profile_never_overrides_failing_vspec_or_vdyn():
    assert _bd(False, False, True, True).admitted is False  # V_spec fails
    assert _bd(True, True, False, False).admitted is False  # V_dyn fails


def test_transitive_profile_noop_when_vstat_already_passes():
    assert _bd(True, True, True, True).admitted is True


# ---- codeql full-tree source-root staging ---------------------------------


def test_stage_transitive_source_root_includes_app_and_deps(tmp_path):
    """The staged CodeQL source-root must contain app.py plus symlinks to the
    installed dep packages, and skip dist-info/pycache noise."""
    site = tmp_path / "site-packages"
    site.mkdir()
    (site / "banks").mkdir()
    (site / "banks" / "prompt.py").write_text("# L source\n")
    (site / "llama_index").mkdir()
    (site / "banks-2.4.1.dist-info").mkdir()
    (site / "__pycache__").mkdir()
    app = tmp_path / "app.py"
    app.write_text(TRANSITIVE_APP)

    dst = tmp_path / "src"
    _stage_transitive_source_root(dst, app, site)

    assert (dst / "app.py").exists()
    assert (dst / "banks").exists()  # symlink to the CVE'd L
    assert (dst / "llama_index").exists()  # symlink to M
    assert not (dst / "banks-2.4.1.dist-info").exists()
    assert not (dst / "__pycache__").exists()
    # The library source is reachable through the staged root.
    assert (dst / "banks" / "prompt.py").read_text() == "# L source\n"


# ---- A1 fix: mutate the WRAPPER file M, not app.py ------------------------
#
# For a transitive seed the real sink (yaml.load) lives in the wrapper package
# M (config_ingest/__init__.py); app.py only calls the reach_via wrapper. The
# status-changing mutation must rewrite M, leaving app.py byte-identical, or the
# sample is mislabeled `vulnerable_code_not_present` while the sink is still
# present (review finding A1).

PYYAML_TRANSITIVE = SEEDS_DIR / "pyyaml_cve_2020_14343_transitive.yaml"

WRAPPER_M = (
    "import yaml\n"
    "\n"
    "def parse_config(raw):\n"
    "    return yaml.load(raw, Loader=yaml.Loader)\n"
)
APP_P = (
    "import config_ingest\n"
    "\n"
    "def handle(body):\n"
    "    return config_ingest.parse_config(body)\n"
)


def _vcnp_spec(seed):
    """The seed's VCNP mutation, on the retired swap: these tests check the
    wrapper-rewrite plumbing (`retired_forms_built`). VCNP's current form,
    `dummy_function`, is built for direct seeds only."""
    spec = next(
        m for m in seed.mutations
        if m.target_justification == VexJustification.vulnerable_code_not_present
    )
    return spec.model_copy(update={"form": "swap_safe_callable"})


def test_resolve_wrapper_file_finds_sink_module(tmp_path):
    seed = load_seed(PYYAML_TRANSITIVE)
    pkg = tmp_path / "config_ingest"
    pkg.mkdir()
    (pkg / "__init__.py").write_text(WRAPPER_M)
    (tmp_path / "app.py").write_text(APP_P)

    found = resolve_wrapper_file(seed, tmp_path)
    assert found is not None
    rel, content = found
    assert rel == "config_ingest/__init__.py"
    assert "yaml.load" in content


def test_resolve_wrapper_file_none_for_direct_seed(tmp_path):
    """A non-transitive seed has no wrapper to resolve."""
    seed = load_seed(SEEDS_DIR / "pyyaml_cve_2020_14343.yaml")
    assert resolve_wrapper_file(seed, tmp_path) is None


def test_resolve_wrapper_file_finds_wrapper_after_sink_removed(tmp_path):
    """Regression (found in the Docker e2e run): a vcnp mutant rewrites the sink
    away (yaml.load -> yaml.safe_load), so anchoring on the sink call would fail
    to locate M once mutated. The resolver must still find M via the reach_via
    function definition, which no mutation touches -- otherwise the in-container
    V_spec falls back to app.py and wrongly rejects a correctly-mutated sample.
    """
    seed = load_seed(PYYAML_TRANSITIVE)
    mutated_wrapper = (
        "import yaml\n"
        "\n"
        "def parse_config(raw):\n"
        "    return yaml.safe_load(raw)\n"   # sink removed; def name unchanged
    )
    pkg = tmp_path / "config_ingest"
    pkg.mkdir()
    (pkg / "__init__.py").write_text(mutated_wrapper)

    found = resolve_wrapper_file(seed, tmp_path)
    assert found is not None, "resolver must locate M even after the sink is mutated away"
    rel, content = found
    assert rel == "config_ingest/__init__.py"
    assert "yaml.load(" not in content and "yaml.safe_load" in content


def test_apply_mutation_transitive_rewrites_wrapper_leaves_app_identical(retired_forms_built):
    seed = load_seed(PYYAML_TRANSITIVE)
    spec = _vcnp_spec(seed)
    mut = apply_mutation_transitive(seed, spec, APP_P, WRAPPER_M, "config_ingest/__init__.py")
    # app.py is byte-identical; the mutation lands in the wrapper.
    assert mut.new_source == APP_P
    assert mut.wrapper_rel_path == "config_ingest/__init__.py"
    assert "yaml.safe_load" in mut.wrapper_new_source
    assert "yaml.load(" not in mut.wrapper_new_source


def test_transitive_vcnp_vspec_checks_wrapper_not_app(retired_forms_built):
    """The wrapper-aware V_spec: the postcondition (`yaml.load` absent) holds on
    the MUTATED wrapper with reach_via cleared, whereas checking app.py with
    reach_via would WRONGLY reject it (app.py keeps the preserved wrapper call).
    """
    seed = load_seed(PYYAML_TRANSITIVE)
    spec = _vcnp_spec(seed)
    vspec = seed.verification.v_spec
    mut = apply_mutation_transitive(seed, spec, APP_P, WRAPPER_M, "config_ingest/__init__.py")

    # NEW path: check the mutated wrapper, reach_via cleared -> sink absent -> ok.
    r_wrapper = v_spec(
        mut.wrapper_new_source, vspec, expect_present=False,
        justification=VexJustification.vulnerable_code_not_present, reach_via=(),
    )
    assert r_wrapper.ok is True, r_wrapper.detail

    # OLD path (the A1 bug): checking app.py + reach_via still "sees" the sink via
    # the preserved wrapper call, so it would reject a correctly-mutated sample.
    r_app = v_spec(
        APP_P, vspec, expect_present=False,
        justification=VexJustification.vulnerable_code_not_present,
        reach_via=tuple(seed.cve.location.reach_via),
    )
    assert r_app.ok is False


def test_transitive_vcnp_dummy_function_is_refused():
    """VCNP's current form is built for direct seeds only: a transitive seed's
    VCNP mutation is refused with the reason, not built on the wrapper (#57
    review, nit: the tests above force the retired swap)."""
    seed = load_seed(PYYAML_TRANSITIVE)
    spec = next(m for m in seed.mutations
                if m.target_justification == VexJustification.vulnerable_code_not_present)
    spec = spec.model_copy(update={"form": "dummy_function"})
    with pytest.raises(NotImplementedError, match="direct seeds only"):
        apply_mutation_transitive(seed, spec, APP_P, WRAPPER_M, "config_ingest/__init__.py")
