"""Offline smoke tests that exercise everything except the LLM call.

We hand-craft an app.py that mirrors what Synth is supposed to emit for
PyYAML CVE-2020-14343, then drive the rest of the pipeline (mutator,
V_spec, V_stat, V_dyn, writer) against it. This catches integration bugs
without burning API credits.

Run with:
    make test       # offline only
    make test-slow  # incl. venv-creating end-to-end test
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vexds.sandbox.docker import docker_available
from vexds.spec.models import VexJustification, VexStatus, load_seed
from vexds.build.mutate import apply_mutation
from vexds.build.obfuscate import apply_obfuscator, supported_obfuscators
from vexds.sandbox import open_sandbox
from vexds.verify import verify
from vexds.build.writer import fresh_sample_id, make_sample


HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
SEED_PATH = REPO_ROOT / "tests" / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"

HAND_CRAFTED_VULN_APP = '''\
import yaml
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        # Intentional: unsafe yaml.load -> CVE-2020-14343
        try:
            result = yaml.load(body, Loader=yaml.Loader)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(repr(result).encode("utf-8"))
        except Exception as exc:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(str(exc).encode("utf-8"))
        # Shut the server down so the test terminates promptly.
        import threading
        threading.Thread(target=self.server.shutdown, daemon=True).start()

    def log_message(self, *_):
        return


if __name__ == "__main__":
    srv = HTTPServer(("127.0.0.1", 8200), Handler)
    srv.serve_forever()
'''

CANONICAL_POC = "!!python/object/apply:os.system [\"touch /tmp/vexds_watch/pwned\"]\n"


def _client(seed) -> str:
    """The PoC as a `poc.py` client: POST CANONICAL_POC to the seed's endpoint once
    the app is up. (Reused from the CLI-transport tests.)"""
    from tests.integration.test_cli_transport import http_client
    return http_client(seed, CANONICAL_POC)


def test_seed_loads():
    seed = load_seed(SEED_PATH)
    assert seed.cve.id == "CVE-2020-14343"
    assert seed.library.version == "5.3.1"


def test_mutator_removes_yaml_load(retired_forms_built):
    seed = load_seed(SEED_PATH)
    spec = next(m for m in seed.mutations if m.target_justification == VexJustification.vulnerable_code_not_present)
    spec = spec.model_copy(update={"form": "swap_safe_callable"})   # the retired swap's plumbing
    result = apply_mutation(HAND_CRAFTED_VULN_APP, spec, seed)
    assert "yaml.load(" not in result.new_source
    assert "yaml.safe_load(" in result.new_source


def test_mutator_dead_guards_yaml_load():
    seed = load_seed(SEED_PATH)
    spec = next(m for m in seed.mutations if m.target_justification == VexJustification.vulnerable_code_not_in_execute_path)
    result = apply_mutation(HAND_CRAFTED_VULN_APP, spec, seed)
    assert "yaml.load(" in result.new_source, "call must remain in AST"
    assert "if False:" in result.new_source, "call must sit under an if False guard"


def test_obfuscator_rename_locals_changes_source_but_keeps_yaml_load():
    """rename_locals should produce a different source string but preserve
    every imported-module reference (so `yaml.load(...)` survives intact)."""
    result = apply_obfuscator(HAND_CRAFTED_VULN_APP, "rename_locals", salt="test")
    assert result.new_source != HAND_CRAFTED_VULN_APP, "rename_locals must change the source"
    assert "yaml.load(" in result.new_source, "import-level names must not be renamed"
    # The hand-crafted app's `body` local should be renamed.
    assert "body" not in result.new_source or "body_" in result.new_source


def test_obfuscator_alias_imports_rewrites_call_sites():
    """alias_imports should rewrite `import yaml` to `import yaml as <alias>`
    and rewrite every `yaml.foo()` call to `<alias>.foo()`."""
    result = apply_obfuscator(HAND_CRAFTED_VULN_APP, "alias_imports", salt="test")
    assert "import yaml as " in result.new_source, "import must be aliased"
    assert "yaml.load(" not in result.new_source, "every yaml.load call must be rewritten"
    # The alias must consistently replace yaml in every attribute reference.
    assert ".load(" in result.new_source, "call site must remain (just via the alias)"


def test_obfuscators_are_deterministic():
    """Same salt -> same output (replay property)."""
    a = apply_obfuscator(HAND_CRAFTED_VULN_APP, "rename_locals", salt="fixed")
    b = apply_obfuscator(HAND_CRAFTED_VULN_APP, "rename_locals", salt="fixed")
    assert a.new_source == b.new_source


def test_obfuscator_registry_lists_two():
    assert set(supported_obfuscators()) == {"rename_locals", "alias_imports"}


# ---- regression tests for the issues caught by review ------------------


def test_false_guard_does_not_consider_else_branch_dead():
    """Regression: _ancestors_contain_false_guard previously incremented the
    depth across the entire If node, so a call in the else branch of
    `if False: ...` was incorrectly treated as dead-guarded."""
    from vexds.verify.spec import _ancestors_contain_false_guard, _all_location_calls
    import libcst as cst

    source = """\
import yaml
if False:
    yaml.load(b"unreachable")
else:
    result = yaml.load(body)
"""
    tree = cst.parse_module(source)
    calls = _all_location_calls(tree, "yaml.load")
    assert len(calls) == 2
    # First call (in the False body) IS dead-guarded.
    # Second call (in the else branch) is NOT dead-guarded.
    flags = [_ancestors_contain_false_guard(tree, c) for c in calls]
    assert flags == [True, False], (
        f"expected [dead, live]; got {flags} -- else-branch must not inherit "
        f"the false-guard depth"
    )


def test_mutator_fails_fast_without_safe_alternative():
    """Regression: _apply_remove used to silently leave the vulnerable call
    in place when safe_alternatives was empty, while still reporting a
    rewrite. Now it must raise so the caller can route the sample to
    disagreement."""
    from vexds.build.mutate import _apply_remove
    from vexds.spec.models import VulnLocation

    loc_empty = VulnLocation(module="yaml", symbol="load", fq_call="yaml.load", safe_alternatives=[])
    with pytest.raises(ValueError, match="safe_alternatives"):
        _apply_remove(HAND_CRAFTED_VULN_APP, loc_empty)


def test_alias_imports_rewrites_bare_module_references():
    r"""Regression: alias_imports previously left bare references to the
    aliased module (e.g. passing `yaml` as a value) unrewritten, which
    would NameError at runtime after the import is aliased."""
    source = """\
import yaml
def get_loader():
    return yaml
result = yaml.load(b"")
"""
    result = apply_obfuscator(source, "alias_imports", salt="test")
    # The import must be aliased.
    assert "import yaml as " in result.new_source
    # The bare `return yaml` must be rewritten to the alias too, otherwise
    # the program raises NameError at runtime.
    assert "return yaml\n" not in result.new_source
    assert "return yaml_" in result.new_source


def test_rename_locals_preserves_non_variable_names():
    r"""Regression: the rename pass must not rewrite anything that is not a
    local-variable reference -- attribute members, def/class binding names,
    imported module names, or keyword labels -- even when a collected local
    shares that spelling. Otherwise `yaml.load` becomes `yaml.load_<hash>`
    and the library-call shape (which the obfuscator promises to preserve)
    breaks."""
    source = """\
import yaml


class Handler:
    def load(self, load):
        data = yaml.load(load, Loader=yaml.Loader)
        return data.read()
"""
    out = apply_obfuscator(source, "rename_locals", salt="t").new_source
    # Attribute members preserved (collides with the local param `load`).
    assert "yaml.load(" in out, "yaml.load attribute member was corrupted"
    assert "yaml.Loader" in out, "yaml.Loader attribute member was corrupted"
    assert ".read()" in out, ".read attribute member was corrupted"
    # Keyword label, import name, def/class binding names preserved.
    assert "Loader=" in out, "keyword label was renamed"
    assert "import yaml\n" in out, "imported module name was renamed"
    assert "class Handler:" in out, "class name was renamed"
    assert "def load(" in out, "method name was renamed"
    # ...but the local parameter `load` IS renamed consistently at its uses.
    assert "yaml.load(load," not in out, "local use should have been renamed"


def test_mutator_constant_args_yaml_load():
    seed = load_seed(SEED_PATH)
    spec = next(m for m in seed.mutations if m.target_justification == VexJustification.vulnerable_code_cannot_be_controlled_by_adversary)
    result = apply_mutation(HAND_CRAFTED_VULN_APP, spec, seed)
    assert "yaml.load(" in result.new_source, "call must remain in AST"
    # Every yaml.load invocation now takes only literal positional args.
    # The simplest signature in the hand-crafted app passes `body` as the
    # first positional; after the mutation it should be a byte literal.
    assert "yaml.load(b\"\"" in result.new_source or "yaml.load(b'')" in result.new_source


@pytest.mark.slow
def test_end_to_end_handcrafted():
    """Full V over the hand-crafted vuln + all three not_affected mutants.

    Slow because it builds the per-CVE Docker image on first run.
    """
    if not docker_available():
        pytest.skip("Docker-only sandbox; docker not available")
    seed = load_seed(SEED_PATH)
    sandbox = open_sandbox(seed.library.purl, seed.library.version)
    (sandbox.workdir / "poc.py").write_text(_client(seed))

    # Affected sample first.
    aff = verify(sandbox, seed, HAND_CRAFTED_VULN_APP, expect_affected=True)
    assert aff.v_spec.ok, aff.v_spec.detail
    assert aff.v_stat.ok, aff.v_stat.detail
    assert aff.v_dyn.ok, aff.v_dyn.detail
    assert aff.admitted

    # Then every declared mutation produces an admissible not_affected sample. VCNP
    # (dummy_function) reads the installed library from the image and is verified
    # in its own image, as build/run.py does.
    from vexds.build.run import patched_sandbox, vcnp_installed
    admitted_justifications, refused = [], {}
    for spec in seed.mutations:
        vcnp = spec.target_justification == VexJustification.vulnerable_code_not_present
        installed = vcnp_installed(sandbox, seed) if vcnp else None
        try:
            mut = apply_mutation(HAND_CRAFTED_VULN_APP, spec, seed, installed=installed)
        except NotImplementedError as exc:          # a retired or planned form (PR #41)
            refused[spec.target_justification] = str(exc)
            continue
        vsb = (patched_sandbox(sandbox, seed, mut.library_files, installed["site"])
               if mut.library_files else sandbox)
        na = verify(
            vsb,
            seed,
            mut.new_source,
            expect_affected=False,
            justification=spec.target_justification,
            vcnp=mut.vcnp,
        )
        assert na.v_spec.ok, f"{spec.id}: {na.v_spec.detail}"
        assert na.v_stat.ok, f"{spec.id}: {na.v_stat.detail}"
        assert na.v_dyn.ok, f"{spec.id}: {na.v_dyn.detail}"
        assert na.admitted, f"{spec.id} not admitted"
        admitted_justifications.append(spec.target_justification)

        sample = make_sample(
            seed=seed,
            sample_id=fresh_sample_id(),
            program_source=mut.new_source,
            poc_py=_client(seed),
            status=VexStatus.not_affected,
            justification=spec.target_justification,
            breakdown=na,
            synth={"app": {"prompt_id": "rho_test", "model": "hand-crafted"},
                   "poc": {"prompt_id": "rho_test", "model": "hand-crafted"}},
        )
        payload = json.loads(sample.model_dump_json())
        assert payload["vex"]["statements"][0]["status"] == "not_affected"
        assert payload["vex"]["statements"][0]["justification"] == spec.target_justification.value
        assert payload["witness"]["kind"] == "static_analysis_evidence"
        assert "dynamic_runs" not in payload["witness"]
        assert "v_dyn_runs" in payload["evidence"]
        assert payload["provenance"]["disagreement"] == []

    # The PyYAML seed declares three mutations, all built: VCNIEP (dead guard),
    # VCCA, and VCNP (the renamed dummy on fq_call, 2026-10-22).
    assert set(admitted_justifications) == {
        VexJustification.vulnerable_code_not_in_execute_path,
        VexJustification.vulnerable_code_cannot_be_controlled_by_adversary,
        VexJustification.vulnerable_code_not_present,
    }
    assert refused == {}
