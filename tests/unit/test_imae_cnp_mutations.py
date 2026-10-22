"""`inline_mitigations_already_exist` (IMAE) and `component_not_present` (CNP).

These are the two CISA justifications the catalogue did not implement, so this
file covers both the transformers and their V_spec postconditions, plus the two
REFUSALS that keep the taxonomy honest:

  * IMAE refuses for a CWE with no curated Xi_cwe entry, because inventing one
    would mint samples that are `vulnerable_code_not_present` under another name
    (this is why the deserialization cell stays an explicit None).
  * CNP refuses without a manifest, because guarding the import without dropping
    the pin is only half the claim.

No CodeQL and no Docker: everything here is libcst + the Xi_cwe YAML.
"""

from __future__ import annotations

import pytest

from vexds.spec.models import (
    MutationSpec,
    VSpecSpec,
    VexJustification,
    VulnLocation,
)
from vexds.build.mutate import (
    MutationContext,
    _apply_component_absent,
    _apply_uninstall_from_image,
    _apply_sanitize,
    apply_mutation,
    apply_mutation_transitive,
    drop_from_manifest,
)
from vexds.verify import manifest_mentions, sanitizers_for, v_spec


# --------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------

# A shell sink reached through a wrapper: the one shape where IMAE is genuinely
# distinct from VCNP (VCNP removes the shell; IMAE keeps it and quotes the arg).
SHELL_WRAPPER = '''import subprocess

def run_command(raw_body):
    """Forward the request body to the shell."""
    cmd = raw_body.decode("utf-8")
    return subprocess.run(cmd, shell=True, capture_output=True)
'''

# A deserialization wrapper, for the collapse refusal.
YAML_WRAPPER = '''import yaml

def parse_config(raw_body):
    return yaml.load(raw_body)
'''

MANIFEST = """# pinned closure
banks==2.4.1
jinja2==3.1.4
ai-prompter==0.3.0
pyyaml==5.3.1
"""


def _loc(fq_call: str, module: str, **kw) -> VulnLocation:
    return VulnLocation(
        module=module,
        symbol=fq_call.split(".")[-1],
        fq_call=fq_call,
        **kw,
    )


def _ctx(cwes=(), library=None, manifest=None) -> MutationContext:
    return MutationContext(cwes=tuple(cwes), library=library, manifest=manifest)


# --------------------------------------------------------------------------
# Xi_cwe data
# --------------------------------------------------------------------------


def test_xi_cwe_has_the_non_collapsing_command_injection_entries():
    assert sanitizers_for(["CWE-78"]) == ["shlex.quote"]
    assert sanitizers_for(["CWE-77"]) == ["shlex.quote"]


def test_xi_cwe_deliberately_omits_the_collapsing_cwes():
    """CWE-94 and CWE-502's only mitigation IS the safer callable already in
    `safe_alternatives`, so IMAE would be VCNP wearing a different label."""
    assert sanitizers_for(["CWE-94"]) == []


# --------------------------------------------------------------------------
# IMAE -- transformer
# --------------------------------------------------------------------------


def test_imae_wraps_the_tainted_argument_and_keeps_the_sink():
    out, n = _apply_sanitize(
        SHELL_WRAPPER, _loc("subprocess.run", "subprocess"), _ctx(cwes=["CWE-78"]))
    assert n == 1
    # the sink survives -- that is what separates IMAE from vulnerable_code_not_present
    assert "subprocess.run(" in out
    assert "shell=True" in out
    # ...and the taint now crosses the sanitizer
    assert "shlex.quote(cmd)" in out


def test_imae_emits_the_sanitizer_import():
    """Without this the mutant raises NameError, the app swallows it, and the
    sample is admitted because it crashed."""
    out, _ = _apply_sanitize(
        SHELL_WRAPPER, _loc("subprocess.run", "subprocess"), _ctx(cwes=["CWE-78"]))
    assert "import shlex" in out
    compile(out, "<imae>", "exec")     # no unbound name at module level


def test_imae_does_not_duplicate_an_existing_import():
    src = "import shlex\n" + SHELL_WRAPPER
    out, _ = _apply_sanitize(
        src, _loc("subprocess.run", "subprocess"), _ctx(cwes=["CWE-78"]))
    assert out.count("import shlex") == 1


def test_imae_leaves_benign_arguments_alone():
    """Only taint is sanitized; a config kwarg must not be wrapped."""
    src = (
        "import subprocess\n"
        "def run_command(raw_body):\n"
        "    cmd = raw_body.decode()\n"
        "    return subprocess.run(cmd, shell=True, timeout=30)\n"
    )
    out, _ = _apply_sanitize(
        src, _loc("subprocess.run", "subprocess"), _ctx(cwes=["CWE-78"]))
    assert "timeout=30" in out
    assert "shlex.quote(30)" not in out


def test_imae_refuses_a_cwe_with_no_curated_sanitizer():
    """CWE-94 (template/code injection) has no Xi_cwe entry precisely because its
    only mitigation is the sandboxed callable already in `safe_alternatives`."""
    with pytest.raises(NotImplementedError, match="no Xi_cwe sanitizer"):
        _apply_sanitize(SHELL_WRAPPER, _loc("subprocess.run", "subprocess"),
                        _ctx(cwes=["CWE-94"]))


def test_imae_collapse_for_deserialization_is_enforced_by_the_registry():
    """CWE-502 DOES ship an Xi_cwe entry (the architecture is exercised end to
    end), so the collapse is held by the registry's explicit None -- not by the
    sanitizer lookup. Documenting which mechanism owns it, so a later edit to
    xi_cwe.yaml cannot silently re-open the cell."""
    assert sanitizers_for(["CWE-502"])          # entry exists
    # see test_deserialization_imae_cell_stays_collapsed for the refusal itself


def test_imae_refuses_when_no_taint_reaches_the_sink_directly():
    """Taint riding a container/interpolation is out of scope and must raise
    rather than emit a sample whose sanitizer protects nothing."""
    src = (
        "import subprocess\n"
        "def run_command(raw_body):\n"
        "    payload = raw_body.decode()\n"
        "    return subprocess.run({'x': payload}, shell=True)\n"
    )
    with pytest.raises(ValueError, match="no tainted argument"):
        _apply_sanitize(src, _loc("subprocess.run", "subprocess"), _ctx(cwes=["CWE-78"]))


# --------------------------------------------------------------------------
# IMAE -- V_spec
# --------------------------------------------------------------------------

IMAE_SPEC = VSpecSpec(affected_must_contain_call_to="subprocess.run")


def _imae_vspec(source):
    return v_spec(
        source, IMAE_SPEC, expect_present=False,
        justification=VexJustification.inline_mitigations_already_exist,
        cwes=("CWE-78",),
    )


def test_vspec_accepts_a_correctly_sanitized_mutant():
    out, _ = _apply_sanitize(
        SHELL_WRAPPER, _loc("subprocess.run", "subprocess"), _ctx(cwes=["CWE-78"]))
    assert _imae_vspec(out).ok


def test_vspec_rejects_the_unmutated_source():
    assert not _imae_vspec(SHELL_WRAPPER).ok


def test_vspec_rejects_a_sanitizer_on_an_unrelated_variable():
    """The path property: presence of a Xi_cwe symbol is NOT sufficient."""
    src = (
        "import shlex\n"
        "import subprocess\n"
        "def run_command(raw_body):\n"
        "    cmd = raw_body.decode()\n"
        "    unused = shlex.quote('safe')\n"
        "    return subprocess.run(cmd, shell=True)\n"
    )
    r = _imae_vspec(src)
    assert not r.ok
    assert "0/1 satisfy" in r.detail


def test_vspec_reports_the_missing_xi_cwe_entry_rather_than_passing():
    r = v_spec(
        SHELL_WRAPPER, IMAE_SPEC, expect_present=False,
        justification=VexJustification.inline_mitigations_already_exist,
        cwes=("CWE-94",),
    )
    assert not r.ok
    assert "no Xi_cwe sanitizer" in r.detail


# --------------------------------------------------------------------------
# CNP -- manifest half
# --------------------------------------------------------------------------


def test_manifest_mentions_normalizes_the_project_name():
    assert manifest_mentions(MANIFEST, "ai-prompter")
    assert manifest_mentions(MANIFEST, "ai_prompter")      # PEP 503 equivalence
    assert manifest_mentions(MANIFEST, "AI.Prompter")
    assert not manifest_mentions(MANIFEST, "requests")


def test_drop_from_manifest_removes_the_pin_and_leaves_a_trace():
    out = drop_from_manifest(MANIFEST, "banks")
    assert not manifest_mentions(out, "banks")
    assert "component_not_present: banks removed" in out
    # every other pin survives
    for keep in ("jinja2", "ai-prompter", "pyyaml"):
        assert manifest_mentions(out, keep)


def test_drop_from_manifest_does_not_match_a_substring_project():
    out = drop_from_manifest(MANIFEST, "jinja")
    assert manifest_mentions(out, "jinja2")


# --------------------------------------------------------------------------
# CNP -- source half
# --------------------------------------------------------------------------

BANKS_WRAPPER = '''import json
from banks import Prompt

def render_prompt(raw_input):
    data = json.loads(raw_input)
    template_str = data.get("template", "")
    return Prompt(template_str).text()
'''


def test_cnp_guards_the_import_and_the_call():
    out, n = _apply_component_absent(BANKS_WRAPPER, _loc("banks.Prompt", "banks"))
    assert n == 1
    assert "try:" in out
    assert "except ImportError:" in out
    assert "Prompt = None" in out
    assert "if Prompt is not None:" in out
    compile(out, "<cnp>", "exec")


def test_cnp_mutant_is_importable_with_the_component_absent():
    """The whole point: the module must LOAD when L is missing, rather than dying
    on ImportError and being admitted because it crashed."""
    out, _ = _apply_component_absent(BANKS_WRAPPER, _loc("banks.Prompt", "banks"))
    ns: dict = {}
    exec(compile(out, "<cnp>", "exec"), ns)      # `banks` is not installed here
    assert ns["Prompt"] is None
    # ...and calling the wrapper is a no-op rather than an exception
    assert ns["render_prompt"](b'{"template": "x"}') is None


# The banks shape: the sink result is ASSIGNED, then returned on a later line.
# Guarding only the assignment leaves `rendered` unbound on the absent path.
ASSIGNING_WRAPPER = '''import json
from banks import Prompt

def render_prompt(raw_input):
    data = json.loads(raw_input)
    template_str = data.get("template", "")
    rendered = Prompt(template_str).text()
    return rendered
'''


def test_cnp_binds_assigned_names_on_the_absent_path():
    """Regression: an UnboundLocalError here would be swallowed by the app's
    `except Exception` and the sample admitted as runnable -- the exact
    crash-admitted defect this justification is supposed to avoid."""
    out, _ = _apply_component_absent(ASSIGNING_WRAPPER, _loc("banks.Prompt", "banks"))
    assert "else:" in out
    assert "rendered = None" in out
    ns: dict = {}
    exec(compile(out, "<cnp>", "exec"), ns)
    assert ns["render_prompt"](b'{"template": "x"}') is None      # not UnboundLocalError


def test_cnp_tuple_assignment_binds_every_target():
    src = (
        "from banks import Prompt\n"
        "def f(x):\n"
        "    a, b = Prompt(x).pair()\n"
        "    return a, b\n"
    )
    out, _ = _apply_component_absent(src, _loc("banks.Prompt", "banks"))
    ns: dict = {}
    exec(compile(out, "<cnp>", "exec"), ns)
    assert ns["f"]("t") == (None, None)


def test_cnp_refuses_when_the_import_is_absent():
    with pytest.raises(ValueError, match="no import of"):
        _apply_component_absent(YAML_WRAPPER, _loc("banks.Prompt", "banks"))


# --------------------------------------------------------------------------
# CNP -- V_spec
# --------------------------------------------------------------------------

CNP_SPEC = VSpecSpec(affected_must_contain_call_to="Prompt")


def _cnp_vspec(source, manifest):
    return v_spec(
        source, CNP_SPEC, expect_present=False,
        justification=VexJustification.component_not_present,
        manifest=manifest, library="banks", location_module="banks",
    )


def test_vspec_accepts_a_complete_cnp_mutant():
    """uninstall_from_image: the manifest keeps declaring L (the image lacks it)."""
    src, _ = _apply_uninstall_from_image(BANKS_WRAPPER, _loc("banks.Prompt", "banks"))
    assert _cnp_vspec(src, MANIFEST).ok


def test_vspec_rejects_a_cnp_mutant_whose_manifest_no_longer_declares_l():
    """A manifest without L makes the sample test nothing: no scanner would match
    the CVE, so no VEX statement would be needed (wiki/concepts/mutation-cnp.md)."""
    src, _ = _apply_uninstall_from_image(BANKS_WRAPPER, _loc("banks.Prompt", "banks"))
    r = _cnp_vspec(src, drop_from_manifest(MANIFEST, "banks"))
    assert not r.ok
    assert "manifest no longer declares" in r.detail


def test_vspec_rejects_a_dropped_pin_whose_import_is_unguarded():
    """The mirror failure: the app would die on ImportError, and a crash-admitted
    sample is exactly the defect this design exists to avoid."""
    r = _cnp_vspec(BANKS_WRAPPER, drop_from_manifest(MANIFEST, "banks"))
    assert not r.ok
    assert "try/except ImportError" in r.detail


# --------------------------------------------------------------------------
# end-to-end through the public entrypoints
# --------------------------------------------------------------------------


def _seed(tmp_path, category, cwe, fq_call, module, purl, transitive=False):
    import yaml as _y
    from vexds.spec.models import load_seed

    doc = {
        "seed_id": "unit-seed",
        "language": "python",
        "category": category,
        "library": {"purl": purl, "version": "1.0.0"},
        "cve": {
            "id": "CVE-0000-0000",
            "cwe": [cwe],
            "advisory_uri": "https://example.invalid",
            "location": {
                "module": module, "symbol": fq_call.split(".")[-1], "fq_call": fq_call,
                "safe_alternatives": [], "transitive": transitive,
                "reach_via": ["svc.entry"] if transitive else [],
            },
        },
        "synth": {"expected_entrypoint": "python app.py",
                  "expected_port": 8000,
                  "poc": {"method": "POST", "path": "/", "content_type": "application/json"}},
        "verification": {
            "v_dyn": {"location_filename_substring": "app.py",
                      "location_function_name": "do_POST"},
            "v_stat": {"bandit_rule": "B602"},
            "v_spec": {"affected_must_contain_call_to": fq_call},
        },
        "mutations": [],
    }
    if transitive:      # a transitive seed has a staged closure (`Seed` validates it)
        doc["app"] = {"source": "unit/app/", "lockfile": "unit/requirements.lock"}
    path = tmp_path / "seed.yaml"
    path.write_text(_y.safe_dump(doc))
    return load_seed(path)


def test_apply_mutation_end_to_end_imae(tmp_path):
    seed = _seed(tmp_path, "taint_style", "CWE-78", "subprocess.run",
                 "subprocess", "pkg:pypi/somepkg")
    spec = MutationSpec(id="imae_sanitize", description="quote the command",
                        target_justification=VexJustification.inline_mitigations_already_exist)
    mut = apply_mutation(SHELL_WRAPPER, spec, seed)
    assert "shlex.quote(cmd)" in mut.new_source
    assert mut.file_overrides == {}          # IMAE touches no manifest


def test_apply_mutation_end_to_end_cnp_emits_both_halves(tmp_path, retired_forms_built):
    seed = _seed(tmp_path, "taint_style", "CWE-94", "banks.Prompt", "banks",
                 "pkg:pypi/banks")
    spec = MutationSpec(id="cnp_drop_banks", description="drop banks", form="drop_component",
                        target_justification=VexJustification.component_not_present)
    mut = apply_mutation(BANKS_WRAPPER, spec, seed, manifest=MANIFEST)
    assert "except ImportError:" in mut.new_source
    assert "requirements.lock" in mut.file_overrides
    assert not manifest_mentions(mut.file_overrides["requirements.lock"], "banks")


def test_cnp_without_a_manifest_refuses_rather_than_half_mutating(tmp_path, retired_forms_built):
    seed = _seed(tmp_path, "taint_style", "CWE-94", "banks.Prompt", "banks",
                 "pkg:pypi/banks")
    spec = MutationSpec(id="cnp_drop_banks", description="drop banks", form="drop_component",
                        target_justification=VexJustification.component_not_present)
    with pytest.raises(ValueError, match="needs the build manifest"):
        apply_mutation(BANKS_WRAPPER, spec, seed)


def test_cnp_transitive_carries_wrapper_and_manifest(tmp_path, retired_forms_built):
    seed = _seed(tmp_path, "taint_style", "CWE-94", "banks.Prompt", "banks",
                 "pkg:pypi/banks", transitive=True)
    spec = MutationSpec(id="cnp_drop_banks", description="drop banks", form="drop_component",
                        target_justification=VexJustification.component_not_present)
    app = "import svc\nsvc.entry(b'{}')\n"
    mut = apply_mutation_transitive(
        seed, spec, app, BANKS_WRAPPER, "svc/__init__.py", manifest=MANIFEST)
    assert mut.new_source == app                       # app.py stays byte-identical
    assert set(mut.file_overrides) == {"svc/__init__.py", "requirements.lock"}
    assert "except ImportError:" in mut.file_overrides["svc/__init__.py"]


def test_deserialization_imae_cell_stays_collapsed(tmp_path):
    """The profile's explicit `none` must survive this work."""
    seed = _seed(tmp_path, "deserialization", "CWE-502", "yaml.load", "yaml",
                 "pkg:pypi/pyyaml")
    spec = MutationSpec(id="imae", description="x",
                        target_justification=VexJustification.inline_mitigations_already_exist)
    with pytest.raises(NotImplementedError, match="unsafe_parser: no sound input filter exists"):
        apply_mutation(YAML_WRAPPER, spec, seed)


# --------------------------------------------------------------------------
# V_stat alert polarity
# --------------------------------------------------------------------------


def test_v_stat_treats_cnp_and_imae_as_presence_only():
    """Both transforms leave the sink call in the AST, so a presence analyzer
    (bandit/semgrep) alerts and that alert is EXPECTED. Without this a CNP mutant
    fails V_stat for the wrong reason -- the oracle asking `is the call gone?`
    when the claim is `is the component installed?`."""
    from vexds.verify import VexJustification as _J
    import inspect
    from vexds import verify as _v

    src = inspect.getsource(_v.v_stat)
    # the set is built inside v_stat; assert both names appear in it
    block = src.split("presence_only_justifications = {", 1)[1].split("}", 1)[0]
    assert "component_not_present" in block
    assert "inline_mitigations_already_exist" in block
    assert "vulnerable_code_not_present" not in block   # VCNP removes the call


def test_v_stat_polarity_end_to_end_for_cnp(tmp_path):
    """Real bandit: a CNP mutant still trips the rule, and V_stat must accept it."""
    pytest.importorskip("bandit")
    from vexds.spec.models import VStatSpec
    from vexds.verify import v_stat

    src = "import yaml\n\ndef parse(b):\n    return yaml.load(b)\n"
    mutated, _ = _apply_component_absent(src, _loc("yaml.load", "yaml"))
    path = tmp_path / "app.py"
    path.write_text(mutated)
    r = v_stat(path, VStatSpec(bandit_rule="B506"), expect_alert=False,
               justification=VexJustification.component_not_present,
               fq_call="yaml.load")
    assert r.issues_for_rule > 0      # the call is still there, by design
    assert r.ok                        # ...and that is the expected observation


# ---- uninstall_from_image (CNP, Jawed 2026-10-14) ----

def test_uninstall_from_image_keeps_the_manifest_and_names_the_image_change(tmp_path):
    seed = _seed(tmp_path, "taint_style", "CWE-94", "banks.Prompt", "banks", "pkg:pypi/banks")
    spec = MutationSpec(id="cnp", description="banks absent from the image",
                        target_justification=VexJustification.component_not_present)
    mut = apply_mutation(BANKS_WRAPPER, spec, seed, manifest=MANIFEST)
    assert "except ImportError:" in mut.new_source
    assert mut.file_overrides == {}                      # the manifest is not rewritten
    assert (mut.uninstall, mut.component_import) == ("banks", "banks")


def test_uninstall_from_image_raises_the_feature_off_error_on_the_absent_path(tmp_path):
    """Every guarded line gets `else: raise NotImplementedError("feature disabled")`,
    whether it binds a name or returns (decision 2026-10-21-feature-off-expected-error)."""
    from vexds.verify.feature_off import raise_lines
    binding = BANKS_WRAPPER.replace("    return Prompt(template_str).text()\n",
                                    "    rendered = Prompt(template_str).text()\n    return rendered\n")
    for app in (binding, BANKS_WRAPPER):
        src, n = _apply_uninstall_from_image(app, _loc("banks.Prompt", "banks"))
        assert n == 1 and len(raise_lines(src)) == 1
        assert "_UNSET" not in src and "object()" not in src
        compile(src, "<cnp>", "exec")


def test_uninstall_from_image_guards_every_line_that_uses_the_library():
    """`p = Prompt(body)` before `p.text()` is guarded too, so the absent library is
    never called as `None` before the feature-off raise (banks, 2026-10-21)."""
    from vexds.verify.feature_off import MESSAGE
    app = ("from banks import Prompt\n\ndef render(body):\n    p = Prompt(body)\n"
           "    other = len(body)\n    return p.text()\n")
    src, n = _apply_uninstall_from_image(app, _loc("Prompt.text", "banks"))
    assert n == 2
    assert "    other = len(body)\n" in src                 # a line not using it is left alone
    ns: dict = {}
    exec(compile(src.replace("from banks import Prompt", "import no_such_module_xyz"), "<cnp>", "exec"), ns)
    with pytest.raises(NotImplementedError, match=MESSAGE):
        ns["render"]("hi")


def test_uninstall_from_image_refuses_a_call_at_startup(tmp_path):
    app = "from banks import Prompt\nDEFAULT = Prompt('hi').text()\n"
    with pytest.raises(ValueError, match="at module level call `banks.Prompt` or use `banks`"):
        _apply_uninstall_from_image(app, _loc("banks.Prompt", "banks"))


UTCP_APP = """import asyncio
from utcp_cli.cli_communication_protocol import CliCommunicationProtocol
from utcp_cli.cli_call_template import CliCallTemplate, CommandStep
from utcp.data.tool import Tool

def handle(body):
    template = CliCallTemplate(commands=[CommandStep(command="echo UTCP_ARG_message_UTCP_END")])
    proto = CliCommunicationProtocol()
    return asyncio.run(proto.call_tool(caller=None, tool_name="echo",
                                       tool_args={"message": body}, tool_call_template=template))
"""


def test_uninstall_from_image_guards_every_import_from_the_package():
    """The image uninstalls the whole top-level package, so every `utcp_cli.*`
    import is guarded, not only the sink's module; `utcp` (another package) is not
    (utcp-cli with the #56 recipe, 2026-10-22)."""
    from vexds.verify.feature_off import MESSAGE
    loc = _loc("CliCommunicationProtocol.call_tool", "utcp_cli.cli_communication_protocol")
    src, n = _apply_uninstall_from_image(UTCP_APP, loc)
    assert src.count("except ImportError:") == 2
    assert "\nfrom utcp.data.tool import Tool\n" in src            # not guarded
    assert n == 3                                                    # template, proto, the call
    ns: dict = {}
    stubbed = src.replace("from utcp_cli.", "from no_such_module_xyz.").replace(
        "from utcp.data.tool import Tool", "Tool = object")
    exec(compile(stubbed, "<cnp>", "exec"), ns)
    with pytest.raises(NotImplementedError, match=MESSAGE):
        ns["handle"]("hi")


def test_uninstall_from_image_refuses_a_package_use_at_startup():
    app = UTCP_APP.replace("def handle(body):\n    template = ",
                           "TEMPLATE = ").replace("\n    proto = ", "\n\ndef handle(body):\n    proto = ")
    with pytest.raises(ValueError, match="at module level call .* or use `utcp_cli`"):
        _apply_uninstall_from_image(
            app, _loc("CliCommunicationProtocol.call_tool", "utcp_cli.cli_communication_protocol"))


def test_uninstall_from_image_refuses_a_manifest_that_does_not_declare_l(tmp_path):
    seed = _seed(tmp_path, "taint_style", "CWE-94", "banks.Prompt", "banks", "pkg:pypi/banks")
    spec = MutationSpec(id="cnp", description="x",
                        target_justification=VexJustification.component_not_present)
    with pytest.raises(ValueError, match="does not declare"):
        apply_mutation(BANKS_WRAPPER, spec, seed, manifest=drop_from_manifest(MANIFEST, "banks"))
    with pytest.raises(ValueError, match="does not declare"):
        apply_mutation(BANKS_WRAPPER, spec, seed)        # no manifest at all


def test_uninstall_from_image_guards_a_header_use_with_its_whole_statement():
    """`except yaml.YAMLError:` and `for x in Prompt(...)` use the absent library in
    a header: the whole statement is guarded (#57 review, point 6)."""
    from vexds.verify.feature_off import MESSAGE
    app = ("import yaml\n\ndef h(body):\n    try:\n        data = yaml.load(body)\n"
           "    except yaml.YAMLError:\n        data = None\n    return data\n")
    src, n = _apply_uninstall_from_image(app, _loc("yaml.load", "yaml"))
    assert n == 2                       # the load line, then the whole try
    ns: dict = {}
    exec(compile(src.replace("import yaml\n", "import no_such_module_xyz\n", 1), "<cnp>", "exec"), ns)
    with pytest.raises(NotImplementedError, match=MESSAGE):
        ns["h"]("a: 1")


def test_uninstall_from_image_refuses_a_class_base_from_the_package():
    app = "import yaml\n\nclass Conf(yaml.YAMLObject):\n    pass\n\ndef h(b):\n    return yaml.load(b)\n"
    with pytest.raises(ValueError, match="at module level"):
        _apply_uninstall_from_image(app, _loc("yaml.load", "yaml"))
