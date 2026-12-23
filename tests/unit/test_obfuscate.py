"""P11: the obfuscators rename bindings (libcst scope analysis), not spellings, and
every obfuscation passes a rename-back check before it is emitted.

The string-based passes broke real twins (2026-11, nat-smoke):
  plagiarism-detection: `signal.signal(signal.SIGTERM, ...)` became
    `signal_<h>.signal_<h>(signal_<h>.SIGTERM, ...)` (alias_imports);
  openml.org: a function local `server` renamed the module-level
    `from server.extensions import argon2` (rename_locals), and
    `datetime.datetime.now()` became `datetime_<h>.datetime_<h>.now()`.
"""
from __future__ import annotations

import pytest

from vexds.build import obfuscate
from vexds.build.obfuscate import (ObfuscationRefused, _deterministic_alias, apply_obfuscator,
                                   check_rename_back)

SALT = "vexds-20261111-b63651"


def _alias(name: str) -> str:
    return _deterministic_alias(name, SALT)


def _run(source: str) -> dict:
    ns: dict = {"__name__": "obf_test"}
    exec(compile(source, "<obf>", "exec"), ns)  # noqa: S102 - the test's own snippets
    return ns


def _alias_imports(source: str) -> str:
    return apply_obfuscator(source, "alias_imports", salt=SALT).new_source


def _rename_locals(source: str, preserve=None) -> str:
    return apply_obfuscator(source, "rename_locals", salt=SALT, preserve=preserve).new_source


# --------------------------------------------------------------------------
# alias_imports
# --------------------------------------------------------------------------


def test_alias_imports_keeps_an_attribute_named_like_the_module():
    """plagiarism-detection: the module's own `signal` member stayed `signal`."""
    src = ("import signal\n"
           "signal.signal(signal.SIGTERM, signal.getsignal(signal.SIGTERM))\n")
    s = _alias("signal")
    out = _alias_imports(src)
    assert out == (f"import signal as {s}\n"
                   f"{s}.signal({s}.SIGTERM, {s}.getsignal({s}.SIGTERM))\n")
    _run(out)


@pytest.mark.parametrize("src,expect", [
    ("import time\nt = time.time()\n", "{a}.time()"),
    ("import datetime\nnow = datetime.datetime.now()\n", "{a}.datetime.now()"),
])
def test_alias_imports_keeps_members_time_and_datetime(src, expect):
    mod = src.split()[1]
    out = _alias_imports(src)
    assert expect.format(a=_alias(mod)) in out
    _run(out)


def test_alias_imports_keeps_a_keyword_label_named_like_the_module():
    src = ("import time\n"
           "def f(time=0):\n"
           "    return time\n"
           "r = f(time=time.monotonic() * 0 + 1)\n")
    a = _alias("time")
    out = _alias_imports(src)
    # the label and the parameter (a local binding of its own) keep `time`
    assert f"r = f(time={a}.monotonic() * 0 + 1)" in out
    assert "def f(time=0):\n    return time\n" in out
    assert _run(out)["r"] == 1


def test_alias_imports_leaves_a_function_local_that_shadows_the_module():
    src = ("import json\n"
           "def f():\n"
           "    json = {'k': 1}\n"
           "    return json['k']\n"
           "out = json.dumps(f())\n")
    a = _alias("json")
    out = _alias_imports(src)
    assert "    json = {'k': 1}\n    return json['k']\n" in out
    assert f"out = {a}.dumps(f())" in out
    assert _run(out)["out"] == "1"


def test_alias_imports_leaves_from_imports_of_the_same_package():
    src = ("import os\n"
           "from os.path import join\n"
           "import os.path\n"
           "p = os.path.join('a', join('b', 'c'))\n")
    a = _alias("os")
    out = _alias_imports(src)
    assert out == (f"import os as {a}\n"
                   "from os.path import join\n"
                   "import os.path\n"
                   f"p = {a}.path.join('a', join('b', 'c'))\n")
    assert _run(out)["p"] == "a/b/c"


def test_alias_imports_skips_a_module_bound_otherwise_too():
    """`import yaml` with a module-level `yaml = None` fallback: both bind `yaml`."""
    src = ("try:\n    import json\nexcept ImportError:\n    json = None\n"
           "import json\nx = json\n")
    assert _alias_imports(src) == src


def test_alias_imports_still_rewrites_bare_references_in_functions():
    src = "import yaml\ndef get_loader():\n    return yaml\nresult = yaml.load\n"
    a = _alias("yaml")
    assert _alias_imports(src) == (f"import yaml as {a}\ndef get_loader():\n    return {a}\n"
                                   f"result = {a}.load\n")


def test_alias_imports_skips_a_module_rebound_by_a_walrus_in_a_comprehension():
    """PEP 572: `(json := 7)` in a comprehension binds the module-level `json`;
    libcst puts it in the comprehension's scope, so aliasing `json` would leave the
    walrus behind and `result` would become the module instead of 7."""
    src = "import json\n[(json := 7) for _ in range(1)]\nresult = json\nprint(result)\n"
    for salt in (SALT, "s"):
        out = apply_obfuscator(src, "alias_imports", salt=salt).new_source
        assert out == src
    assert _run(src.replace("print(result)\n", ""))["result"] == 7


# --------------------------------------------------------------------------
# rename_locals
# --------------------------------------------------------------------------


def test_rename_locals_leaves_a_module_import_named_like_a_local():
    """openml.org: the local `server` renamed `from server.extensions import ...`."""
    src = ("from server.extensions import argon2\n"
           "def start(port):\n"
           "    server = make(port)\n"
           "    server.serve()\n")
    out = _rename_locals(src)
    s = _alias("server")
    assert out == ("from server.extensions import argon2\n"
                   "def start(port):\n"
                   f"    {s} = make(port)\n"
                   f"    {s}.serve()\n")


def test_rename_locals_skips_global_and_nonlocal_names():
    src = ("counter = 0\n"
           "def bump():\n"
           "    global counter\n"
           "    counter = counter + 1\n"
           "def outer():\n"
           "    total = 0\n"
           "    def add(n):\n"
           "        nonlocal total\n"
           "        total = total + n\n"
           "    add(2)\n"
           "    return total\n"
           "bump()\n"
           "r = outer()\n")
    out = _rename_locals(src)
    assert "global counter\n    counter = counter + 1\n" in out
    assert "    total = 0\n" in out and "nonlocal total\n" in out
    assert "def add(n):" in out and "total = total + n" in out
    ns = _run(out)
    assert ns["counter"] == 1 and ns["r"] == 2


def test_rename_locals_leaves_a_module_name_equal_to_a_local_elsewhere():
    src = ("data = [1]\n"
           "def f():\n"
           "    data = 2\n"
           "    return data\n"
           "def g():\n"
           "    return data\n"
           "r = (f(), g())\n")
    d = _alias("data")
    out = _rename_locals(src)
    assert out == ("data = [1]\n"
                   "def f():\n"
                   f"    {d} = 2\n"
                   f"    return {d}\n"
                   "def g():\n"
                   "    return data\n"
                   "r = (f(), g())\n")
    assert _run(out)["r"] == (2, [1])


def test_rename_locals_keeps_a_keyword_label_equal_to_a_local():
    src = "def f():\n    sep = 0\n    return '-'.join(['a', 'b']) if sep else dict(sep=sep)\nr = f()\n"
    s = _alias("sep")
    out = _rename_locals(src)
    assert f"dict(sep={s})" in out
    assert _run(out)["r"] == {"sep": 0}


def test_rename_locals_keeps_the_sink_receiver():
    src = "def fetch(make):\n    client = make()\n    url = '/x'\n    return client.get(url)\n"
    u = _alias("url")
    assert _rename_locals(src, preserve={"client"}) == (
        f"def fetch(make):\n    client = make()\n    {u} = '/x'\n    return client.get({u})\n")


def test_rename_locals_renames_every_binding_of_a_renamed_local():
    """A `for` target of a renamed local is the same binding and must follow."""
    src = ("def f(items):\n"
           "    x = 0\n"
           "    for x in items:\n"
           "        pass\n"
           "    return [x for _ in items]\n"
           "r = f([1, 2])\n")
    out = _rename_locals(src)
    x = _alias("x")
    assert f"for {x} in" in out and f"return [{x} for _ in" in out
    assert _run(out)["r"] == [2, 2]


def test_rename_locals_skips_a_function_that_reads_its_locals_by_name():
    src = ("def f():\n    x = 1\n    return eval('x')\n"
           "def g():\n    y = 2\n    return locals()['y']\n"
           "def h():\n    z = 3\n    return z\n"
           "r = (f(), g(), h())\n")
    out = _rename_locals(src)
    assert "def f():\n    x = 1\n    return eval('x')\n" in out
    assert "def g():\n    y = 2\n    return locals()['y']\n" in out
    z = _alias("z")
    assert f"def h():\n    {z} = 3\n    return {z}\n" in out
    assert _run(out)["r"] == (1, 2, 3)


def test_rename_locals_keeps_names_that_are_not_variable_references():
    src = ("import yaml\n\n\n"
           "class Handler:\n"
           "    def load(self, load):\n"
           "        data = yaml.load(load, Loader=yaml.Loader)\n"
           "        return data.read()\n")
    out = _rename_locals(src)
    d = _alias("data")
    assert out == ("import yaml\n\n\n"
                   "class Handler:\n"
                   "    def load(self, load):\n"
                   f"        {d} = yaml.load(load, Loader=yaml.Loader)\n"
                   f"        return {d}.read()\n")


# Parameters are never renamed (Copilot on #142; Jawed 2026-11-17, option (a)):
# a keyword caller, or a framework calling a handler by keyword, would break.


def test_rename_locals_keeps_a_parameter_a_keyword_caller_names():
    src = "def f(value):\n    return value\nr = f(value=1)\n"
    out = _rename_locals(src)
    assert out == src
    assert _run(out)["r"] == 1


def test_rename_locals_keeps_a_parameter_reassigned_in_the_body():
    """`value = ...` in the body is the parameter's binding, not a new local."""
    src = ("def f(value, n=0):\n"
           "    value = value * 2\n"
           "    out = value + n\n"
           "    return out\n"
           "r = f(value=3, n=1)\n")
    o = _alias("out")
    out = _rename_locals(src)
    assert out == ("def f(value, n=0):\n"
                   "    value = value * 2\n"
                   f"    {o} = value + n\n"
                   f"    return {o}\n"
                   "r = f(value=3, n=1)\n")
    assert _run(out)["r"] == 7


def test_rename_locals_keeps_a_decorated_handler_parameter():
    """Flask calls `hello(name=...)` with the URL variable as a keyword."""
    src = ("routes = {}\n"
           "def route(path):\n"
           "    def wrap(fn):\n"
           "        routes[path] = fn\n"
           "        return fn\n"
           "    return wrap\n"
           "@route('/hello/<name>')\n"
           "def hello(name):\n"
           "    greeting = 'hi ' + name\n"
           "    return greeting\n"
           "r = routes['/hello/<name>'](**{'name': 'bob'})\n")
    out = _rename_locals(src)
    assert "def hello(name):\n" in out and "'hi ' + name\n" in out
    assert "def route(path):\n" in out and "def wrap(fn):\n" in out
    assert f"    {_alias('greeting')} = 'hi ' + name\n" in out
    assert _run(out)["r"] == "hi bob"


def test_rename_locals_keeps_lambda_parameters():
    src = "def f():\n    g = lambda x: x + 1\n    return g(x=1)\nr = f()\n"
    g = _alias("g")
    out = _rename_locals(src)
    assert out == f"def f():\n    {g} = lambda x: x + 1\n    return {g}(x=1)\nr = f()\n"
    assert _run(out)["r"] == 2


# --------------------------------------------------------------------------
# rename-back check
# --------------------------------------------------------------------------


def test_the_check_accepts_a_correct_rename():
    src = "import signal\nsignal.signal(signal.SIGTERM, None)\n"
    r = apply_obfuscator(src, "alias_imports", salt=SALT)
    assert r.renames == {_alias("signal"): "signal"}
    check_rename_back(src, r.new_source, r.renames, "alias_imports")


@pytest.mark.parametrize("obf_id,src,bad,why", [
    # the old alias_imports on plagiarism-detection's app.py
    ("alias_imports", "import signal\nsignal.signal(signal.SIGTERM, h)\n",
     "import signal as {signal}\n{signal}.{signal}({signal}.SIGTERM, h)\n", "line 2"),
    # the old alias_imports on openml.org's app.py
    ("alias_imports", "import datetime\nt = datetime.datetime.now()\n",
     "import datetime as {datetime}\nt = {datetime}.{datetime}.now()\n", "line 2"),
    # a keyword label renamed
    ("alias_imports", "import time\nf(time=time.time)\n",
     "import time as {time}\nf({time}={time}.time)\n", "line 2"),
    # the old rename_locals on openml.org's app.py
    ("rename_locals",
     "from server.extensions import argon2\ndef run():\n    server = 1\n    return server\n",
     "from {server}.extensions import argon2\ndef run():\n    {server} = 1\n    return {server}\n",
     "line 1"),
    # a def name renamed
    ("rename_locals", "def f(f):\n    return f\n", "def {f}({f}):\n    return {f}\n", "line 1"),
])
def test_the_check_refuses_the_old_broken_outputs(obf_id, src, bad, why):
    names = {"signal", "datetime", "time", "server", "f"}
    renames = {_alias(n): n for n in names}
    bad = bad.format(**{n: _alias(n) for n in names})
    with pytest.raises(ObfuscationRefused, match=why):
        check_rename_back(src, bad, renames, obf_id)


def test_the_check_refuses_an_alias_the_original_already_has():
    a = _alias("x")
    src = f"def f(x):\n    {a} = 1\n    return x\n"
    with pytest.raises(ObfuscationRefused, match="already occurs"):
        check_rename_back(src, src.replace("(x)", f"({a})").replace("return x", f"return {a}"),
                          {a: "x"}, "rename_locals")


def test_apply_obfuscator_runs_the_check(monkeypatch):
    """A rewrite that renamed an attribute member is refused, not returned."""
    def buggy(source, salt):
        a = _deterministic_alias("time", salt)
        return obfuscate.ObfuscationResult(
            source.replace("import time", f"import time as {a}").replace("time.time", f"{a}.{a}"),
            "alias_imports", "d", renames={a: "time"})
    monkeypatch.setitem(obfuscate._REGISTRY, "alias_imports", buggy)
    with pytest.raises(ObfuscationRefused):
        apply_obfuscator("import time\nt = time.time()\n", "alias_imports", salt=SALT)
    assert issubclass(ObfuscationRefused, ValueError)


# --------------------------------------------------------------------------
# build rule (build/run.py _emit_obfs): refused and not-runnable twins
# --------------------------------------------------------------------------


def _verdict(*, runnable: bool, ok: bool, infra_error: str | None = None):
    from vexds.verify.gate import VDynResult, VerdictBreakdown, VSpecResult, VStatResult
    return VerdictBreakdown(
        infra_error=infra_error,
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=VDynResult(ok=ok, location_reached=ok, side_effect_observed=ok, runnable=runnable,
                         server_exit_code=0 if runnable else 1, duration_s=0.1,
                         detail="dyn" if runnable else "program did not run", probes=[]))


def _emit(tmp_path, monkeypatch, *, refuse=False, runnable=True, ok=True, verdicts=None,
          no_code=False, fixed=None, justification=None, calls=None):
    """Run _emit_obfs on an affected parent with one fake obfuscator; returns
    (metrics entries, archived program kwargs, sample.json files, verify calls).
    `verdicts`, when given, are what successive verify() calls return. `no_code`: the
    refused rewrite carries no source. `fixed`: the fixed run's reading (ProbeResult),
    and the build's `--fixed-run` on; else off (the default, #186). `justification`: the source is a
    not_affected mutant of it instead. `calls` collects each verify() call's keyword
    arguments and each fixed run."""
    import json
    from types import SimpleNamespace
    from vexds.build import run
    from vexds.paths import REPO_ROOT
    from vexds.spec.models import VexStatus, load_seed
    seed = load_seed(REPO_ROOT / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml")

    def fake_obf(src, oid, **kw):
        if refuse:
            exc = ObfuscationRefused("rename-back: line 2 differs once renamed back: x")
            exc.new_source = None if no_code else src + "# bad\n"
            raise exc
        return SimpleNamespace(new_source=src + "# obf\n", obfuscator_id=oid, description="d")
    monkeypatch.setattr(run, "supported_obfuscators", lambda: ["alias_imports"])
    monkeypatch.setattr(run, "apply_obfuscator", fake_obf)
    verified = []
    queue = list(verdicts or [])
    calls = calls if calls is not None else []
    monkeypatch.setattr(run, "verify", lambda *a, **kw: verified.append(1) or calls.append(kw) or (
        queue.pop(0) if queue else _verdict(runnable=runnable, ok=ok)))
    if fixed is not None:
        monkeypatch.setattr(run, "fixed_run", lambda sb, sd: calls.append("fixed") or fixed)
    archived = []
    monkeypatch.setattr(run, "_archive_program", lambda *a, **kw: archived.append(kw))
    synth = SimpleNamespace(provenance=lambda: {"app": {"prompt_id": "staged", "model": None}},
                            poc_py=None)
    metrics: list = []
    status = VexStatus.affected if justification is None else VexStatus.not_affected
    run._emit_obfs(seed, None, "parent-id", "import yaml\n", None, status, justification,
                   tmp_path, synth, metrics, parent_benign="parent answer",
                   fixed_run_on=fixed is not None)
    samples = [json.loads(p.read_text()) for p in tmp_path.rglob("sample.json")]
    return metrics, archived, samples, verified


def _refused(cause):
    return {"rej_kind": "obf_refused", "rej_cause": cause, "rej_blamed": None, "rej_reused": False}


def test_a_refused_obfuscation_goes_to_d_rej_as_refused(tmp_path, monkeypatch):
    """P11 + the stores: a rewrite the rename-back check refuses is not a sample; its
    code goes to D_rej as `obf_refused` / `reversal_failed`, the reason as detail
    (Jawed, 2026-11-26; `_archive_program`, stubbed here, writes rejection.json)."""
    metrics, archived, samples, verified = _emit(tmp_path, monkeypatch, refuse=True)
    reason = "rename-back: line 2 differs once renamed back: x"
    assert metrics == [{"parent": "parent-id", "obfuscator": "alias_imports", "refused": reason}]
    assert samples == [] and verified == []
    (kw,) = archived
    assert (kw["store"], kw["source"], kw["transform"]) == ("D_rej", "import yaml\n# bad\n",
                                                            "alias_imports")
    assert (kw["rejection"], kw["detail"]) == (_refused("reversal_failed"), reason)
    assert not any(tmp_path.iterdir())                        # nothing beside the program


def test_a_refused_rewrite_with_no_code_stays_out_of_d_rej(tmp_path, monkeypatch):
    """Rule 3 (2026-11-26): only a candidate that produced a program is in D_rej."""
    metrics, archived, samples, _ = _emit(tmp_path, monkeypatch, refuse=True, no_code=True)
    assert metrics[0]["refused"].startswith("rename-back") and archived == [] and samples == []
    assert not any(tmp_path.iterdir())


def test_a_twin_whose_app_did_not_run_goes_to_d_rej_as_refused(tmp_path, monkeypatch):
    metrics, archived, samples, _ = _emit(tmp_path, monkeypatch, runnable=False, ok=False)
    (entry,) = metrics
    assert entry["refused"] == "not runnable" and entry["detail"] == "program did not run"
    assert "label_preserved" not in entry
    assert samples == [] and [kw["store"] for kw in archived] == ["D_rej"]
    assert (archived[0]["rejection"], archived[0]["detail"]) == \
        (_refused("not_runnable"), "not runnable: program did not run")


_DOCKER_FAIL = "docker verify failed: timeout (exit=None); stderr: ''"


def test_a_twin_whose_verify_errored_once_is_verified_again_and_kept(tmp_path, monkeypatch):
    """A Docker hiccup is not a broken rewrite: the same twin runs once more."""
    metrics, archived, samples, verified = _emit(tmp_path, monkeypatch, verdicts=[
        _verdict(runnable=False, ok=False, infra_error=_DOCKER_FAIL),
        _verdict(runnable=True, ok=True)])
    assert len(verified) == 2
    (entry,) = metrics
    assert entry["label_preserved"] is True and "refused" not in entry
    (sample,) = samples
    assert sample["vex"]["statements"][0]["status"] == "affected"
    assert len(archived) == 1


def test_a_twin_whose_verify_errored_twice_is_refused_as_infrastructure(tmp_path, monkeypatch):
    fail = _verdict(runnable=False, ok=False, infra_error=_DOCKER_FAIL)
    metrics, archived, samples, verified = _emit(tmp_path, monkeypatch, verdicts=[fail, fail])
    assert len(verified) == 2
    (entry,) = metrics
    assert entry["refused"] == "infrastructure error" and entry["detail"] == _DOCKER_FAIL
    assert set(entry) == {"parent", "obfuscator", "refused", "detail", "verify_s"}
    assert archived == [] and samples == []
    assert not any(tmp_path.iterdir())


def test_a_twin_that_did_not_run_without_infra_error_is_verified_once(tmp_path, monkeypatch):
    metrics, _, samples, verified = _emit(tmp_path, monkeypatch, runnable=False, ok=False)
    assert len(verified) == 1
    assert metrics[0]["refused"] == "not runnable" and samples == []


def _fixed(triggered: bool):
    from vexds.verify.probes.base import ProbeResult
    return ProbeResult(name="fixed_no_effect", family="rerun", triggered=triggered,
                       role="decides_affected", evidence={"fixed_version": "5.4"})


@pytest.mark.parametrize("triggered,state,status", [
    (True, "clean", "affected"),                  # no effect on the fixed version: kept
    (False, "fires", "affected"),                 # the effect also appears: recorded, kept (#186)
])
def test_an_affected_twin_gets_the_harmless_and_the_fixed_run(tmp_path, monkeypatch,
                                                              triggered, state, status):
    """2026-11-25-full-runs-and-vstat-rule: an affected twin gets the runs of its parent;
    the fixed run (with --fixed-run) is recorded only (#186)."""
    calls: list = []
    metrics, _, samples, _ = _emit(tmp_path, monkeypatch, fixed=_fixed(triggered), calls=calls)
    kw, fixed = calls
    assert kw["baseline"] is True and kw["parent_output"] == "parent answer"
    assert kw["expect_affected"] is True and kw["justification"] is None
    assert fixed == "fixed"
    (entry,) = metrics
    assert entry["fixed_run"] == state and entry["label_preserved"] is True
    (sample,) = samples
    assert sample["vex"]["statements"][0]["status"] == status


def test_an_affected_twin_gets_no_fixed_run_by_default(tmp_path, monkeypatch):
    """#186: the fixed-release run is off unless the build asks for it."""
    from vexds.build import run
    monkeypatch.setattr(run, "fixed_run", lambda *a: pytest.fail("the fixed run ran"))
    calls: list = []
    metrics, _, samples, _ = _emit(tmp_path, monkeypatch, calls=calls)
    (kw,) = calls
    (entry,) = metrics
    assert entry["fixed_run"] == "n/a" and entry["label_preserved"] is True
    assert samples[0]["vex"]["statements"][0]["status"] == "affected"


def test_a_not_affected_twin_gets_the_harmless_run_in_its_justifications_roles(tmp_path, monkeypatch):
    """The mutant's justification decides the twin's harmless run (here CNP: the component
    is measured absent by the twin itself, no reading inherited); no effect, so no fixed run."""
    from vexds.spec.models import VexJustification
    calls: list = []
    cnp = VexJustification.component_not_present
    metrics, _, _, _ = _emit(tmp_path, monkeypatch, fixed=_fixed(False), justification=cnp,
                             calls=calls)
    (kw,) = calls                                   # no "fixed" entry: the fixed run never ran
    assert kw["baseline"] is True and kw["parent_output"] == "parent answer"
    assert kw["expect_affected"] is False and kw["justification"] == cnp
    (entry,) = metrics
    assert entry["fixed_run"] == "n/a"


@pytest.mark.parametrize("verdicts,n_verify,written", [
    ("infra,ok", 2, True),          # a Docker hiccup, then a real verdict: kept
    ("infra,infra", 2, False),      # verify errored twice: skipped
    ("dead", 1, False),             # the app did not run: skipped, not re-verified
])
def test_vexds_run_retries_a_twin_once_on_an_infrastructure_error(
        tmp_path, monkeypatch, verdicts, n_verify, written):
    """`vexds run` (cli `_emit_obfuscations`) follows the same rule as _emit_obfs."""
    from types import SimpleNamespace
    from vexds import cli
    from vexds.paths import REPO_ROOT
    from vexds.spec.models import VexStatus, load_seed
    seed = load_seed(REPO_ROOT / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml")
    make = {"infra": lambda: _verdict(runnable=False, ok=False, infra_error=_DOCKER_FAIL),
            "ok": lambda: _verdict(runnable=True, ok=True),
            "dead": lambda: _verdict(runnable=False, ok=False)}
    queue = [make[k]() for k in verdicts.split(",")]
    monkeypatch.setattr(cli, "supported_obfuscators", lambda: ["alias_imports"])
    monkeypatch.setattr(cli, "apply_obfuscator", lambda src, oid, **kw: SimpleNamespace(
        new_source=src + "# obf\n", obfuscator_id=oid, description="d"))
    calls = []
    monkeypatch.setattr(cli, "verify", lambda *a, **kw: calls.append(1) or queue.pop(0))
    archived = []
    monkeypatch.setattr(cli, "_archive", lambda *a, **kw: archived.append(kw))
    synth = SimpleNamespace(provenance=lambda: {"app": {"prompt_id": "staged", "model": None}},
                            poc_py=None)
    cli._emit_obfuscations(seed=seed, sandbox=None, parent_sample_id="parent-id",
                           program_source="import yaml\n", poc_py=None,
                           status=VexStatus.affected, justification=None, synth=synth,
                           out_dir=tmp_path)
    assert len(calls) == n_verify
    assert bool(list(tmp_path.rglob("sample.json"))) is written
    assert bool(archived) is written


def test_a_runnable_twin_that_flips_the_label_is_still_under_investigation(tmp_path, monkeypatch):
    metrics, archived, samples, _ = _emit(tmp_path, monkeypatch, runnable=True, ok=False)
    (entry,) = metrics
    assert entry["label_preserved"] is False and "refused" not in entry
    (sample,) = samples
    assert sample["vex"]["statements"][0]["status"] == "under_investigation"
    assert sample["provenance"]["obfuscation"]["label_preserved"] is False
    (kw,) = archived
    assert (kw["store"], kw["rejection"]) == \
        ("D_rej", {"rej_kind": "obf_rejected", "rej_cause": "v_dyn", "rej_blamed": None, "rej_reused": False})


def test_refused_obfuscations_are_not_counted(tmp_path):
    """Not attempted, not preserved, not a disagreement, not a sample."""
    from vexds.build.run import aggregate, emitted_obfs
    obfs = [{"parent": "p", "obfuscator": "alias_imports", "label_preserved": True},
            {"parent": "p", "obfuscator": "rename_locals", "label_preserved": False},
            {"parent": "p", "obfuscator": "alias_imports", "refused": "rename-back: line 1"},
            {"parent": "q", "obfuscator": "rename_locals", "refused": "not runnable"},
            {"parent": "q", "obfuscator": "alias_imports", "refused": "infrastructure error"}]
    m = {"seed_id": "s", "wall_s": 1.0, "mutants": [], "obfuscations": obfs,
         "counts": {"disagreements": 1},
         "synth": {"n_attempts": 1, "admitted": True, "cost_usd": None,
                   "retries_to_first_affected": 0, "prompt_tokens": 0,
                   "completion_tokens": 0, "synth_wall_s": 0.0, "by_target": {}}}
    assert emitted_obfs(m) == obfs[:2]
    y = aggregate([m], None, None)
    assert y["yields"]["obf_attempted"] == 2 and y["yields"]["obf_refused"] == 3
    assert y["yields"]["Y_obf"] == 0.5
    assert y["N_total_samples"] == 1 + 2


@pytest.mark.parametrize("layout", ["old", "stores"])
def test_a_reused_build_gives_its_parent_id_as_the_obfuscation_salt(tmp_path, layout):
    """2026-11-25: with --reuse-app, a twin is salted with its parent's id in the reused
    build, read in either layout, so it is byte-identical to that build's twin."""
    import json
    from vexds.build import run
    seed_dir = tmp_path / "seed-x"
    lineage = seed_dir / ("D" if layout == "stores" else "") / "mut-vcniep_dead_guard"
    lineage.mkdir(parents=True)
    (lineage / "sample.json").write_text(json.dumps({"sample_id": "vexds-20261122-541595"}))
    assert run._reused_sample_id(tmp_path, "seed-x", "mut-vcniep_dead_guard") == "vexds-20261122-541595"
    assert run._reused_sample_id(tmp_path, "seed-x", "synth") is None      # nothing there
    assert run._reused_sample_id(None, "seed-x", "mut-vcniep_dead_guard") is None


def test_the_salt_reproduces_the_reused_builds_twin(tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace
    from vexds.build import run
    from vexds.paths import REPO_ROOT
    from vexds.spec.models import VexStatus, load_seed
    seed = load_seed(REPO_ROOT / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml")
    src = "import yaml\n\ndef handle(body):\n    data = yaml.load(body, Loader=yaml.Loader)\n    return str(data)\n"
    old = apply_obfuscator(src, "rename_locals", salt="vexds-20261122-old").new_source
    monkeypatch.setattr(run, "supported_obfuscators", lambda: ["rename_locals"])
    monkeypatch.setattr(run, "verify", lambda sb, sd, source, **kw: calls.append(source) or
                        _verdict(runnable=True, ok=True))
    monkeypatch.setattr(run, "_archive_program", lambda *a, **kw: None)
    synth = SimpleNamespace(provenance=lambda: {"app": {"prompt_id": "staged", "model": None}},
                            poc_py=None)
    calls: list = []
    run._emit_obfs(seed, None, "vexds-20261125-new", src, None, VexStatus.affected, None,
                   tmp_path, synth, [], salt="vexds-20261122-old")
    assert calls == [old]
    (sample,) = [json.loads(p.read_text()) for p in tmp_path.rglob("sample.json")]
    assert sample["provenance"]["obfuscation"]["salt"] == "vexds-20261122-old"
    assert sample["provenance"]["obfuscation"]["parent_sample_id"] == "vexds-20261125-new"
