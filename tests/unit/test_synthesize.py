"""synthesize(): one model call, one target (build/synth.py).

The model call is replaced by canned responses, so these run offline. They pin
what the pipeline relies on: what a usable response looks like, what is rejected
as a failed attempt, and what provenance each target carries.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from vexds.build import synth
from vexds.build.synth import (
    PROMPT_IDS, PROMPT_VERSIONS, SynthResult, TargetProvenance, read_app_dir, synthesize)
from vexds.spec.models import Seed, load_seed

REPO = Path(__file__).resolve().parents[2]
SEEDS = REPO / "datasets"


def _seed(rel: str) -> Seed:
    return load_seed(SEEDS / rel)


DIRECT = "paper10-direct/spec/seeds/pyyaml-cve-2020-14343"
TRANSITIVE = "paper10/spec/seeds/banks-cve-2026-44209-transitive"
CLI = REPO / "tests/fixtures/seeds/pyyaml_cli_stdin_cve_2020_14343.yaml"


_LAST: dict = {}


def _canned_messages(_result=None):
    return _LAST["messages"]


def _canned(monkeypatch, payload):
    """Replace the model call with a canned response; records the messages."""
    seen = {}

    def fake(messages, model, max_tokens=synth.APP_MAX_TOKENS):
        seen["messages"] = _LAST["messages"] = messages
        seen["max_tokens"] = max_tokens
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        return raw, "openai", model or "test-model", 11, 7

    monkeypatch.setattr(synth, "_chat", fake)
    return seen


def test_app_target_returns_app_files_and_its_own_provenance(monkeypatch):
    _canned(monkeypatch, {"app_py": "import yaml\n"})
    r = synthesize(_seed(DIRECT), "app")
    assert r.app_files == {"app.py": "import yaml\n"} and r.app_py == "import yaml\n"
    assert r.poc_py is None and r.targets == frozenset({"app"})
    tp = r.per_target["app"]
    assert tp.prompt_id == PROMPT_IDS["app"] == "rho_app_v1"
    assert (tp.model, tp.backend, tp.prompt_tokens, tp.completion_tokens) == (
        "test-model", "openai", 11, 7)
    sent = _canned_messages(r)
    assert r.provenance() == {"app": {
        "prompt_id": "rho_app_v1", "model": "test-model", "version": PROMPT_VERSIONS["app"],
        "prompt_sha": synth.prompt_sha("test-model", sent), "temperature": 0.2}}


def test_transitive_app_needs_a_wrapper(monkeypatch):
    _canned(monkeypatch, {"app_py": "x = 1\n"})
    with pytest.raises(ValueError, match="wrapper_files"):
        synthesize(_seed(TRANSITIVE), "app")


def test_transitive_app_collects_wrapper_files(monkeypatch):
    _canned(monkeypatch, {"app_py": "x = 1\n",
                          "wrapper_files": {"/prompt_service/__init__.py": "y = 2\n"}})
    r = synthesize(_seed(TRANSITIVE), "app")
    assert set(r.app_files) == {"app.py", "prompt_service/__init__.py"}


@pytest.mark.parametrize("name", [
    "../escape.py", "pkg/../../escape.py", "/../escape.py", "pkg//x.py", "",
    "..\\escape.py", "C:/escape.py",
])
def test_a_wrapper_file_name_cannot_leave_the_app_dir(monkeypatch, name):
    """PR #33 review: the names come from the model and are written on the host."""
    _canned(monkeypatch, {"app_py": "x = 1\n", "wrapper_files": {name: "y = 2\n"}})
    with pytest.raises(ValueError, match="unsafe file name"):
        synthesize(_seed(TRANSITIVE), "app")


@pytest.mark.parametrize("name,kept", [
    ("pkg/__init__.py", "pkg/__init__.py"), ("/pkg/a.py", "pkg/a.py"), ("./pkg/b.py", "pkg/b.py"),
])
def test_safe_relpath_keeps_ordinary_names(name, kept):
    assert synth.safe_relpath(name) == kept


def test_a_wrapper_may_not_redefine_app_py(monkeypatch):
    _canned(monkeypatch, {"app_py": "x = 1\n", "wrapper_files": {"app.py": "z = 3\n"}})
    with pytest.raises(ValueError, match="app.py"):
        synthesize(_seed(TRANSITIVE), "app")


@pytest.mark.parametrize("bad", [{"app_py": "def (:\n"}, {"app_py": ""}, {}])
def test_an_unusable_app_is_a_failed_attempt(monkeypatch, bad):
    _canned(monkeypatch, bad)
    with pytest.raises(ValueError):
        synthesize(_seed(DIRECT), "app")


def test_poc_target_reads_the_given_app_and_returns_a_script(monkeypatch):
    seen = _canned(monkeypatch, {"poc_py": "print('hi')\n"})
    app = SynthResult(app_files={"app.py": "# THE-APP-SOURCE\n"})
    r = synthesize(_seed(DIRECT), "poc", given=app)
    assert r.poc_py == "print('hi')\n" and r.poc_kind == "script"
    assert r.app_files is None and r.targets == frozenset({"poc"})
    assert r.per_target["poc"].prompt_id == "rho_poc_v1"
    assert "THE-APP-SOURCE" in "\n".join(m["content"] for m in seen["messages"])


def test_poc_target_without_an_app_is_refused(monkeypatch):
    _canned(monkeypatch, {"poc_py": "x = 1\n"})
    with pytest.raises(ValueError, match="given"):
        synthesize(_seed(DIRECT), "poc")


def test_poc_must_be_python(monkeypatch):
    _canned(monkeypatch, {"poc_py": "this is ( not python"})
    with pytest.raises(ValueError, match="poc_py"):
        synthesize(_seed(DIRECT), "poc", given={"app.py": "x = 1\n"})


def test_poc_for_a_cli_seed_gets_the_builder_role_prompt(monkeypatch):
    seen = _canned(monkeypatch, {"poc_py": "print('payload')\n"})
    seed = Seed.model_validate(yaml.safe_load(CLI.read_text()))
    r = synthesize(seed, "poc", given={"app.py": "x = 1\n"})
    assert r.poc_py == "print('payload')\n"
    text = "\n".join(m["content"] for m in seen["messages"])
    assert "YOU DO NOT REACH THE APP" in text and "PRINTS the exploit payload" in text


def test_unknown_target_is_refused():
    with pytest.raises(ValueError):
        synthesize(_seed(DIRECT), "both")


def test_with_poc_joins_app_and_poc():
    app = SynthResult(app_files={"app.py": "a\n"},
                      per_target={"app": TargetProvenance("rho_app_v1", "m1", "openai")})
    poc = SynthResult(poc_py="p\n",
                      per_target={"poc": TargetProvenance("rho_poc_v1", "m2", "azure")})
    both = app.with_poc(poc)
    assert both.app_py == "a\n" and both.poc_py == "p\n"
    assert both.targets == frozenset({"app", "poc"})
    assert both.provenance() == {"app": {"prompt_id": "rho_app_v1", "model": "m1"},
                                 "poc": {"prompt_id": "rho_poc_v1", "model": "m2"}}
    assert both.model == "m1" and both.backend == "openai"   # the DB run row: app first


def test_staged_is_a_marker_and_reused_carries_the_record():
    """2026-12-03 (carry-provenance): a reused target is the record its source build
    wrote, unchanged, or null fields when that build kept none; never a marker."""
    assert TargetProvenance.staged().to_sample() == {"prompt_id": "staged", "model": None}
    rec = {"prompt_id": "rho_poc_v1", "model": "m", "version": 7, "prompt_sha": "ab",
           "temperature": None}
    assert TargetProvenance.reused(rec).to_sample() == rec
    assert TargetProvenance.reused(None).to_sample() == {
        "prompt_id": None, "model": None, "version": None, "prompt_sha": None, "temperature": None}
    assert TargetProvenance.reused({"prompt_id": "staged", "model": None}).to_sample() == \
        {"prompt_id": "staged", "model": None}


def test_read_app_dir_skips_exploit_scripts_and_build_inputs(tmp_path):
    (tmp_path / "app.py").write_text("a\n")
    (tmp_path / "poc.py").write_text("exploit\n")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("m\n")
    (tmp_path / "setup.py").write_text("build\n")
    (tmp_path / "requirements.lock").write_text("x==1\n")
    assert read_app_dir(tmp_path) == {"app.py": "a\n", "pkg/__init__.py": "m\n"}


def test_read_app_dir_needs_an_app(tmp_path):
    (tmp_path / "other.py").write_text("x\n")
    with pytest.raises(ValueError, match="app.py"):
        read_app_dir(tmp_path)


# ---- P11 / P13: one provenance record shape, temperature on both backends -----


def test_prompt_sha_is_the_shared_recipe():
    import hashlib
    msgs = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]
    assert synth.prompt_sha("m", msgs) == hashlib.sha256(b"m\nS\nU").hexdigest()[:16]


@pytest.mark.parametrize("env,backend,sent", [
    (None, "anthropic_foundry", None),      # unset: Foundry sends none (its default)
    (None, "openai", 0.2),                  # unset: the OpenAI path keeps its 0.2
    (None, "azure", 0.2),
    ("0", "anthropic_foundry", 0.0),        # set: the same value on every backend
    ("0", "openai", 0.0),
    ("0.7", "azure", 0.7),
])
def test_one_temperature_setting_for_every_backend(monkeypatch, env, backend, sent):
    if env is None:
        monkeypatch.delenv(synth.TEMPERATURE_ENV, raising=False)
    else:
        monkeypatch.setenv(synth.TEMPERATURE_ENV, env)
    assert synth.synth_temperature(backend) == sent


def test_an_unsent_temperature_is_recorded_as_the_backend_default():
    tp = TargetProvenance("rho_app_v1", "m", "anthropic_foundry", version=1,
                          prompt_sha="x" * 16, temperature=None)
    assert tp.to_sample()["temperature"] is None            # not sent


def test_markers_carry_no_call_fields():
    assert TargetProvenance.staged().to_sample() == {"prompt_id": "staged", "model": None}


def test_the_foundry_call_sends_the_setting(monkeypatch):
    """The value recorded is the value sent: the Foundry call gets it as a kwarg."""
    sent = {}

    class _Msgs:
        def create(self, **kw):
            sent.update(kw)
            from types import SimpleNamespace as NS
            return NS(content=[NS(type="text", text="{}")], usage=None)

    class _Client:
        messages = _Msgs()

    monkeypatch.setattr(synth, "_client", lambda: (_Client(), "anthropic_foundry", "m"))
    monkeypatch.setenv(synth.TEMPERATURE_ENV, "0")
    synth._chat([{"role": "system", "content": "s"}, {"role": "user", "content": "u"}], None)
    assert sent["temperature"] == 0.0
    monkeypatch.delenv(synth.TEMPERATURE_ENV)
    sent.clear()
    synth._chat([{"role": "system", "content": "s"}, {"role": "user", "content": "u"}], None)
    assert "temperature" not in sent


@pytest.mark.parametrize("raw", [
    # #63: reasoning with braces of its own before the JSON object
    'The URL `{u}/x` and a template `{{i}}` are rendered here.\n{"poc_py": "print(1)\\n"}',
    'Plan: {"step": 1} first.\n```json\n{"poc_py": "print(1)\\n"}\n```',
    '{"poc_py": "print(1)\\n"} and some prose after it',
])
def test_the_answer_is_found_after_braces_in_the_reasoning(raw):
    assert synth._extract_json_object(raw, key="poc_py") == {"poc_py": "print(1)\n"}


def test_a_keyed_example_in_the_reasoning_does_not_win_over_the_answer():
    """#67 review: the real (multi-file) answer comes after an example in the prose."""
    raw = ('For example: {"app_py": "stub"}\n'
           '{"app_py": "REAL", "wrapper_files": {"w.py": "x = 1\\n"}}')
    assert synth._extract_json_object(raw, key="app_py")["app_py"] == "REAL"


def test_a_wrapped_answer_is_an_error_not_its_inner_object():
    with pytest.raises(ValueError, match="no JSON object with 'poc_py'"):
        synth._extract_json_object('{"result": {"poc_py": "x", "notes": "y"}}', key="poc_py")


def test_an_answer_without_the_key_or_without_json_is_an_error():
    with pytest.raises(ValueError, match="no JSON object with 'poc_py'"):
        synth._extract_json_object('{"app_py": "x"}', key="poc_py")
    with pytest.raises(ValueError, match="could not parse JSON object"):
        synth._extract_json_object("{not json at all")
    with pytest.raises(ValueError, match="no JSON object found"):
        synth._extract_json_object("no braces")


def test_the_poc_gets_a_larger_answer_cap(monkeypatch):
    """#63: real-app PoC answers ran into 8,000 tokens."""
    seen = _canned(monkeypatch, {"poc_py": "print(1)\n"})
    synth.synthesize(_seed(DIRECT), synth.TARGET_POC, given={"app.py": "print(0)\n"})
    assert seen["max_tokens"] == synth.POC_MAX_TOKENS > synth.APP_MAX_TOKENS


def test_the_app_keeps_the_app_answer_cap(monkeypatch):
    seen = _canned(monkeypatch, 'Reasoning {"poc_py": "no"}\n{"app_py": "x = 1\\n"}')
    r = synthesize(_seed(DIRECT), synth.TARGET_APP)
    assert seen["max_tokens"] == synth.APP_MAX_TOKENS and r.app_py == "x = 1\n"


def _openai_client(monkeypatch, content):
    """A stand-in OpenAI-path client that records what `_chat` sends."""
    from types import SimpleNamespace as NS
    sent = {}

    class _Completions:
        def create(self, **kw):
            sent.update(kw)
            return NS(choices=[NS(message=NS(content=content))],
                      usage=NS(prompt_tokens=3, completion_tokens=4))

    client = NS(chat=NS(completions=_Completions()))
    monkeypatch.setattr(synth, "_client", lambda: (client, "openai", "m"))
    return sent


def test_the_openai_path_sends_the_answer_cap(monkeypatch):
    """DeepSeek through the LiteLLM proxy (#193): the cap is sent on the OpenAI
    path too, not only to Anthropic."""
    sent = _openai_client(monkeypatch, "{}")
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    synth._chat(msgs, None, max_tokens=synth.POC_MAX_TOKENS)
    assert sent["max_tokens"] == synth.POC_MAX_TOKENS
    synth._chat(msgs, None)
    assert sent["max_tokens"] == synth.APP_MAX_TOKENS


def test_a_leading_think_block_is_dropped_before_parsing(monkeypatch):
    """The reasoning's own braces never reach the JSON parser."""
    raw = '<think>\nmaybe {"poc_py": "wrong"} or {broken\n</think>\n{"poc_py": "print(1)\\n"}'
    _openai_client(monkeypatch, raw)
    text, *_ = synth._chat([{"role": "system", "content": "s"},
                            {"role": "user", "content": "u"}], None)
    assert text == '{"poc_py": "print(1)\\n"}'
    assert synth._extract_json_object(text, key="poc_py") == {"poc_py": "print(1)\n"}


@pytest.mark.parametrize("raw, kept", [
    ("<think>a</think>answer", "answer"),
    ("  \n<think>\nx\ny\n</think>\n\n{}", "{}"),
    ("no think block", "no think block"),
    ("text <think>a</think> later", "text <think>a</think> later"),   # not leading
    ("<think>never closed {", "<think>never closed {"),               # not closed
])
def test_strip_think_removes_only_a_leading_closed_block(raw, kept):
    assert synth.strip_think(raw) == kept
