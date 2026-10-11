"""Tests for synth.py backend selection (Azure vs OpenAI).

These tests exercise the env-var-driven backend dispatch in `_client()`
and the empty-deployment guard in `synthesize()`. They do NOT make any
network calls: the OpenAI/AzureOpenAI client constructors are
lazy-validating (they store credentials without contacting the
provider), so instantiating them with fake values is safe.

We use pytest's `monkeypatch` to manipulate the environment per-test
so the suite does not leak state across tests or pollute the user's
real .env.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from openai import AzureOpenAI, OpenAI

from vexds.build.synth import DEFAULT_MODEL, _client, synthesize
from vexds.spec.models import load_seed

from pathlib import Path
HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
SEED_PATH = REPO_ROOT / "tests" / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"


# All synth-env vars the tests should be able to control. Listed here so
# each test can clear the full set before configuring just what it needs.
_SYNTH_ENV_VARS = (
    "AZURE_OPENAI_ENDPOINT",
    "AZURE_OPENAI_API_KEY",
    "AZURE_OPENAI_DEPLOYMENT",
    "AZURE_OPENAI_API_VERSION",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "VEXDS_SYNTH_MODEL",
    # Cleared too: a repo-root .env (present on a machine set up for live runs)
    # loads these at import, and the Foundry backend takes precedence, so a test
    # that expects Azure/OpenAI/no-creds selection must control them as well.
    "ANTHROPIC_FOUNDRY_API_KEY",
    "ANTHROPIC_FOUNDRY_RESOURCE",
    "VEXDS_ANTHROPIC_MODEL",
    "ANTHROPIC_DEFAULT_OPUS_MODEL",
)


def _clear_synth_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _SYNTH_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


# ---- _client() backend selection --------------------------------------


def test_client_picks_azure_when_endpoint_and_key_set(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_synth_env(monkeypatch)
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "https://test.openai.azure.com")
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "fake-key")
    monkeypatch.setenv("AZURE_OPENAI_DEPLOYMENT", "my-deployment")

    client, backend, default_id = _client()
    assert backend == "azure"
    assert default_id == "my-deployment"
    assert isinstance(client, AzureOpenAI)


def test_client_azure_default_id_may_be_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: _client() must NOT raise when AZURE_OPENAI_DEPLOYMENT is
    unset; the override path in synthesize(..., model=...) needs an empty
    default_id so the caller's override applies. See the Copilot review
    finding fixed in this commit."""
    _clear_synth_env(monkeypatch)
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "https://test.openai.azure.com")
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "fake-key")
    # Deliberately NOT setting AZURE_OPENAI_DEPLOYMENT.

    client, backend, default_id = _client()
    assert backend == "azure"
    assert default_id == ""
    assert isinstance(client, AzureOpenAI)


def test_client_picks_openai_when_only_openai_key_set(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_synth_env(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "fake-key")

    client, backend, default_id = _client()
    assert backend == "openai"
    assert default_id == DEFAULT_MODEL
    assert isinstance(client, OpenAI)


def test_client_picks_openai_model_override_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_synth_env(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "fake-key")
    monkeypatch.setenv("VEXDS_SYNTH_MODEL", "gpt-4-custom")

    _, backend, default_id = _client()
    assert backend == "openai"
    assert default_id == "gpt-4-custom"


def test_client_raises_when_no_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_synth_env(monkeypatch)

    with pytest.raises(RuntimeError, match="No LLM credentials"):
        _client()


def test_client_azure_takes_precedence_over_openai(monkeypatch: pytest.MonkeyPatch) -> None:
    """If both backends' env vars are populated, Azure wins (documented in
    .env.example and README)."""
    _clear_synth_env(monkeypatch)
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "https://test.openai.azure.com")
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "azure-key")
    monkeypatch.setenv("AZURE_OPENAI_DEPLOYMENT", "azure-dep")
    monkeypatch.setenv("OPENAI_API_KEY", "openai-key")

    _, backend, default_id = _client()
    assert backend == "azure"
    assert default_id == "azure-dep"


# ---- synthesize() empty-id guard ---------------------------------------


def test_synthesize_raises_when_no_model_id_available(monkeypatch: pytest.MonkeyPatch) -> None:
    """If Azure is configured but AZURE_OPENAI_DEPLOYMENT is empty AND
    the caller passes no model= override, synthesize must raise BEFORE
    issuing any API call.
    """
    _clear_synth_env(monkeypatch)
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "https://test.openai.azure.com")
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "fake-key")
    # No AZURE_OPENAI_DEPLOYMENT, no model= override below.

    seed = load_seed(SEED_PATH)
    with pytest.raises(RuntimeError, match="No model/deployment id"):
        synthesize(seed, "app")


def test_synthesize_uses_model_override_when_deployment_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    """The override path that was previously unreachable: with Azure
    configured but DEPLOYMENT unset, synthesize(..., model='X') should pass
    'X' through to the API call rather than raising in _client()."""
    _clear_synth_env(monkeypatch)
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "https://test.openai.azure.com")
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "fake-key")

    seed = load_seed(SEED_PATH)
    # Mock the actual API call so we exercise the dispatch without
    # making a real network request. We assert the model= override
    # threaded through to client.chat.completions.create(model=...).
    with patch("openai.resources.chat.completions.Completions.create") as mock_create:
        # Make the mock return a minimal-shaped response with valid JSON
        # so _extract_json_object/parse don't error.
        mock_create.return_value.choices = [
            type("Choice", (), {
                "message": type("M", (), {"content": '{"app_py":"x = 1"}'})()
            })()
        ]
        out = synthesize(seed, "app", model="my-override-deployment")

    assert mock_create.called
    called_model = mock_create.call_args.kwargs.get("model")
    assert called_model == "my-override-deployment"
    assert out.per_target["app"].backend == "azure"
    assert out.per_target["app"].model == "my-override-deployment"
