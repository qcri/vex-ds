"""Fixtures shared by the unit and integration tests."""

from __future__ import annotations

import copy
import dataclasses

import pytest


@pytest.fixture
def retired_forms_built(monkeypatch):
    """Dispatch to the retired forms (the swap, drop_component) as if they were
    still built, for the tests of their plumbing (the wrapper rewrite, the
    manifest edit) until the new transformers replace them (PR #41)."""
    from vexds.build import mutate
    from vexds.spec.profiles import load

    table = load()
    transformers = copy.deepcopy(table.transformers)
    for t in transformers.values():
        if t["status"] == "retired":
            t["status"] = "built"
    patched = dataclasses.replace(table, transformers=transformers)
    monkeypatch.setattr(mutate, "_profiles", lambda: patched)
    return patched
