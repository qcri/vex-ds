"""Fixtures shared by the unit and integration tests."""

import pytest


@pytest.fixture(scope="session")
def migrated_dataset(tmp_path_factory):
    """`get(name)`: the committed dataset `datasets/<name>` (built before the stores)
    converted by `vexds migrate-stores` into a temp dir, once per session. Skips when
    the dataset is not in this checkout."""
    from vexds.paths import REPO_ROOT
    from vexds.store.migrate_stores import migrate
    done = {}

    def get(name: str):
        if name not in done:
            src = REPO_ROOT / "datasets" / name
            if not src.is_dir():
                pytest.skip(f"{src} not in this checkout")
            done[name] = tmp_path_factory.mktemp("stores") / name
            migrate(src, done[name])
        return done[name]
    return get
