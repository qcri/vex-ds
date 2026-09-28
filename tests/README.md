# tests/

| Folder | What | Needs |
|---|---|---|
| `unit/` | Pure-Python tests of one module or behaviour. | Nothing external. |
| `integration/` | Tests that drive the real sandbox. Their Docker-backed tests are marked `slow`. | Docker (slow tests only). |
| `fixtures/` | The only seeds, apps and hand-crafted program the framework ships, kept for tests. Seed paths point inside `tests/fixtures/`. | |

```bash
make test        # everything except `slow` (seconds)
make test-slow   # everything, including Docker builds (minutes on first run)
```

Docker images are tagged with the framework version. After changing framework
code, remove the `*-v<version>` images so the in-container code is rebuilt.
