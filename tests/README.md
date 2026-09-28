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
code, remove the images whose tag ends in `-v<version>` or `_v<version>` (the
harness bases use `-`, the per-CVE images `_`) so the in-container code is rebuilt:

```bash
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '[-_]v0-2-0$' | xargs -r docker rmi
```
