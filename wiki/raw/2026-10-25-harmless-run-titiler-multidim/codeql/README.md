# Jawed's CodeQL queries on the same app (2026-10-25)

Queries from `claude/codeql-taint-queries` (`wiki/raw/2026-10-21-codeql-taint-check/`), run as its README says, on
the app's source at `1f31282`, harness image `vexds-harness:base-py3.11-v0-2-0`, no network.

| Run | Sink | Sinks.ql | Remote.ql | AnyInput.ql | Route.ql |
|---|---|---|---|---|---|
| `fo/` | `fsspec.filesystem:fo` | 2 calls (`reader.py:71`, `:73`) | 0 | 0 | (no route) |
| `all/` | `fsspec.filesystem`, every argument | same | 0 | 0 | (no route) |
| `route/` | `fsspec.filesystem`, route from the harmless run's trace (`route.json`) | same | 0 | - | 3 paths, all to `:73` |

The harmless run shows the request does reach `reader.py:71` (`fsspec.filesystem("reference", **reference_args)`),
so all three are misses ("no path is unknown, not safe"). Why:
1. The routes are registered inside a method (`register_routes`, `@self.router.get(...)`): not seen as FastAPI
   routes, so `url` is not a remote source.
2. The route calls `self.reader.list_variables(url, ...)`, `reader` a class kept on the factory: the call is not
   resolved, so even Route.ql has no path from `variable_endpoint(url)`.
3. `reference_args = {"fo": src_path, ...}; fsspec.filesystem("reference", **reference_args)`: taint into the dict
   and out through `**` is lost, so Route.ql reaches only the plain branch at `:73` (`fsspec.filesystem(protocol)`).
