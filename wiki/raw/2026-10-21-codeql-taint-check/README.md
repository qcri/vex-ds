# CodeQL taint queries for the transitive crawl (#23, 2026-10-21)

The queries behind our #23 answer (2026-10-21): does CodeQL taint hold up for stage 4 of the
transitive crawl? Static only; CodeQL 2.25.6 from the vexds harness image.

| File | What it is |
|---|---|
| `make_qll.py` | writes `generated.qll` for one app: the sink call(s) and, optionally, py-reach's route |
| `common.qll` | route parameters as sources; a flow step for `pool.<map>(partial(g, ...), items)` |
| `Sinks.ql` | the sink calls present in the database |
| `Remote.ql` | CodeQL alone, remote sources (`RemoteFlowSource`) |
| `AnyInput.ql` | CodeQL alone, every threat model (CLI, stdin, env, files, database) |
| `Route.ql` | sources = parameters of the route's functions (needs `--route`) |
| `run.sh` | builds the database and runs the four queries, inside the harness image, no network |
| `experiment-2026-10-21/` | kapitan, kubectl-mcp-server, nautobot (+ banks control): CodeQL alone found 0 of 3 true routes |
| `experiment-2026-10-21-peddie/` | peddie-hacks -> abjad -> ply with the libraries in the database: request reaches `abjad.Voice`, not `picklefile` (a VCCA shape) |

## Run it on one app

```sh
python3 make_qll.py --sink <dotted.call> [--sink ...] [--route route.json] > generated.qll
docker run --rm --network none -v <app source>:/src:ro -v "$PWD":/q -v <out dir>:/w \
    --entrypoint sh vexds-harness:base-py3.11-v0-2-0 /q/run.sh
```

`--sink` is the dotted import path as the code imports it; `dotted:arg` limits the sink to one
keyword argument (`ply.yacc.yacc:picklefile`), otherwise every argument counts. Without `--route`,
only `Remote.csv` and `AnyInput.csv` mean anything. Each CSV row is the sink's location, then the
source (or route parameter) that reaches it. 20-80 s per app.

To follow the hop into an intermediate package, put it in the database next to the app, as for
peddie: `pip install --no-deps --target <src>/<pkg> <pkg>==<version>`, then add the package's own
dangerous call as a second `--sink`.

## For the pyarrow candidates (CVE-2023-47248)

The sinks are the app's reader calls, for example
`--sink pandas.read_parquet --sink pyarrow.parquet.read_table --sink pyarrow.ipc.open_file --sink pyarrow.feather.read_table`.
`Remote.csv` then says whether the uploaded file reaches the reader. pyarrow's unsafe unpickling
happens in its Cython code, which the CodeQL Python extractor does not read. Putting pandas or
pyarrow in the database therefore cannot carry the path further than the reader call. That is
enough here, because reading the file is the trigger.

Read the results as in our #23 answer: a path found is a candidate, not a verdict (nautobot
validates the URL scheme before its sink); no path means unknown, not safe (process boundaries,
stdio/MCP input, data stored and read later are all invisible to CodeQL alone).
