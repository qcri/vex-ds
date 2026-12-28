---
topic: Runtime data-flow tools on the real-world apps
status: open
owner:
created: 2026-12-28
branch: vex-ds-v4-1d/runtime-dataflow-trial (this file only; nothing to merge yet)
---

For Catherine (CathrineShalby). The repo is public, so apps are only App A to App J here. Jawed sends the list of names privately.

## Goal

V_stat should show a path from the HTTP request to the vulnerable library call. On the 10 affected real-world samples, CodeQL finds that path in only 1 (App A) and Pysa in none (4 of its runs timed out), although each sample was admitted with a working proof of concept (PoC).

This trial asks whether a tool that follows the request data **while the app runs** can show the path. What is left is to finish it: three apps and one tool.

## Current state

Three tools show the path in the apps we ran, each with about 200 lines of our own code. No tool does it as shipped.

### Affected samples

| App | Library | CodeQL | Pysa | `tstr` + our code | pytaint + our code | DynaPyt + our code | ddtrace |
|---|---|---|---|---|---|---|---|
| A | pdfminer | **path** | no path | not run | **yes** | **yes** | no result |
| B | pdfminer | no path | no path | **yes** | **yes** | **yes** | no result |
| C | pdfminer | no path | no path | **yes** | **yes** | **yes** | no result |
| D | pdfminer | no path | no path | **yes** | **yes** | **yes** | no result |
| E | pdfminer | no path | timeout | **yes** | **yes** | **yes** | no result |
| F | pyarrow | no path | no path | up to `read_table` | up to `read_table` | up to `read_table` | no result |
| G | pyarrow | no path | timeout | not run | not run | not run | not run |
| H | pyarrow | no path | no path | not run | not run | not run | not run |
| I | pyarrow | no path | timeout | not run | not run | not run | not run |
| J | fsspec | no path | timeout | **yes**, with an extra rule | library entry only | library entry only | no result |

- **yes**: the data reaching the harmful call inside the library (`pickle.loads` for pdfminer, `jinja2.Template` for fsspec) is shown to come from the request.
- **CodeQL and Pysa** are asked for less: a path to the library call named in the seed, not to the harmful call inside it. They ran with 10 GB of memory and up to 9 minutes per step. In E and J, processes were also killed at the memory limit.
- **App F**: the app hands the upload object itself to the library, so little had to be followed. Below `read_table` the code is compiled, and the tools cannot see into it.
- **App J**: the request holds only a URL, and the harmful text is downloaded from it afterwards. Only our `tstr` version has a rule that counts downloaded text as request data. Whether it should count is a decision for us, not a tool error.

### False reports

| Check | `tstr` + our code | pytaint + our code | DynaPyt + our code |
|---|---|---|---|
| Small test app: the call runs on clean data | none | none in 400 requests | none |
| Dead-guard mutants of A, B, D, E, F, J: the call never runs | none (A not run) | none | none |
| Harmless PDF: `pickle.loads` runs on the library's own data | not run | none (A to E) | none (B only) |

The dead-guard check is weak, because a tool that only logs calls would pass it too. The harmless PDF is the better test: it first caught a false report in our DynaPyt code, which is now fixed. App C has no dead-guard image.

### The tools

| Tool | Version | Verdict | Main problem |
|---|---|---|---|
| `tstr` (Fuzzingbook) | file of 2025-01-16 | usable with work | loses data in f-strings, `join` and regex; a name cached by pdfminer can give a false report, so use a fresh process per run |
| pytaint (PyPI, EyalSec) | 0.1.2 | usable with work | first released 2026-12-20; its default text matching gives false reports, so we turned it off except for App J |
| DynaPyt | 4.1.0 | usable with work | about 94 times slower on a text-heavy page; moves line numbers, which our V_dyn tracer relies on |
| tainted (GitHub, kamodulin) | 0.0.1 | no | as shipped, loses the data on the small app and gives false reports |
| TaintMonkey | 1.0.2 | no | no upload source, Flask only, needs Python 3.12 |
| Conti and Russo | Python 2 code | cite only | does not run on Python 3; GPL |

The PyPI package named `tainted` is an unrelated scanner. Do not install it.

### Where we got blocked

- Claude's safety filter stopped the agent testing Datadog ddtrace before it reported any result. A second try, on the small app only, was cancelled during the image build. Some raw logs of the first try exist, but they are not checked and not counted here. **We have no ddtrace result; this does not mean that the tool failed.**
- The filter also stopped the start of the G, H and I runs, and later the write-up of this handoff.
- We do not have access through Anthropic's Cyber Verification Program, which is meant to reduce such stops for security research. The same stops may happen to you with Claude.

## Next steps

1. Get the items under "What you need", then claim this file.
2. Repeat App B with pytaint and our code. It should give the row above; if not, fix the setup first.
3. **App H** (Python 3.11): run `tstr`, pytaint and DynaPyt. Target: the argument of `pyarrow.parquet.read_table`.
4. **Apps G and I** (Python 3.8): targets `pyarrow.parquet.read_table` (G) and `pyarrow.ipc.open_stream` (I). As released, pytaint 0.1.2 needs 3.9 or later and DynaPyt 4.1.0 needs 3.10 or later. That leaves `tstr`; our code for it parses as 3.8 but has not run there. For the other two, write "not applicable (Python 3.8)" unless you find a clean way.
5. G, H and I have no dead-guard image. Build one, or send a harmless input, and say which one you used.
6. **ddtrace** (we had pinned 4.18.0): small app first, then App B, then the others. Use no Datadog account and no network.
7. If there is time: App A with `tstr`, and the harmless PDF with `tstr` on B to E and with DynaPyt on A, C, D and E.
8. Add the new rows here and tell Jawed. Whether such a tool enters the pipeline is decided after that.

## What you need

- **Docker.** Your server had none on 2026-12-27. Nothing here can run without it.
- **The app images.** They exist only on Jawed's machine, as `w11-vstat:<letter>-synth` and `w11-vstat:<letter>-mut-vcniep_dead_guard`, at about 1.2 to 1.6 GB each. Either Jawed exports them to you, or you work on that machine.
- **The trial folder `w14-dynamic-taint/`**, also only there: `BRIEF.md` (cases and rules), one `REPORT.md` for each tool group, and our code for the three tools. Ask Jawed for a private copy.

## Limits

- Most results are single runs, so the timings are rough.
- Much of each result is our own code, not the tool: 198 lines for `tstr`, 197 for pytaint, 196 for DynaPyt. That code was written while testing on these apps, so expect gaps on new ones.
- The tools mark whole values, not single bytes.
- Not tested: our V_dyn tracer together with any of these tools.

## Gotchas / do not repeat

- Never put app names, app paths, attack code or logs in this repo, an issue or a web search. The `logs/` folders contain all of them.
- Run apps and tools only in Docker, with `--network none` and the limits in `BRIEF.md`. Use your own image tags.
- Keep two questions apart: was the call reached, and does its data come from the request? Only the second one counts. Never mark the data at the call by hand.
- First confirm that the PoC works without the tool, then with it.
- An uninstrumented package on the way loses the data. This happened with DynaPyt on App C.

## Relevant wiki pages and files

- `wiki/decisions/2026-11-25-full-runs-and-vstat-rule.md`: the V_stat rule
- PR #202: V_stat as a gate for real-world apps, on hold until Jawed chooses the rule
