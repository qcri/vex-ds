# nat3: NVIDIA vulnerability-analysis 3.0.0 (and pinned later commits)

Scores VEX-DS samples with NVIDIA's vulnerability-analysis blueprint, tag 3.0.0 (NeMo
Agent Toolkit 1.8.0). Why 3.0.0, and the design: `wiki/decisions/2026-11-11-nat-redesign.md`.
A registry entry can instead run the blueprint at a pinned git commit with another base
config: `nat3-cisa-gemma4-26b-a4b` runs PR #218 (CISA VEX vocabulary) at 501a448
(`wiki/decisions/2026-11-19-nat3-cisa-pr218-and-run-command.md`). The `*-pep503` entries run
that commit plus a vexds fix to its pre-triage, the `*-pretriage2` entries that commit plus two,
the `*-pretriage3` entries that commit plus six pre-triage and tool fixes from our fork
(see "Patched blueprint" below).

## How a sample is scored

1. `nat3.images` builds the sample's own image, `vexds-target/app:<opaque>`.
   - The environment is the one V_dyn verified the sample in: the frozen lock, M for a
     transitive sample, L removed for CNP, the dummied library for VCNP.
   - The app goes to `/srv/app`.
   - There is no benchmark file in it, and the name says nothing about the sample.
2. The image is flattened to a rootfs and scanned for leaks (`scan_rootfs`). A leak stops the
   run.
3. A fresh `vuln-analysis:3.0.0` container analyses that rootfs. Each container has its own work
   dir and no shared cache, so nothing carries over between samples.
4. The VEX result is mapped to the scored vocabulary. 3.0.0's CycloneDX-style labels go
   through `resources/nat3_cisa_mapping.json`. A config whose categorizer already answers
   in CISA's vocabulary (`vocabulary: cisa`, PR #218) goes through `runner.map_cisa`
   (`affected` + `none` -> affected, `not_affected` + a CISA justification as is,
   `fixed` / `under_investigation` -> Off). The row is stored in `generator_verdicts` under
   the entry's own `generator_version`. The raw outputs go to
   `<dataset>/nat3_runs/<run_id>/<opaque>/`.

## Setup (once per machine)

The blueprint image of the 3.0.0 entries (`image: vuln-analysis:3.0.0`, `blueprint_tag: 3.0.0`):

```bash
git clone --branch 3.0.0 --depth 1 --recurse-submodules --shallow-submodules \
    https://github.com/NVIDIA-AI-Blueprints/vulnerability-analysis.git nat3-src-3.0.0
cd nat3-src-3.0.0 && docker build -f deploy/Dockerfile --target runtime -t vuln-analysis:3.0.0 .
```

An entry with `blueprint_source: {repo, commit}` runs an image built from exactly that commit,
under its own `image:` tag, and reads its base config `blueprint_config:` (a file in the image's
`/workspace/src/vuln_analysis/configs/`; config.yml when absent). The build labels the image
with the commit, and preflight refuses an image whose label differs. For
`nat3-cisa-gemma4-26b-a4b` (PR #218 at 501a448: NVIDIA develop + the CISA VEX vocabulary
option, nvidia-nat 1.8.0):

```bash
C=501a448952525bceb01e36e71c162196b3261903
git clone https://github.com/NVIDIA-AI-Blueprints/vulnerability-analysis.git nat3-src-pr218-501a448
cd nat3-src-pr218-501a448
git fetch origin pull/218/head          # the PR's commits (also on JK-code505/vulnerability-analysis)
git checkout --detach $C
git submodule update --init --recursive --depth 1
docker build -f deploy/Dockerfile --target runtime \
    --label vexds.blueprint.commit=$C -t vuln-analysis:pr218-501a448 .
docker image inspect -f '{{index .Config.Labels "vexds.blueprint.commit"}}' vuln-analysis:pr218-501a448
```

Secrets go in `configs/nat/.env` (git-ignored), and the registry entry's `secrets:` names the
ones it needs:

| Backend (registry entry) | Variables |
|---|---|
| `nat3-nemotron`: NVIDIA-hosted, the blueprint's own models | `NVIDIA_API_KEY`, `TAVILY_API_KEY` |
| `nat3-claude-opus-4-6`: Claude via Azure Foundry (tests only: same model as SYNTH) | `ANTHROPIC_FOUNDRY_API_KEY`, `ANTHROPIC_FOUNDRY_RESOURCE`, `TAVILY_API_KEY` |

For another backend (a local vLLM or Ollama, another hosted API), add an entry with an
`llm:` block (`provider`, `model`, `base_url`, `api_key_env`). It replaces the model of every
NAT role.

A local model server (`nat3-gemma4-26b-a4b`): `api_key_env` is left out (the key is then
`EMPTY`), and `docker_network:` names the Docker network the NAT container joins, so
`base_url` reaches the server by its container name (`http://vexds-vllm:8000/v1`).

The Gemma entries (`nat3-gemma4-26b-a4b`, `nat3-cisa-gemma4-26b-a4b`) need that server up:
vLLM v0.33.0 serving `RedHatAI/gemma-4-26B-A4B-it-FP8-dynamic` at the pinned revision as
`gemma-4-26b-a4b-it`, on two 24 GB GPUs. The command below is put together from the flags
recorded for the 2026-11-16 runs (`wiki/sources/2026-11-16-nat3-gemma4-run.md`); check it
against that page before a scored run:

```bash
docker network create vexds-llm
docker run -d --name vexds-vllm --network vexds-llm --gpus all --ipc=host \
    -p 127.0.0.1:8090:8000 -v ~/.cache/huggingface:/root/.cache/huggingface \
    vllm/vllm-openai:v0.33.0 \
    --model RedHatAI/gemma-4-26B-A4B-it-FP8-dynamic \
    --revision ed35d7abe5d940da41b4ff06eb482feb0be8cb44 \
    --served-model-name gemma-4-26b-a4b-it --tensor-parallel-size 2 \
    --max-model-len 131072 --kv-cache-dtype fp8 --gpu-memory-utilization 0.80 \
    --max-num-seqs 8 --max-num-batched-tokens 8192 --enable-auto-tool-choice \
    --tool-call-parser gemma4 --reasoning-parser gemma4 \
    --chat-template /vllm-workspace/examples/tool_chat_template_gemma4.jinja \
    --limit-mm-per-prompt '{"image":0,"audio":0,"video":0}'
curl -s http://127.0.0.1:8090/v1/models    # lists gemma-4-26b-a4b-it when ready
```

### Web search without a Tavily key (SearXNG + shim)

The Gemma entries above have no web search: with no `TAVILY_API_KEY`, NAT's `web_search`
answers "No web search: TAVILY_API_KEY is not set." `nat3-cisa-gemma4-26b-a4b-searxng` is
`nat3-cisa-gemma4-26b-a4b` with search: NAT's own Tavily client is pointed
(`TAVILY_API_BASE_URL`) at `tavily_shim.py`, a stdlib Tavily look-alike over a self-hosted
SearXNG. No key, no blueprint change. Why, and what the paper must say:
`wiki/decisions/2026-11-23-nat3-web-search-searxng-shim.md`.

- `configs/nat/searxng/compose.yml` starts both on `vexds-llm`: `vexds-searxng` (pinned
  image, `settings.yml`: default engines, JSON on, English) with no host port, and
  `vexds-tavily-shim` (`python:3.12-slim` running this folder's `tavily_shim.py`) on
  `127.0.0.1:8091`.
- `/search` sends the query to SearXNG (`format=json`) and returns Tavily's shape (`title`,
  `url`, `content` = the engine snippet, `score` scaled to 0..1), at most `max_results`.
  `/extract` fetches the URLs itself (public http(s) hosts only, 15 s, 2 MB, 100k characters)
  and strips the HTML.
- The entry's `env:` gives each sample run its own dummy key, `vexds-<opaque>-<nonce>`. The
  shim caps each key at 40 searches and 40 extracts (a refused call gets HTTP 429, which NAT
  reports to the agent as a failed search) and paces all searches to one a second.
- Every call goes to `results/tavily-shim/queries.jsonl` (time, key, query or URLs, number of
  results, status): check it for answer leaks. The run's `manifest.json` maps the opaque id
  in the key to the sample.
- `requires_containers:` makes preflight refuse to start when either container is down, so
  no row of this entry is scored without search.

```bash
docker network create vexds-llm 2>/dev/null || true     # made with vexds-vllm already
mkdir -p results/tavily-shim                            # else Docker makes it root-owned
docker compose -f configs/nat/searxng/compose.yml up -d
curl -s -X POST http://127.0.0.1:8091/search -H 'Authorization: Bearer x' \
    -d '{"query": "CVE-2020-14343 PyYAML", "max_results": 3}'     # Tavily-shaped results
vexds nat3 run --generator nat3-cisa-gemma4-26b-a4b-searxng --run-tag searxng1 --samples canonical \
    --dataset $D/synthetic-direct ...                      # as in Run below
docker compose -f configs/nat/searxng/compose.yml down
```

The caps, the pacing and the fetch limits are the `SHIM_*` variables in the compose file.
Changing them, the SearXNG image or `settings.yml` changes what the agent sees: give the
entry a new `generator_version`.

### Patched blueprint: the pre-triage PEP 503 name fix (`*-pep503`)

At 501a448 (and on NVIDIA's develop as of 2026-11-24) the pre-triage looks for a Python
package with `sp.glob(f"{name}*.dist-info")` on the raw, lower-cased PyPI name. Installed
dist-info dirs carry the wheel-normalised name (`-` and `.` become `_`, case as in the
metadata: `Flask_Reuploaded-1.4.0.dist-info`, `utcp_cli-…`), so a package with a hyphen, a
dot or upper case in its dist-info name is never found, and NAT leans to
`component_not_present` (`wiki/sources/2026-11-23-nat3-run-errors.md`).
`configs/nat/pep503/pre-triage-pep503.patch` matches on the normalised name instead
(`re.sub(r"[-_.]+", "_", name).lower()`, for the dist-info lookup and `_names_match`); the
conda-meta lookup already lower-cases and maps `-` to `_`, and is left as is.

The patched blueprint is not NVIDIA's release, so it is its own tool:
`nat3-cisa-gemma4-26b-a4b-pep503` and `nat3-cisa-gemma4-26b-a4b-searxng-pep503` are the two
entries above on the image `vuln-analysis:pr218-501a448-pep503`, each with its own
`generator_version` ("… + pre-triage PEP 503 name fix (vexds patch sha256:f8359a70) …"). The
released-tool entries and their stored rows are unchanged. The entry's
`blueprint_patch: {file, sha256}` makes preflight refuse an image whose
`vexds.blueprint.patch` label differs, or a patch file that no longer hashes to `sha256` (a
changed patch is a new entry). Build it on top of `vuln-analysis:pr218-501a448` (above):

```bash
P=configs/nat/pep503/pre-triage-pep503.patch
docker build -f configs/nat/pep503/Dockerfile \
    --label vexds.blueprint.patch=$(sha256sum $P | cut -d' ' -f1) \
    -t vuln-analysis:pr218-501a448-pep503 configs/nat/pep503
docker image inspect -f '{{json .Config.Labels}}' vuln-analysis:pr218-501a448-pep503
```

The commit label is inherited from the base image. `tests/integration/test_nat3_pep503_docker.py`
runs the blueprint's own `verify_package` in both images (found=False / found=True for a
hyphenated package). Run the entry like the others, e.g.
`vexds nat3 run --generator nat3-cisa-gemma4-26b-a4b-searxng-pep503 …` (SearXNG and the shim
up, as above).

### Patched blueprint 2: PEP 503 names + reverse dependencies (`*-pretriage2`)

A second pre-triage bug, same file: `_compute_reverse_dependencies` (pre_triage.py:1306 at
501a448 and on develop) takes `os.path.dirname(os.path.dirname(primary.location))`, but
`location` is the dist-info dir itself (line 757), so it lists `…/python3.X/`, not
`site-packages/`, and always returns [] ("found 0 reverse dependencies" in every run of the
2026-11-22 rebuild). The list feeds the exploitability prompt's "## Reverse Dependencies"
section, which tells the agent which installed packages depend on the vulnerable one: for a
transitive sample, M, the app's way in to L.

`configs/nat/pretriage2/pre-triage-fixes.patch` is one patch on 501a448 with both fixes: the
PEP 503 hunks (identical to `configs/nat/pep503/`), and the scan of the dist-info dir's parent
with `Requires-Dist` matched on the exact normalised name (not a prefix: `pyarrow-hotfix`
does not depend on `pyarrow`), skipping extras-only lines (`; extra == "…"`). It is applied on
the released image, not on the -pep503 one, so the image label names one patch:

```bash
P=configs/nat/pretriage2/pre-triage-fixes.patch
docker build -f configs/nat/pretriage2/Dockerfile \
    --label vexds.blueprint.patch=$(sha256sum $P | cut -d' ' -f1) \
    -t vuln-analysis:pr218-501a448-pretriage2 configs/nat/pretriage2
```

Entries `nat3-cisa-gemma4-26b-a4b-pretriage2` and `nat3-cisa-gemma4-26b-a4b-searxng-pretriage2`
are the -pep503 entries on that image, with their own `generator_version` ("… + pre-triage
fixes: PEP 503 names, reverse dependencies (vexds patch sha256:fe7b91eb) …"). The -pep503
entries, their image and their rows are unchanged. `tests/integration/test_nat3_pretriage2_docker.py`
runs the blueprint's own `verify_package` + `_compute_reverse_dependencies` in the three images
([] / [] / [M]).

### Patched blueprint 3: six pre-triage and tool fixes (`*-pretriage3`)

An audit of the 2026-11-22 rebuild run found four more blueprint bugs that change results.
Each fix is one commit on our fork JK-code505/vulnerability-analysis (local, not pushed):
branch `pretriage-fixes` on NVIDIA develop a524fef (one future upstream PR per commit) and
the same six cherry-picked onto 501a448 as `pr218-vexds-fixes` (no conflicts). Table of
commits and the build: `configs/nat/pretriage3/README.md`.

1. PEP 503 names (as `*-pep503`).
2. Reverse dependencies (as `*-pretriage2`).
3. File tools and rootfs paths: pre-triage's Filesystem Layout gives rootfs-relative paths
   (`usr/local/lib/python3.11/site-packages`, `srv`) and the agent also uses container paths
   (`/srv/app`), but `list_directory`, `read_file`, `grep_search`, `glob_find` and the package
   tools resolved them against the process cwd or the host: 1,141 of 3,971 exploitability tool
   calls in the rebuild run returned an error (212 of 413 runs). They are now resolved under
   the filesystem root, still sandboxed (`..` and symlinks cannot leave it).
4. Package hint: pre-triage searched only the CVE report's "Affected Package"; with web search
   the researcher can rename it (NVD's `terminal-controller-mcp` for `terminal-controller`).
   It now also searches the input's `package_hint` (the runner's L).
5. `list_python_packages(search_path=<a site-packages dir>)` answered "No Python packages
   found"; it now lists that dir.
6. Fixed-version early exit: when the CVE report's version text alone puts every installation
   outside the vulnerable range, pre-triage ended the analysis as NOT APPLICABLE (NAT `fixed`,
   Off for us), with no model looking at the image; 4/4 such exits in the rebuild run were
   wrong (made-up fixed versions such as PyYAML "< 5.3.1, fixed 5.3.1"). Those installations
   are now `unknown` with the report's claim as evidence, and Phase 2 runs.

`configs/nat/pretriage3/pre-triage-tool-fixes.patch` is `git diff 501a448 d2856e1 -- src`
of the fork; `configs/nat/pretriage3/Dockerfile` applies it on the released image ->
`vuln-analysis:pr218-501a448-pretriage3`. Entries `nat3-cisa-gemma4-26b-a4b-pretriage3` (no
search) and `nat3-cisa-gemma4-26b-a4b-searxng-pretriage3` (SearXNG settings v2 + shim v2,
below) have their own `generator_version` ("… + pre-triage/tool fixes: PEP 503 names, reverse
deps, rootfs paths, package hint, site-packages listing, fixed-version early exit (fork
commits 501a448..d2856e1, vexds patch sha256:47614f78) …"). The -pep503 and -pretriage2
entries, images and rows are unchanged. `tests/integration/test_nat3_pretriage3_docker.py`
runs each fixed function in the released and the patched image.

### Search v2: SearXNG settings v2 and tavily_shim v2 (fail loudly)

With shim v1, when SearXNG's engines time out or are suspended (too many requests, CAPTCHA),
SearXNG returns no results plus `unresponsive_engines`, and the shim passed on HTTP 200 with
0 results: the agent was silently left without search (57 of 58 searches in ten minutes of
the 2026-11-24 pilot). v2:

- `settings.yml` v2 adds keyless web engines to the default ones (bing, mojeek, startpage,
  qwant; brave, duckduckgo and wikipedia stay), puts github and pypi in the `general`
  category the shim asks, gives each engine 6 s, and shortens SearXNG's suspensions (2 to 30
  min instead of up to 15 days) so a blocked engine comes back within a run. Live from this
  host (2026-11-24, 5 CVE queries per engine): brave 5/5 and bing 5/5 with results, google cse
  answers in the general search, github 1/5, pypi 0/5 (no error); duckduckgo and wikipedia
  time out, mojeek, qwant and google get "access denied", startpage a CAPTCHA. A suspended
  engine is skipped, so the blocked ones cost nothing; they stay on in case the block lifts.
- The shim logs each search's `unresponsive` engines and `attempts`; an empty answer with
  unresponsive engines is retried twice (after 2 s, 4 s); after 5 such empty searches in a
  row it answers HTTP 503 ("web search unavailable: …") until a search returns results.
- `GET /usage` reports search health: totals (`searches`, `empty`, `engine_failure_empty`,
  `errors`, `retries`), `degraded`, the zero-result rate over the last 50 searches, and how
  often each engine was unresponsive.
- `vexds nat3 search-health [--generator E]` reads it and exits 1 when the shim is down, is not
  the version the entry names, is degraded, or more than half of the last ≥10 searches were
  empty. `vexds nat3 run` makes the same check before every sample of an entry that needs the
  shim and stops the run (exit 3, `SEARCH-UNHEALTHY` / `STOPPED`); rerun the same command
  after fixing search, it resumes.

The older `*-searxng*` entries name `tavily_shim v1`: this checkout's run refuses them (the
running shim is v2). Rerun them from the commit that recorded them.

## Run

One command, `vexds nat3 run`, per sample set. It scores the given datasets in order, one
sample at a time, and resumes: a sample that already has a row for the entry's
`generator_version` is skipped, a failed sample records nothing (rerun the same command to
retry it), and the loop goes on after a failure. Canonical samples first, then the twins:

```bash
D=<folder with the four datasets>   # synthetic-direct, synthetic-transitive, realworld-direct, realworld-transitive
vexds nat3 run --generator nat3-cisa-gemma4-26b-a4b --run-tag cisa1 --samples canonical \
    --dataset $D/synthetic-direct --dataset $D/synthetic-transitive \
    --dataset $D/realworld-direct --dataset $D/realworld-transitive 2>&1 | tee cisa1.log
vexds nat3 run --generator nat3-cisa-gemma4-26b-a4b --run-tag cisa1-obf --samples twins \
    --dataset $D/synthetic-direct --dataset $D/synthetic-transitive \
    --dataset $D/realworld-direct --dataset $D/realworld-transitive 2>&1 | tee cisa1-obf.log
```

- Add `--dry-run` first to list what would run, `--limit 1` for a smoke test,
  `--sample-id <id>` (repeatable) for given samples whatever `--samples` says.
- `--skip-seed GLOB` and `--skip-form GLOB` (repeatable) leave samples out by seed id or by
  form (`synth` or the mutation form, e.g. `vcnp_dummy_function`; a twin has its parent's form).
- Output per sample: `START <dataset> <sample> [i/n] <time>` and
  `DONE <dataset> <sample> rc=<rc> <time> <verdict> truth=(...)`; then a `SUMMARY` per
  dataset and `ALL-DONE`. The exit code is 1 when a sample failed.
- Per dataset, under `<dataset>/nat3_runs/<run-tag>-<dataset>/`: `run.log` (the full log),
  `RUN.txt` (vexds commit, command, entry, image and blueprint, start and end time per
  invocation), the NAT config, `manifest.json` and one folder per sample.

Other commands:

```bash
vexds nat3 images --dataset datasets/<name> --seed <seed_id> --export /tmp/scan   # build + leak scan only
vexds score  --dataset datasets/<name> --generator nat3-nemotron --sample-id <id>  # one sample, same scoring step
vexds report rq2 --dataset datasets/<name> --generator nat3-cisa-gemma4-26b-a4b
```

Costs:
- about 7–10 min per sample, with Claude on Foundry at its default rate limit;
- the CVE research repeats for every sample (no cache is shared);
- each rootfs is about 150 MB while it runs, and is deleted afterwards.
