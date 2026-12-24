---
topic: OpenCode baseline (RQ1): test results for #196 and the scripts to run it
status: open
owner:
created: 2026-12-24
branch: claude/baseline-fixes-followup (on top of vex-ds-v4-5a/baseline-fixes, #196)
---

## Goal

Run the OpenCode baseline (#193, #194): first its tests, then one real-model session, the
pilot, and RQ1. Every step below is a script you can paste. Nothing here has been run with a
real model.

## Current state (what is done, what is verified)

- **#195** (`claude/opencode-baseline`): step 3, PoC-only flow, post-session check, tests.
- **#196** (`vex-ds-v4-5a/baseline-fixes`, yours): transitive seeds, `D/synth/` store layout,
  service failures as `error`, SYNTH's env names. Reviewed: see "Review of #196" below.
- **This branch**, 4 commits on top of #196 (plus this handoff):
  - `b6b30075`: the session image tag hashes V's image **ID** (and the image recipe), not only
    its name (your open item 1); a transitive case in `tests/integration/test_baseline_docker.py`
    (your open item 2): a stored P->M->L closure staged as `--reuse-app` stages it, the
    session image built over it, real V admits the fixture PoC written by a stand-in agent.
  - `cec60765`: **a bug the Docker test found.** OpenCode 1.14.46 bundles
    `@ai-sdk/openai-compatible` ("using bundled provider"), so the warm-up never writes
    `~/.config/opencode/node_modules` and the session image build **always failed**. The
    warm-up now fails the build only if OpenCode exits non-zero (log printed) or wrote no
    `~/.cache/opencode/models.json`.
  - `8f6b4822`: **the session test passed or failed on a race.** OpenCode drops the events it
    prints just before it exits. Against the stand-in, which answers at once, the event log
    came out empty in 8 of 8 runs (the earlier passes were luck). The stand-in now waits a
    second between chunks; 3 of 3 runs pass. See review point 4.
- **Tests, on crimv3srv024** (.27 was not reachable from there), fresh images (the
  `-v0-2-0` images removed first, logged):
  - unit suite: 3335 passed, 216 skipped;
  - `tests/integration/test_baseline_docker.py`: 2 passed, 3 runs in a row (the session
    image + one session against the stand-in endpoint, and the transitive closure);
  - `make test-slow` on `cec60765`: 3384 passed, 219 skipped, 1 failed (the race above);
    on `8f6b4822`: 3385 passed, 219 skipped, 0 failed.
- **Stored apps:** the 11-25 release (`rebuild-2026-11-25-all-repack-35c01bab.tar.gz`) has the
  app for 29 of the 32 RQ1 seeds, as you said. Direct seeds are specified in
  `datasets/paper10-direct/spec/seeds`, transitive ones in `datasets/paper10/spec/seeds`.
- **Dry check, no model:** all 32 seed ids load from those two folders and the 29 stored apps
  are found (1 file for a direct app, app + M for a transitive one). **But both banks seeds
  (`banks-cve-2026-44209`, `-transitive`) are refused before any session:** their spec has an
  empty `cve.location.vulnerable_functions`, which V's chain check needs since #189 (the 11-25
  build admitted them under the older V). So RQ1 PoC-only runs **27 seeds** unless the banks
  spec gets its vulnerable functions first.

## Review of #196

**Update, 2026-12-24:** points 1 to 4 are fixed on #196.
- One definition of tokens: `tokens_in` is all input, cached included, and `tokens_out` is all
  output, reasoning included (OpenCode records both apart; SYNTH's counts include them). The
  cached and reasoning parts are listed beside them.
- `--cost-cache` prices the cached input. Without it the cost is an upper bound.
- Errors are read from `opencode export`. Only login, connection, quota and server errors end
  the seed as `error`; a context overflow or a refused request uses the try.

V also refuses numexpr-cve-2023-39631 and pyyaml-cve-2017-18342 for the same reason as the
banks seeds (empty `vulnerable_functions`), and `vexds build` makes the same check, so SYNTH's
rerun would lose all four as well.

Good to merge after the first point. The session loop and the way V is called are as before.

1. **Two input-token counts in one `metrics.json`.** The PoC provenance (and so
   `synth.prompt_tokens` and the cost) counts input + cache read + cache write, but
   `totals.tokens_in` sums `tokens_in` alone. Reproduced: a session with 100 input and 50
   cache-read tokens gives `totals.tokens_in` 100 and `synth.prompt_tokens` 150. The RQ1
   comparison would read whichever one the report picks. Suggest one definition in both
   (and `tokens_cache_read` / `tokens_cache_write` totals beside it).
2. **Cache tokens are priced at the full input rate.** Cache reads usually cost a fraction of
   the input price, so the baseline's cost comes out high. Fine if it is meant to be an upper
   bound; then say so in the metrics, or add a `--cost-cache` price.
3. **Question: is every `error` event the service's fault?** `session_problem` takes a session
   that ended on an error event as a service failure: the seed ends as `error` and is not
   judged. Some errors come from the agent's own session (for example a context-length error
   after a long run). Those would never count as a rejection, and a rerun repeats them. Maybe
   treat it as a service failure only when `proxy_problem()` also fails, or the error is a
   connection, auth or 5xx error, and otherwise as a used-up try.
4. **OpenCode drops its last events at exit**, so `session_problem` cannot rely on the last
   event. Seen on srv024: an instant answer leaves an empty log, and with a 2 s answer the log
   has `step_start` and `text` but never the closing `step_finish`. With a real model the early
   events are there, so "the model never answered" should still be right. But "ended on an
   error" reads the **last** event, which is the one most likely to be lost. Suggest reading
   errors from `opencode export` (the session record), which does not depend on stdout.
5. **Your two additions to the plan:** both fine. An unchanged poc.py using a try without V
   matches "a failed check uses the try"; refusing a seed V cannot check matches `vexds build`.

## Next steps (scripts)

All from a checkout of this branch (or of #196 once this is merged into it). Docker work goes
on a machine with room: the session images are V's per-CVE image (~2.6 GB) plus ~150 MB.

### 0. Settings and stored apps (once)

```bash
cd <checkout>                                   # this branch
# The key file: SYNTH's names, which the baseline now reads too. Nothing else in it.
cat > ~/deepseek-litellm.env <<'EOF'
OPENAI_BASE_URL=http://litellm.services.ai.qcri.org/v1
OPENAI_API_KEY=<key>
VEXDS_SYNTH_MODEL=DeepSeek-V4.1-Flash--shared-eu-swedencentral
EOF
chmod 600 ~/deepseek-litellm.env

# The 11-25 apps (draft release 466022592), ~100 MB
mkdir -p ~/rebuild-2026-11-25 && cd ~/rebuild-2026-11-25
gh api repos/qcri/vex-ds/releases/466022592 --jq '.assets[0].id' > asset.id
gh api -H "Accept: application/octet-stream" repos/qcri/vex-ds/releases/assets/$(cat asset.id) > rebuild.tar.gz
mkdir -p x && tar -xzf rebuild.tar.gz -C x
export REUSE=~/rebuild-2026-11-25/x/all-repack-35c01bab   # holds the seed folders
cd -
```

### 1. Tests (fresh images)

```bash
L=~/baseline-tests-$(date +%F); mkdir -p $L
# fresh images: log, then remove every vexds image of this version
docker images --format '{{.ID}} {{.Repository}}:{{.Tag}}' | grep -E '[-_]v0-2-0$' > $L/removed-images.txt
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '[-_]v0-2-0$' | xargs -r docker rmi >> $L/removed-images.txt 2>&1
make test                                                          > $L/unit.log 2>&1
.venv-host/bin/python -m pytest -m slow -v tests/integration/test_baseline_docker.py > $L/baseline-docker.log 2>&1
make test-slow                                                     > $L/test-slow.log 2>&1
tail -3 $L/*.log
```

### 2. One real-model session (needs the VPN)

One direct seed, one try: checks the proxy, the key, OpenCode in the image and V's judgment
end to end. About 30 minutes at most.

```bash
set -a; . ~/deepseek-litellm.env; set +a
curl -s -o /dev/null -w "proxy %{http_code}\n" -H "Authorization: Bearer $OPENAI_API_KEY" "$OPENAI_BASE_URL/models"
.venv-host/bin/vexds baseline pyyaml-cve-2020-14343 \
  --seeds-dir datasets/paper10-direct/spec/seeds --reuse-app "$REUSE" \
  --out ~/baseline-runs/one-session --tries 1
# then read: ~/baseline-runs/one-session/pyyaml-cve-2020-14343/{metrics.json,sessions.json,session-0.jsonl}
```

### 3. Pilot (4 RQ1 seeds: only when you decide to)

Pick the 4 seeds (2 SYNTH admitted, 2 it did not). One `vexds baseline` call per out folder:
`vexds.db` and `rq1_metrics.json` are written per call, so direct and transitive seeds go to
separate folders. Then read the session logs for host skills or config leaking in, and for
anything leaving the sandbox, and set `--token-cap`.

```bash
set -a; . ~/deepseek-litellm.env; set +a
P=~/baseline-runs/pilot-$(date +%F)
.venv-host/bin/vexds baseline <direct-1> <direct-2> \
  --seeds-dir datasets/paper10-direct/spec/seeds --reuse-app "$REUSE" --out $P/direct
.venv-host/bin/vexds baseline <transitive-1> <transitive-2> \
  --seeds-dir datasets/paper10/spec/seeds --reuse-app "$REUSE" --out $P/transitive
```

### 4. RQ1, PoC-only (29 seeds with a stored app; 27 run, the 2 banks seeds are refused)

Two calls, which can run side by side (same code, so the shared images match). Each seed takes
up to 3 sessions of 30 minutes. Add `--token-cap` from the pilot and `--cost-in/--cost-out`
(both or neither; `--cost-cache` too if cached input has its own price).

```bash
set -a; . ~/deepseek-litellm.env; set +a
R=~/baseline-runs/rq1-poc-$(date +%F)
DIRECT="banks-cve-2026-44209 copier-cve-2025-55214 dulwich-cve-2026-42563 flask-reuploaded-cve-2026-27641
  linuxfabrik-lib-cve-2026-55426 monai-cve-2025-58757 owlmixin-cve-2017-16618 pyjwt-cve-2026-48522
  pyyaml-cve-2020-14343 redshift-connector-cve-2026-8838 snorkel-cve-2026-31223
  templated_dictionary-cve-2023-6395 terminal-controller-cve-2025-61492 transmute-core-cve-2023-47204
  utcp-cli-cve-2026-45369"
TRANSITIVE="banks-cve-2026-44209-transitive copier-cve-2025-55214-transitive dulwich-cve-2026-42563-transitive
  flask-reuploaded-cve-2026-27641-transitive linuxfabrik-lib-cve-2026-55426-transitive
  monai-cve-2025-58757-transitive owlmixin-cve-2017-16618-transitive pyjwt-cve-2026-48522-transitive
  pyyaml-cve-2020-14343-transitive redshift-connector-cve-2026-8838-transitive
  templated_dictionary-cve-2023-6395-transitive terminal-controller-cve-2025-61492-transitive
  transmute-core-cve-2023-47204-transitive utcp-cli-cve-2026-45369-transitive"
nohup .venv-host/bin/vexds baseline $DIRECT --seeds-dir datasets/paper10-direct/spec/seeds \
  --reuse-app "$REUSE" --out $R/direct > $R-direct.out 2>&1 &
nohup .venv-host/bin/vexds baseline $TRANSITIVE --seeds-dir datasets/paper10/spec/seeds \
  --reuse-app "$REUSE" --out $R/transitive > $R-transitive.out 2>&1 &
```

Not in the list (no stored app): numexpr-cve-2023-39631, pyyaml-cve-2017-18342,
snorkel-cve-2026-31223-transitive. `vexds baseline` would list them as `skipped` anyway. The
two banks seeds are in the list and come back `refused` (see "Current state").

### 5. Afterwards

- `vexds report` on the two out folders, beside SYNTH's (step 6 of the 12-17 handoff).
- The description of #195 needs the new store layout (`D/synth/`) once #196 is merged.

## Gotchas / do not repeat

- Do not run `vexds baseline` as root (it refuses), and never with `ANTHROPIC_FOUNDRY_*` or
  `AZURE_*` in the key file.
- A seed that ends as `error` (service down, no answer) has no metrics.json: rerun it into a
  fresh `--out`, never the same one (it refuses an existing seed folder).
- The proxy only answers over the QCRI VPN; `vexds baseline` checks `/models` before each
  session and stops the seed as `error` if it does not answer.
- Docker disk: on srv024 /var had 3.7 GB free until the build cache was pruned (29.8 GB).

## Relevant wiki pages and files

- `handoff/2026-12-17-synth-coding-agent-baseline.md` (the plan), #193, #194, #195, #196
- `src/vexds/build/baseline.py`, `tests/unit/test_baseline.py`, `tests/integration/test_baseline_docker.py`
