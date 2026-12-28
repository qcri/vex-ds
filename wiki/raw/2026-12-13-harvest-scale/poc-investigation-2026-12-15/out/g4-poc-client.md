# g4-poc-client: 105 attempts rejected on `poc_client` (33 seed copies, 21 CVEs)

Counts come from `verdict.json` (poc_client probe evidence) over all 105 attempts; the class split is a
heuristic on the recorded violations (script: scratch/g4-poc-client/all.json). I read in full: hydra a3, clickmigrate a6,
prefect a9, setuptools a1, virtualenv a3 (+ feedback chains of hydra and clickmigrate). The rest is counted, not read.
Not read: crawlee, datamodel, semantic-kernel, gradio, llama-index, nbconvert, airflow PoC bodies (classified from violations only; unverified).

## 1. How the guard decides (5 lines)
1. Only the PoC runs under an audit hook, `_POC_AUDIT_RUNNER` (verify/dyn.py:~1325-1520). It flags any write-mode `open`
   (dyn.py:1459-1463), and the `_FLAGGED` events (dyn.py:1404-1421): mkdir/rename/remove/rmdir/symlink/link/truncate, shutil.*,
   subprocess/os.system/exec/fork, ctypes dlopen/dlsym, sqlite3.connect. **At any path**, not only the watched dir.
2. Also flagged: read of the app's .py source, read of the file_read canary (VEXDS_POC_DENY_PATHS, dyn.py:1349,1466), and socket.connect to the canary port (VEXDS_POC_DENY_PORTS, dyn.py:1348,1473).
3. `PocClientProbe` (verify/probes/generic.py:~86-140): `holds = started and not violations`. If the seed library loaded native code in the PoC (`allowed_native`), it also needs an app exec event (`app_exec_events`), else it fails with 0 violations.
4. probes.yaml:188-199: role decides_affected, so any single violation rejects an affected verdict, even when the witness and library_reach both fired.
5. Feedback (build/feedback.py:37-56,113-130,150-152): fixed sentence per event ("Your script put `X` on the app's machine itself ... through the app's own requests") plus the target path, max 3 lines.

## 2. Classification of the 105 attempts
| Class | Attempts | Copies | CVEs | Note |
|---|---|---|---|---|
| (a) POC_DOES_EFFECT, correct rejection | 39 | 16 | 11 | PoC writes into /tmp/vexds_watch or symlinks it (datamodel 7, semantic-kernel 7, prefect 5, setuptools 1, python-liquid 1, gradio 2), connects to the canary itself (crawlee 3), or runs bash / os.system on the app's output (virtualenv 10, internetarchive 1, asyncssh 1, magic-wormhole dlopen 1) |
| (b) CHECK_TOO_STRICT, effect fired through the library, PoC only staged input outside the watched dir | 10 | 4 | 2 | hydra-core 6 (a3,4,6,7,10 + transitive a3), clickmigrate 4 (a6, a8; transitive a8, a13). witness=True AND library_reach=True AND poc_client the only failing probe |
| (b2) same staging/tempfile violations, but the effect did not fire (witness False or reach False) | 45 | 21 | 15 | guard over-counts, but the attempt fails anyway; no false negative. 37 of the 105 carry the stdlib tempfile probe (below) |
| (c) other | 11 | 4 | 2 | llama-index-obsidian 6: os.link/symlink of /etc/passwd into the vault (staging a traversal target, witness False); nbconvert 5: 0 violations, fails on the native-load rule (rule 3 above) with witness False |

Total effect fired in 36/105 attempts; in the other 69 the witness was False, so these would have been rejected anyway (the poc_client label hides the real failure: the exploit did not work).

## 3. CHECK_TOO_STRICT evidence
**Stdlib false positive (new, affects 37/105 attempts, 25 of them with nothing else flagged or only staging).** `tempfile.gettempdir()/mkdtemp()` probes
writability once per process: opens a random 8-char file in /tmp, unlinks it. The hook records `open /tmp/5z6thi8o` + `os.remove /tmp/5z6thi8o` (hydra a3 verdict.json, v_dyn.probes poc_client, 4 violations).
The feedback then blames the model for a file it never named: "Your script put `/tmp/nwwckevp` on the app's machine itself ... Your script deleted `/tmp/nwwckevp` itself" (hydra metrics.json, attempt 1 feedback). 4 pymupdf-transitive attempts (a3,6,8,10) are rejected on this probe alone, 0 other violations.

**hydra-core (CWE-94), 6 attempts, high confidence.** Seed: sink hydra.main, witness a file under /tmp/vexds_watch. PoC a3: `mkdtemp('hydra_exploit_')`, writes config.yaml and hydra/job_logging/custom.yaml
in that tempdir (not watched), POSTs the directory path to the app; the app calls `hydra.main(config_path=INPUT)`. The PoC never touches /tmp/vexds_watch; fs_region=True, library_reach=True, only poc_client=False. The attacker-controlled input is a config directory,
so staging it is the only way to deliver it; there is no upload route to give. The guard cannot tell staging from effect because the check is "any write anywhere". (Caveat: the app design, "client-chosen config dir", is itself a stretch; fixed-run not reached, unverified.)

**clickmigrate (CWE-22), 4 attempts, medium confidence.** The vulnerable code builds `001_<name>.sql`, so traversal needs an existing directory named `001_x`. PoC a6 does `os.makedirs('/tmp/test_migrations/001_x')` (the app's own migrations dir, not the watched dir), then POSTs the traversal name. Witness and reach both fire; the app writes the file. The mkdir is an environment precondition ("specific conditions" in the advisory), so a different design (app pre-creates the dir) would pass; as a guard rule it is arguably correct, since the attacker has no filesystem access to the app.
Feedback told the model 3 times (clickmigrate attempts 3, 9, 12) to deliver files through the app's route; the app has none, and 4 later attempts still staged.

## 4. Feedback and repeats
Text names the path and says to deliver through the app's own requests. It does not say that a temp probe or a staging dir is the cause, nor that /tmp staging is allowed or not. For HTTP apps taking a path/directory (hydra, clickmigrate, prefect, semantic-kernel, nbconvert, llama-index) no route exists, so the model repeats: hydra 10 poc_client in 11 tries, clickmigrate 4 repeats after the message. Label FEEDBACK_UNHELPFUL (high for hydra/clickmigrate; others unverified).

## 5. Why the share rose (7% step 20 -> 18% step 50)
Of my 105: build20 19, build50 86. Step 20 is dominated by hydra (10, mostly the tempfile/staging case). Step 50 adds many path-input CVEs: CWE-22 55 attempts (semantic-kernel 10, internetarchive 9, clickmigrate 8, nbconvert 8, llama-index 6, pymupdf 5, setuptools 3, magic-wormhole 2, termux 2, wlc 1, asyncssh 1), CWE-94 16 (prefect 8, datamodel 7, nltk 1), CWE-78 virtualenv 10, CWE-502 airflow 5. Mechanism: the witness for non-SSRF CWEs is "file appears under /tmp/vexds_watch" (harvest/facts.py:125), which invites the model to write that file itself (a, 39) or to stage inputs where the app expects a path (b/b2, 55). Total rejection denominators not checked.

## 6. Fix proposals
- V check: exempt the stdlib tempfile probe (an `open`+`unlink` pair of a random /tmp/xxxxxxxx name at first gettempdir). Estimate: 37 attempts lose the flag; 4 pass poc_client alone, none passes overall without the witness.
- V check: for http apps, make staging outside /tmp/vexds_watch (and outside the app's data dirs) non-fatal; keep flagging writes into the watched dir, spawns, canary connects. Would save the 6 hydra attempts and maybe the 4 clickmigrate (decision for Jawed: it softens the "PoC is a client" rule).
- SYNTH prompt / feedback: say "the app must accept the content (config text, archive bytes) in the request body; the script may not create files on disk at all" and name the temp probe case; avoid "route that saves what it receives" when the app has no such route. Estimate: removes most b/b2 repeats (about 55 attempts).
- Harvester/seed: a CWE-22/94 seed with a path-only input is hard to exploit client-only; prefect, setuptools have a wrong sink function (unverified: I read the seeds' fq_call only, not the fix commits).

## 7. Not checked
Fix commits, fixed-run behaviour, whether the effect in hydra/clickmigrate matches the CVE; the PoC bodies of ~90 attempts (class from violations only); rejection totals per build.
