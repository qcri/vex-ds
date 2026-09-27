# Retired experiment scripts

Not part of the live RQ flow (see `../README.md` for that). Kept as provenance;
none is wired into the Makefile. Run manually from the repo root if ever needed,
e.g. `.venv-host/bin/python experiments/_retired/<script>.py ...`.

| script | why retired |
|---|---|
| `prep_transitive_seeds.py` | One-shot migration that generated the committed `seeds/*_transitive.yaml` from fixtures built by `transitive_synth_faithful7.py` — a script that no longer exists in the repo, so this cannot run. Its output (the seeds) is committed. |
| `synth_transitive_run.py` | Single-seed generate+verify tester. Superseded by `run_rq1.py --synthesize`, which runs the same LLM-closure + V-gate loop over the whole seed set with full instrumentation. |
| `verify_seeds.py` | Seed-fidelity gate from the 2026-07 seed audit (declared sink must exist in the pinned package). The frozen seed set has passed it; re-run it whenever a seed is added or edited. |
| `transitive_vstat_shadow.py` | Shadow-mode CodeQL V_stat metric that produced the evidence for `docs/DECISION-vstat-shadow-mode.md`. The decision is made (CodeQL is the hard gate); targets the superseded `datasets/transitive_synth`. Its former `make vstat-shadow` target was removed with the retirement. |
