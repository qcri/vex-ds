# datasets/

Constructed benchmarks are written here by the pipeline (for example
`make build SEEDS_DIR=datasets/<name>/spec/seeds DATASET=datasets/<name>`).
The layout of a built dataset is described in the top-level README ("What a
built dataset looks like").

Everything under `datasets/` is git-ignored except this README, `.gitkeep`, and
`paper10/` and `paper10-direct/` (the first v4 builds of the 10 paper seeds, transitive
and direct-import, committed on request). Decide how released datasets are
distributed before committing any (see `wiki/suggestions/repo-restructure.md`).
