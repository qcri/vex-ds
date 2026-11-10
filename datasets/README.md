# datasets/

Constructed benchmarks are written here by the pipeline (for example
`make build SEEDS_DIR=datasets/<name>/spec/seeds DATASET=datasets/<name>`).
The layout of a built dataset is described in the top-level README ("What a
built dataset looks like").

Everything under `datasets/` is git-ignored except this README, `.gitkeep`, and
`paper10/` and `paper10-direct/` (the first v4 builds of the 10 paper seeds, transitive
and direct-import, committed on request). `paper10-direct/spec/seeds/` also holds the 10 other
direct seeds of the 24 (copier, dulwich, linuxfabrik-lib, numexpr, redshift-connector,
templated_dictionary, flask-reuploaded, owlmixin, pyyaml CVE-2017-18342, transmute-core), committed
2026-11-10 so the rebuild runs from the repo; they have no built samples here yet. Decide how released datasets are
distributed before committing any (see `wiki/suggestions/repo-restructure.md`).
