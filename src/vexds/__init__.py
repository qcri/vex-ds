"""VEX-DS: a framework that generates VEX-justification-labelled vulnerability datasets."""

__version__ = "0.2.0"

# Docker images built by the framework carry this suffix, so images built by a
# different framework version (e.g. the v3 checkout) are never reused by mistake.
IMAGE_VERSION = "v" + __version__.replace(".", "-")
# TEMPORARY (branch claude/poc-form): unique image suffix so parity runs in this
# worktree never reuse or delete another worktree's images. REVERT BEFORE MERGE.
IMAGE_VERSION += "-pcfA"
