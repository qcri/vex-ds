"""VEX generator registry + runners.

`registry.yml` declares which generators we score; `registry.py` loads it; each
tool has a runner under its own subpackage (e.g. `vexds/evaluate/generators/nat/runner.py`).
"""
