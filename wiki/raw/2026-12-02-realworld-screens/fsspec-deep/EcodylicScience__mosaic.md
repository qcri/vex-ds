NO: has an MCP server (agent/mcp) but it opens mosaic dataset manifests from the local backend; the lead vame_runner opens local netCDF; no fsspec/reference sink.

Repo EcodylicScience/mosaic (current, default-branch head) @ aa61cc63 (2026-12-01). Clone: ~/vexds-work/realapps/EcodylicScience__mosaic
fsspec pin (lead): uv.lock 2026.2.0 (huggingface-hub, lightning, sleap-io)

App: library + CLI + MCP server (src/mosaic/agent/mcp/server.py, local.py).
MCP tools call mosaic.core.dataset.open_dataset(held.manifest) (mcp/local.py:544-567, 968-977) on manifests already held by the local backend, not on URLs.
Lead file behavior/feature_library/external/vame_runner.py:355-368,1136 wraps xarray.open_dataset on local VAME output. fsspec only via HF/lightning.
