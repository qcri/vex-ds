# Live runs of `vexds seed recipe` (#54), 2026-10-20

The two seeds are Jawed's re-keyed paper10-direct seeds from `claude/mutation-transforms` (#34):
utcp-cli 1.1.1 (`CliCommunicationProtocol.call_tool`, reach `_substitute_utcp_args`) and monai
1.4.0 (`utils.pickle_operations` in `monai.data.utils`). Model: the harvester's judge model
(`VEXDS_RECON_MODEL`). Each `runN/<seed>.recipe.json` is `make_recipe()`'s full result: recipe,
harmless INPUT, attempts with their errors, provenance. No keys are in them.

| Run | Code | utcp-cli | monai |
|---|---|---|---|
| 1 | `df09dcf` (prompt v1) | 3 attempts failed in the parser: two replies had a code block before the JSON, one gave the harmless INPUT as plain text | verified, but the harmless INPUT was the whole dict, not the value of INPUT |
| 2 | `3b997a1` (prompt v2) | the recipe ran; 3 attempts failed on guessed import paths (`utcp.client`, `utcp.local`, `utcp.communication_protocols`) | verified, attempt 1 |
| 3 | `a43ffa0` (prompt v3) | **verified, attempt 1**: entered `call_tool` and `_substitute_utcp_args` with INPUT `'hello world'` | **verified, attempt 1**: entered `pickle_operations` with harmless pickled bytes |

Run 3's monai recipe has one inaccurate comment ("INPUT is a dict"; the code passes INPUT as the
bytes value under the `_transforms` key).
