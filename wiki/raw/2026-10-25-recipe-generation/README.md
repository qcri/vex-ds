# Can the recipe generator do the seeds Jawed hand-wrote? 2026-10-25

`vexds seed recipe <seed> --no-cache` on Jawed's re-keyed paper10-direct seeds (from `claude/mutation-transforms`,
#34), after the check was fixed to follow the input (#57 review). The model never sees the seed's own recipe.

| File | Prompt | Result |
|---|---|---|
| `terminal_controller.v3.recipe.json` | v3 (the sink's source only) | verified on attempt 3: attempts 1-2 dropped the input and the check said so |
| `utcp_cli.v3.recipe.json` | v3 | not verified after 3 attempts: every one used a `{...}` placeholder the library never substitutes |
| `utcp_cli.v4.recipe.json` | v4 (also the reach function's and the directly called functions' source) | verified on attempt 1, with `UTCP_ARG_filename_UTCP_END`, the form `_substitute_utcp_args` expects |

So with the check following the input and the prompt showing one level deeper, the generator writes the
recipes Jawed hand-wrote for utcp-cli and terminal-controller; monai's 20 Oct recipe already had his call form.

## Prompt v5 and the stricter check (#56 review, 2026-10-25)
After Jawed's #56 review the check changed: no error allowed after entering; two different harmless
inputs whose results must differ (instead of the input appearing verbatim in the result); `INPUT` read
as code; each input with text of 3+ characters; the sink must get `INPUT` itself; a reach outside the
library (`--reach pickle.loads` for monai, detected on its C call). Run on the same three seeds.

| File | Code | Result |
|---|---|---|
| `monai.v5-pickled-input.recipe.json` | `4fa9f8d` | verified, attempt 2, but **a false pass**: the recipe does `pickle.dumps(INPUT)` and passes those bytes, so the app it leads to never unpickles what a client sends. Led to the as-is rule (`8e8af7d`) |
| `monai.v5-reach-unnamed.recipe.json` | `8e8af7d` | not verified after 3 attempts: the feedback said only "its reach function never ran", and the model kept the encode path. Led to naming the reach in the prompt and the feedback (`df7a16b`) |
| `monai.v5.recipe.json` | `df7a16b` | **verified, attempt 1**: `pickle_operations({"sample_transforms": INPUT}, key="_transforms", is_encode=False)` with two pickles as INPUT; `pickle.loads` ran; Jawed's call form |
| `utcp_cli.v5.recipe.json` | `df7a16b` | **verified, attempt 1**: `UTCP_ARG_query_UTCP_END`, the form `_substitute_utcp_args` expects |
| `terminal_controller.v5.recipe.json` | `df7a16b` | **verified, attempt 1**: `execute_command(command=INPUT)`, Jawed's call form (v3 needed `echo {INPUT}`, which the old check forced) |

Correction to the v3 row above: terminal-controller's attempts 1-2 did not drop the input. Both were
rejected by the old "what it returned does not contain INPUT" test (a shell returns the command's
output, not the command), as Jawed suspected on #56; that is why attempt 3 wrapped it in `echo {INPUT}`.

All three of Jawed's hand-written recipes are now generated and verified on the first attempt. Limits:
for terminal-controller the reach is the sink itself, so which path ran inside it is not checked (said so
in `checked`); monai needs `--reach pickle.loads`, since its seed's reach is the sink.
