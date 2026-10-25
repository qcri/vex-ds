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
