# Sink recipes for the other paper seeds (#54 step 4), 2026-10-26

`vexds seed recipe <seed> --no-cache --out ...` on main at `a903b87` (prompt v6, the check after #56 and #64),
for the paper10-direct seeds that had no generated recipe: pyyaml, pyjwt, snorkel, banks, ai-prompter,
giskard-agents (ply is being dropped; monai, utcp-cli and terminal-controller are in
`../2026-10-25-recipe-generation/`). Each with its seed's own `library_reach_function`. No seed file changed.

| Seed | Result | Call form |
|---|---|---|
| pyyaml | verified, attempt 1 | right: `yaml.full_load(INPUT)` |
| banks | verified, attempt 1 | right: `Prompt(INPUT).text()` |
| ai-prompter | verified, attempt 1 | **wrong argument**: `INPUT` is `render()`'s data; the attacker controls `template_text` |
| pyjwt | verified, attempt 1 | weak: `try/except Exception: pass` around the call; the "harmless" inputs are `file://` URLs |
| snorkel | verified, attempt 1 | weak: the recipe writes the pickle file at `INPUT`'s path itself, then loads it |
| giskard-agents | not run | `ChatWorkflow.chat` not found in giskard-agents 0.3.3 (the seed's sink does not resolve) |

Three ways a verified recipe can still be wrong, which the check did not see (raised on #54):
1. the input lands in a harmless parameter (the check asks whether `INPUT` reaches the call, not which
   parameter);
2. the recipe catches its own error, hiding it from the "no error" rule;
3. the recipe makes the attacker's content (writes the file at `INPUT`'s path), like the monai
   `pickle.dumps(INPUT)` case the as-is rule catches.
For pyyaml, snorkel, banks, ai-prompter the seed's reach is the sink itself, so which path ran inside it is
not checked (`checked` says so).
