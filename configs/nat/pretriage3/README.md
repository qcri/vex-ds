# Patched blueprint: six pre-triage and tool fixes (`nat3-cisa-gemma4-26b-a4b-pretriage3`)

`pre-triage-tool-fixes.patch` is `git diff 501a448 d2856e1 -- src` of the fork
[JK-code505/vulnerability-analysis](https://github.com/JK-code505/vulnerability-analysis),
branch `pr218-vexds-fixes`: NVIDIA's PR #218 head (501a448, CISA vocabulary) plus six
cherry-picked commits, one fix each. The same six commits on NVIDIA develop (a524fef) are
branch `pretriage-fixes`, posted upstream on 2026-11-25 as one PR each (issue
[#220](https://github.com/NVIDIA-AI-Blueprints/vulnerability-analysis/issues/220)); each PR's
fix commit has the same `git patch-id --stable` as its row here (#226 sits on #221's commit).

| # | fix | pr218-vexds-fixes | pretriage-fixes (on develop) | NVIDIA PR |
|---|---|---|---|---|
| 1 | pre-triage finds dist-info dirs by the PEP 503 / wheel-normalised name | 68b598a | 96e272d | #221 |
| 2 | reverse dependencies: scan site-packages, exact `Requires-Dist` names, no extras-only lines | 0471a0c | 142262b | #226 |
| 3 | file tools resolve rootfs-relative and container-absolute paths under the filesystem root | 9c6f86b | 847e55b | #222 |
| 4 | pre-triage also searches the input's `package_hint` | aaa1a9a | 77422b2 | #223 |
| 5 | `list_python_packages` lists a site-packages dir given as `search_path` | ee7656b | 50994a0 | #224 |
| 6 | no NOT APPLICABLE early exit on fixed versions only the CVE report states | d2856e1 | 3d5588c | #225 |

The cherry-picks applied without conflicts; the fork's own tests pass on both branches
(980 on develop + fixes, 1048 on 501a448 + fixes). The patch has no test files: the image's
`/workspace` has no `tests/`.

Build (on the released image `vuln-analysis:pr218-501a448`, so the label names one patch):

```bash
P=configs/nat/pretriage3/pre-triage-tool-fixes.patch
docker build -f configs/nat/pretriage3/Dockerfile \
    --label vexds.blueprint.patch=$(sha256sum $P | cut -d' ' -f1) \
    -t vuln-analysis:pr218-501a448-pretriage3 configs/nat/pretriage3
```

Built 2026-11-24: `sha256:4e05587083b4…`, label `vexds.blueprint.patch=47614f78…`.
Entry: `nat3-cisa-gemma4-26b-a4b-pretriage3` (no web search, as the released
`nat3-cisa-gemma4-26b-a4b`): the paper's "fixes" generator (run tags
`cisa-pretriage3-nosearch-1` and `-obf`, vexds e0f34fee, this image). A web-search variant
(SearXNG) is in PR #167, not here.
`tests/integration/test_nat3_pretriage3_docker.py` runs each fixed function in the released
and the patched image. Regenerating the patch from the fork:

```bash
git -C <fork clone> diff 501a448 pr218-vexds-fixes -- src > configs/nat/pretriage3/pre-triage-tool-fixes.patch
```

A changed patch is a new entry (preflight checks the file's sha256 and the image label).
