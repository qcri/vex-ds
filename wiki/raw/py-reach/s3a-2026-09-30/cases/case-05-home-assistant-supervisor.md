# Case 05 — home-assistant/supervisor + GitPython (CVE-2022-24439) — **affected**

| Field | Value |
|---|---|
| Application | `home-assistant/supervisor` — 2229 stars; the Supervisor of Home Assistant OS (a genuinely deployed product) |
| Vulnerable-state ref | `83265c4dc5b111a7ee57580ea4d25342c0f25598` (2022-12-29) |
| Fix evidence | `32d0d84c5375` — *"Bump gitpython from 3.1.29 to 3.1.30 (#4074)"*, 2022-12-30 |
| CVE / CWE | CVE-2022-24439 / GHSA-hcpj-qp55-gfph — **CWE-20, CWE-94** → `taint_style` |
| Vulnerable range | `<= 3.1.29`, first patched `3.1.30` |
| Library as pinned | `requirements.txt:17` → `gitpython==3.1.29` — exact pin, the **last** vulnerable version |

## Criterion check — all four PASS

| # | Criterion | Evidence |
|---|---|---|
| 1 | CWE maps | CWE-94 → `taint_style` |
| 2 | Uses the library | `gitpython==3.1.29` pinned; `supervisor/store/git.py` |
| 3 | Addressed | Bump `32d0d84c5375` to 3.1.30, one day after the pin |
| 4 | Reachable | Sink on the add-on-store path — below. **py-reach not run** (`REACH-STATIC`) |

## Sink and taint path

    supervisor/store/git.py:96-101
        _LOGGER.info("Cloning add-on %s repository", self.url)
        self.repo = await self.sys_run_in_executor(
            ft.partial(git.Repo.clone_from, self.url, str(self.path), **git_args)
        )                                                    <-- c.loc

`self.url` is the URL of an **add-on repository the user adds** through the Supervisor API
(`/store/repositories`). Home Assistant's add-on model is built around third-party stores, so
an operator-supplied URL reaching `clone_from` is the normal, documented flow — not an edge case.

## Notes for the build

- **Witness `filesystem`**, payload `ext::sh -c touch% /tmp/vexds_pwned`.
- The call is `await`ed through `sys_run_in_executor`, so the PoC driver must let the event
  loop run; `SynthSpec.expected_entrypoint` has to start the Supervisor's asyncio app, not
  call the function directly.
- Heavier to stand up than Case 04: Supervisor expects a Docker socket and a running HA OS
  environment. Budget more time for the closure than for kapitan.
- The pin sits exactly on the boundary (`3.1.29` = last vulnerable), which makes the
  `fixed` mutation a single-patch bump to `3.1.30`.
