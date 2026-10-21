---
title: PoC faithfulness - what the PoC may and may not do, and how V_dyn checks it
type: suggestion
status: draft
sources: [../decisions/2026-09-30-synth-targets.md, ../decisions/2026-10-07-alignment-code-pass.md, vdyn-attribution-f4-f5.md, ../../src/vexds/build/prompt.py, ../../src/vexds/verify/dyn.py, ../../src/vexds/verify/probes/net.py, ../../src/vexds/sandbox/docker.py]
updated: 2026-10-07
updated_by: claude
---

Replaces follow-up F1 of the alignment review ("one shared rule for what the PoC script may do").
Writing that rule kept failing because the rules describe a proxy, not the goal. This page
states the goal, the split Jawed agreed on 2026-10-07, what V_dyn checks today against it, and
how to check it properly. **The split is agreed; the enforcement and the new prompt rules are
for review.** Revises decision 16 of [[2026-09-30-synth-targets]] if adopted.

## 1. The goal

A sample is faithful when **the probes fire because the targeted vulnerable call (the Sink),
reached through the app, processed the PoC's input**: cause and consequence both belong to the
CVE. The PoC is unfaithful when the probes fire without that cause.

How the PoC builds its input does not matter. Running a helper process, writing a temp file or
importing the vulnerable library to serialise a payload object are all faithful, because the
cause is still the Sink processing the input.

## 2. The split (agreed 2026-10-07)

**The PoC may:**
- build the payload any way it likes: compute it, start helper processes, write temporary files;
- use the standard library or any installed package, including the vulnerable library itself
  (e.g. `torch.save` or `yaml.dump` to craft the object);
- put commands or code inside the payload: that is the exploit;
- retry, or send several requests when the exploit needs them;
- read files other than the app's source.

**The PoC may not:**
1. create the effect itself, directly or through a child process (write into the watched
   directory);
2. contact the SSRF canary itself;
3. reach the effect through another door: another endpoint, another bug, or another function
   than the Sink;
4. start, stop, replace or modify the app or the harness;
5. read the app's source files at run time (Jawed, poc-form Q2, 2026-10-01).

## 3. What V_dyn checks today, against the split

Today the PoC runs in the same container as the app, as the same user, so V_dyn cannot tell
who wrote a file. Decision 16 therefore watches the PoC and **forbids everything that could
lead to (1)**: any file write, any process start, any native-code load (`ctypes.dlopen`, because
a native write is invisible to the hook). The audit decides the verdict (`poc_client`,
attribution role).

|