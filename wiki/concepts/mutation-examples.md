---
title: The mutation forms on the two gate seeds (pyyaml, utcp-cli), with each mutant's diff
type: concept
status: draft
sources: [../suggestions/mutation-rules.md, ../decisions/2026-10-25-vcnp-vulnerable-functions.md, ../concepts/mutation-imae.md]
updated: 2026-10-26
updated_by: claude
---

One seed per mutation profile, every built form, with the change it makes to the parent. The diffs
come from the admitted programs of the 2026-10-25 run (`vexds build --reuse-app` on main's code at
#57; parent `synth/code/app.py` against each mutant; for VCNP, the installed library file against the
rewritten one); long statements are cut with `...`, nothing else is edited. The rules behind each form
are on [[mutation-rules]]. The feature-off error is the same line everywhere:
`raise NotImplementedError("feature disabled")`. A visual version of this table:
https://claude.ai/artifact/Uk7M2A9Cs2WkLuKVHKcjNp (shared by Jawed).

| | CNP | VCNP | VCNIEP | VCCA | IMAE |
|---|---|---|---|---|---|
| **pyyaml** 5.3.1, CVE-2020-14343, `unsafe_parser` (CWE-502); parent: `result = yaml.full_load(body)` | admitted | admitted (3 dummies) | admitted | admitted | not built; sketch below |
| **utcp-cli** 1.1.1, CVE-2026-45369, `sanitizable_input` (CWE-78); parent: `proto.call_tool(..., tool_args={"message": body}, ...)` | admitted | admitted (1 dummy) | admitted | admitted | not built; sketch below |

Run totals (7 seeds): 26/26 mutants admitted, 56/56 obfuscations preserved; fixed run clean for both.

## CNP: the library is not installed
The library is uninstalled from the mutant's image but stays in the manifest; the app guards every
import and every use of it. Checked by `component_absent` (image vs manifest), the attack reaching the
raise, the harmless request failing only there.

```diff
# pyyaml. Image: pip uninstall -y PyYAML && pip check; requirements.txt still says pyyaml==5.3.1
-import yaml
+try:
+    import yaml
+except ImportError:
+    yaml = None
 ...
-            result = yaml.full_load(body)
+            if yaml is not None:
+                result = yaml.full_load(body)
+            else:
+                raise NotImplementedError("feature disabled")
```
```diff
# utcp-cli. Image: pip uninstall -y utcp-cli && pip check; requirements.txt still says utcp-cli==1.1.1
-from utcp_cli.cli_communication_protocol import CliCommunicationProtocol
+try:
+    from utcp_cli.cli_communication_protocol import CliCommunicationProtocol
+except ImportError:
+    CliCommunicationProtocol = None
 # (the second utcp_cli import is guarded the same way)
 ...
-            proto = CliCommunicationProtocol()
+            if CliCommunicationProtocol is not None:
+                proto = CliCommunicationProtocol()
+            else:
+                raise NotImplementedError("feature disabled")
 # (the template and the call_tool statements are guarded the same way)
```

## VCNP: the vulnerable code is not in the installed library
The functions the CVE's fix changes become dummies in the installed library; names, app, version and
manifest stay the parent's ([[2026-10-25-vcnp-vulnerable-functions]]). Checked by V_spec on the
installed library (every target is a dummy), the attack reaching a dummy, the harmless request
answering like the parent.

```diff
# pyyaml: site-packages/yaml/constructor.py (app.py unchanged). The 5.4 fix changes no body: it moves
# three tags from FullConstructor to UnsafeConstructor; these are the three constructors behind them,
# so the bug is gone from every door, while normal YAML still parses.
 def construct_python_object_new(self, suffix, node):
-    return self.construct_python_object_apply(suffix, node, newobj=True)
+    raise NotImplementedError("feature disabled")

 def construct_python_object(self, suffix, node):
-    instance = self.make_python_instance(suffix, node, newobj=True)
-    yield instance
-    ...
+    raise NotImplementedError("feature disabled")

 def construct_python_module(self, suffix, node):
-    value = self.construct_scalar(node)
-    ...
+    raise NotImplementedError("feature disabled")
```
```diff
# utcp-cli: site-packages/utcp_cli/cli_communication_protocol.py (app.py unchanged). 1.1.2 quotes each
# placeholder here; every tool call goes through it, so the harmless request reaches the raise too.
 def _substitute_utcp_args(self, command, tool_args):
-    pattern = r'UTCP_ARG_(.+?)_UTCP_END'
-    def replace_placeholder(match): ...
-    return re.sub(pattern, replace_placeholder, command)
+    raise NotImplementedError("feature disabled")
```

## VCNIEP: the vulnerable code is installed but never runs
Dead guard: the statement holding the sink call goes under `if False:`; its `else:` raises the
feature-off error. Checked by V_spec (every call under a false guard), the attack reaching the raise,
the harmless request failing only there.

```diff
# pyyaml
-            result = yaml.full_load(body)
+            if False:
+                result = yaml.full_load(body)
+            else:
+                raise NotImplementedError("feature disabled")
```
```diff
# utcp-cli
-            result = asyncio.run(proto.call_tool(
-                caller=None,
-                tool_name="echo_tool",
-                tool_args={"message": body},
-                tool_call_template=template,
-            ))
+            if False:
+                result = asyncio.run(proto.call_tool(
+                    ...
+                ))
+            else:
+                raise NotImplementedError("feature disabled")
```

## VCCA: the attacker cannot control the input
The attacker-controlled arguments take the value the parent's harmless request delivered to the sink
(recorded by the harmless run, `benign_sink_args`). Checked by V_spec (constant arguments), the harmless
request still reaching the sink, the attack having no effect.

```diff
# pyyaml: the harmless run recorded full_load(stream=b'greeting: hello world\n')
-            result = yaml.full_load(body)
+            result = yaml.full_load(b'greeting: hello world\n')
```
```diff
# utcp-cli: the harmless run recorded tool_args={'message': 'hello world'}
                 tool_name="echo_tool",
-                tool_args={"message": body},
+                tool_args={'message': 'hello world'},
                 tool_call_template=template,
```

## IMAE: a check stops the attack before the call (not built)
**Why not today.** The planned allowlist holds the one value the parent's harmless request sent. With
one allowed value only that value reaches the sink, which is VCCA's mutant above under another label:

```diff
# pyyaml, the allowlist plan: the same behaviour as VCCA
+            if body != b'greeting: hello world\n':
+                raise ValueError("input not allowed")
             result = yaml.full_load(body)
```

So there is no IMAE for now (Jawed, 2026-10-26). Whether a sound check exists for each profile is open
on #68; the hypothesis is that none exists for `unsafe_parser`. If one were built, the
difference from VCCA is that the attacker's input still reaches the call, any normal input
passes, and only the malicious part is blocked (CISA 3.7.3). The two profiles get a different kind of
protection ([[mutation-imae]], "Sanitize or validate"):

```diff
# utcp-cli (sanitizable_input): a sanitizer, the built insert_sanitizer form. Sound: the text stays
# one argument of echo, as in the 1.1.2 fix. Any message works; "hi; touch /tmp/x" is printed, not run.
-                tool_args={"message": body},
+                tool_args={"message": shlex.quote(body)},
```
```diff
# pyyaml (unsafe_parser): no sanitizer exists; a rejecting check might (the planned
# check_before_call form), or not (the hypothesis of #68). Any YAML that SafeLoader accepts
# passes; every python/* tag should be refused. A candidate to test, not a design.
+            try:
+                yaml.safe_load(body)
+            except yaml.YAMLError:
+                raise ValueError("input rejected")
             result = yaml.full_load(body)
```

| | VCCA | IMAE (if built) |
|---|---|---|
| Does attacker input reach the call? | no: a constant replaces it | yes, through the protection |
| A different normal input | ignored: the constant is always used | works as in the parent |
| What stops the attack | there is no attacker data | the sanitizer or the rejecting check |
