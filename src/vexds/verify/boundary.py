"""Shared c.loc-boundary CodeQL query builder for the transitive V_stat.

The transitive V_stat proves reachability to the library's KNOWN-VULNERABLE ENTRY
API (`c.loc`) rather than a raw primitive buried deep in L. This is the query that
made all 10 transitive seeds pass V_stat (SSRF/cmd-inj/SSTI/deser); VstatTaint.ql's
narrower sink missed the deserialization class. `verify/stat.py` (the V_stat that runs in the container)
builds its queries from here.

`boundary_query(fq_call, module, cwe)` returns a complete .ql. The sink is matched
ARG-AGNOSTICALLY (any positional or keyword argument of the c.loc call), so it needs
no per-seed argument index.

Direct seeds use it too (`direct=True`, #103 review): their database is app.py alone,
with no library code to follow, so three things stand in for it. The receiver of a
sink method is a sink too (banks `Prompt(body).text()`), taint passes through a call
into the seed's own library (from the arguments to the result), and data written to
a temp file taints the file's path (`mkstemp`, `write(raw)`, then
`LabelModel().load(tmp_path)`). VstatTaint.ql matched `Prompt.text` as module
`Prompt`, so 6 of the 10 paper10 direct parents had no path; with these, all 10 do.
"""

from __future__ import annotations

PREAMBLE = """import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.dataflow.new.RemoteFlowSources
import semmle.python.ApiGraphs
"""

CATEGORY_BY_CWE = {
    "CWE-918": "ssrf", "CWE-78": "cmd-inj", "CWE-77": "cmd-inj", "CWE-94": "ssti",
    "CWE-95": "ssti", "CWE-502": "deser", "CWE-89": "sqli", "CWE-22": "path-traversal",
    "CWE-59": "path-traversal",
}

_CATEGORY_LABEL = {
    "ssrf": "SSRF (CWE-918): remote input reaches the library request API",
    "cmd-inj": "OS command injection (CWE-78): remote input reaches the library exec API",
    "ssti": "Code injection / SSTI (CWE-94): remote input reaches the library render API",
    "deser": "Deserialization (CWE-502): remote input reaches the library load API",
    "sqli": "SQL injection (CWE-89): remote input reaches the library query API",
    "path-traversal": "Path traversal (CWE-22): remote input reaches the library path API",
}

# per-category extra taint steps (kept minimal + specific). deser payloads often
# arrive as an uploaded file field then get read; allow that read.
_CATEGORY_EXTRA = {
    "deser": ('    or exists(DataFlow::MethodCallNode m | '
              'm.getMethodName() = ["getvalue","getfirst","read"] and '
              'a = m.getObject() and b = m)\n'),
}


def translate_sink(module: str, symbol: str, *, receiver: bool = False) -> str:
    """A RECEIVER-ANCHORED, ARG-AGNOSTIC CodeQL sink predicate for the c.loc
    entry API.

    Matches a call whose callee is the seed's own API, via two disjuncts:
      (1) a method named `symbol`'s last component WHOSE RECEIVER resolves under
          the seed's own top-level module import -- either as a MODULE/class
          object reachable from that import (`yaml.load(...)`, `yacc.yacc(...)`,
          `terminal_controller.execute_command(...)`), or as an INSTANCE
          CONSTRUCTED from it (`proto = CliCommunicationProtocol(); proto.call_tool(...)`,
          `lm = LabelModel(); lm.load(...)`); and
      (2) the resolved `module.member` API node's calls (covers the
          `from mod import member; member(...)` plain-call form).

    The receiver anchor in (1) is what keeps a bare method name from matching an
    UNRELATED same-named call: for a `yaml.load` seed it no longer matches
    `json.load` / an arbitrary `obj.load`, and for a non-requests seed it does
    not match `requests.get`. Taint may still enter ANY positional/keyword
    argument -- the arg-agnostic design is intentional (no per-seed argument
    index); only the callee's identity is tightened here.

    The INSTANCE arm of (1) exists because `getAMember*()` walks member edges
    only; an instance is the RETURN of calling the class, so a method sink on a
    constructed object is unreachable without an explicit `.getReturn()` step.
    Without it the receiver anchor silently matched NOTHING for that shape --
    the sink was never resolved, so V_stat reported 0 paths and a hard-gate seed
    failed admission for a reason unrelated to taint (utcp-cli; snorkel, whose
    advisory mode masked it). Verified with a sink-only CodeQL probe: the
    instance arm restores both, leaves the module-shaped seeds unchanged, and
    still rejects decoys (`FakeProto().call_tool(...)`, `FakeModel().load(...)`,
    `json.load(...)`) -- i.e. it recovers the missed shape without giving back
    the pre-anchor bare-name unsoundness."""
    last = symbol.split(".")[-1]
    mod_parts = [p for p in (module or "").split(".") if p]
    sym_parts = [p for p in symbol.split(".") if p]
    # P8: `fq_call` is `Head.name`, and Head is often the module's own last part
    # (`yaml` + `yaml.load`, `ply.yacc` + `yacc.yacc`). Joining both would repeat
    # it (`yaml.yaml.load`), a chain that exists nowhere, so arm (2) matched no
    # `from mod import name` call. Drop the repeated head.
    if mod_parts and len(sym_parts) > 1 and sym_parts[0] == mod_parts[-1]:
        sym_parts = sym_parts[1:]
    parts = mod_parts + sym_parts
    top = (module.split(".")[0] if module else symbol.split(".")[0])
    chain = f'API::moduleImport("{parts[0]}")'
    for p in parts[1:]:
        chain += f'.getMember("{p}")'
    anyarg = "(k = {c}.getArg(_) or exists(string nm | k = {c}.getArgByName(nm)))"
    # The receiver too, when asked (direct seeds): `Prompt(body).text()` takes no argument.
    method_arg = anyarg.format(c="m")[:-1] + (" or k = m.getObject())" if receiver else ")")
    # The method call's receiver must be a use of SOME member (any depth) of the
    # seed module's import -- i.e. `<recv>.{last}(...)` only counts when `<recv>`
    # actually comes from the seed's module `top` (a bare module `yaml`, an
    # import alias `yacc` from `ply.yacc`, or a class `DoclingDocument` from a
    # submodule of `docling_core`). An unrelated module's same-named method fails
    # this anchor.
    # ... and the same import's CONSTRUCTED INSTANCES (`.getReturn()`), so a
    # method sink invoked on an object built from the seed's package counts too.
    recv_anchor = (
        f'(m.getObject() = '
        f'API::moduleImport("{top}").getAMember*().getAValueReachableFromSource()'
        f' or m.getObject() = '
        f'API::moduleImport("{top}").getAMember*().getReturn().getAValueReachableFromSource())'
    )
    return (
        f'exists(DataFlow::MethodCallNode m | m.getMethodName() = "{last}" and '
        f'{recv_anchor} and ' + method_arg + ")\n    or "
        f'exists(API::CallNode c | c = {chain}.getACall() and '
        + anyarg.format(c="c") + ")"
    )


def direct_steps(top: str) -> str:
    """The extra taint steps of a direct seed's query (see the module docstring)."""
    return (
        f'    or exists(API::CallNode lc | lc = API::moduleImport("{top}").getAMember*().getACall() and\n'
        f'        (a = lc.getArg(_) or a = lc.getArgByName(_)) and b = lc)\n'
        '    or exists(API::CallNode tmp, DataFlow::CallCfgNode w |\n'
        '        tmp = API::moduleImport("tempfile").getMember(["mkstemp", "mktemp", "NamedTemporaryFile"]).getACall() and\n'
        '        w.getScope() = tmp.getScope() and b = tmp and\n'
        '        (w = API::moduleImport("os").getMember("write").getACall() and a = w.getArg(1)\n'
        '         or a = w.(DataFlow::MethodCallNode).getArg(0) and\n'
        '            w.(DataFlow::MethodCallNode).getMethodName() = ["write", "writelines"]))\n'
    )


def build_boundary_query(category: str, sink_pred: str, steps: str = "") -> str:
    label = _CATEGORY_LABEL.get(category, category)
    extra = _CATEGORY_EXTRA.get(category, "") + steps
    return f'''/**
 * @name c.loc-boundary: {label}
 * @kind path-problem
 * @problem.severity error
 * @id vexds/boundary/{category}
 */
{PREAMBLE}
module Cfg implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node src) {{ src instanceof RemoteFlowSource }}
  predicate isSink(DataFlow::Node k) {{ {sink_pred} }}
  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {{
    exists(API::CallNode dec | (dec = API::moduleImport("base64").getMember(["b64decode","urlsafe_b64decode","b16decode"]).getACall()
        or dec = API::moduleImport("binascii").getMember("unhexlify").getACall()) and a = dec.getArg(0) and b = dec)
    or exists(DataFlow::MethodCallNode m | m.getMethodName() = ["decode","encode"] and a = m.getObject() and b = m)
{extra}  }}
}}
module F = TaintTracking::Global<Cfg>;
import F::PathGraph
from F::PathNode source, F::PathNode sink
where F::flowPath(source, sink)
select sink.getNode(), source, sink,
  "SRC=" + source.getNode().getLocation().getFile().getAbsolutePath()
  + " || SNK=" + sink.getNode().getLocation().getFile().getAbsolutePath(),
  source.getNode(), "a remote entry point"
'''


def boundary_query(fq_call: str, module: str, cwe_list, *, direct: bool = False) -> str:
    """Full boundary query for a seed's c.loc. `cwe_list` = seed.cve.cwe. `direct`: the
    database is the app alone (see the module docstring)."""
    category = "deser"
    for c in (cwe_list or []):
        if c in CATEGORY_BY_CWE:
            category = CATEGORY_BY_CWE[c]
            break
    if not direct:
        return build_boundary_query(category, translate_sink(module, fq_call))
    top = module.split(".")[0] if module else fq_call.split(".")[0]
    return build_boundary_query(category, translate_sink(module, fq_call, receiver=True),
                                direct_steps(top))
