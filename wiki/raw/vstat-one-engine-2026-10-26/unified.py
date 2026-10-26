"""Prototype: ONE CodeQL V_stat query for direct and transitive seeds.

Differences from boundary.py:
  1. sources: ThreatModelSource (remote + commandargs + environment + stdin + file),
     not RemoteFlowSource only, so CLI-transport seeds are covered;
  2. sink: any argument of the seed call OR its receiver (`Prompter(t).render()`
     takes no argument; the input enters through the constructor);
  3. step: an argument of a call into the seed's own package taints the result
     (constructing a seed object from input taints the object);
  4. step (file-mediated): data written to a temp file taints the file's path
     (os.write on a mkstemp fd; open(p, 'w...').write(data)).
"""
import re
import sys
from pathlib import Path

_src = Path(sys.argv[1] if len(sys.argv) > 1 else "/w/src") / "vexds/verify/boundary.py"
_ns: dict = {}
exec(compile(_src.read_text(), str(_src), "exec"), _ns)
translate_sink = _ns["translate_sink"]


def sink_pred(module: str, fq_call: str) -> str:
    s = translate_sink(module, fq_call)
    # first arm (method call): also accept the receiver as the sink node
    return s.replace(
        '(k = m.getArg(_) or exists(string nm | k = m.getArgByName(nm))))',
        '(k = m.getArg(_) or exists(string nm | k = m.getArgByName(nm)) or k = m.getObject()))', 1)


def query(module: str, fq_call: str, *, file_step: bool = True, ctor_step: bool = True,
          sanitizers: list[str] = ()) -> str:
    top = (module or fq_call).split(".")[0]
    steps = [
        # decoders (as boundary.py)
        'exists(API::CallNode dec | (dec = API::moduleImport("base64").getMember(["b64decode","urlsafe_b64decode","b16decode"]).getACall()'
        ' or dec = API::moduleImport("binascii").getMember("unhexlify").getACall()) and a = dec.getArg(0) and b = dec)',
        'exists(DataFlow::MethodCallNode m | m.getMethodName() = ["decode","encode","getvalue","getfirst","read"] and a = m.getObject() and b = m)',
    ]
    if ctor_step:
        steps.append(
            f'exists(API::CallNode c | c = API::moduleImport("{top}").getAMember*().getACall() and '
            '(a = c.getArg(_) or exists(string nm | a = c.getArgByName(nm))) and b = c)')
    if file_step:
        # File-mediated input: data written in a function taints the file that
        # function creates (a temp file from mkstemp / NamedTemporaryFile, or the
        # path given to open), so the path that reaches the seed call is tainted.
        write = ('(exists(API::CallNode w | w = API::moduleImport("os").getMember("write").getACall() and a = w.getArg(1) and w.getScope() = {s})'
                 ' or exists(DataFlow::MethodCallNode w | w.getMethodName() = ["write","writelines"] and a = w.getArg(0) and w.getScope() = {s}))')
        steps += [
            'exists(API::CallNode mk | mk = API::moduleImport("tempfile").getMember(["mkstemp","NamedTemporaryFile"]).getACall() and '
            + write.format(s="mk.getScope()") + ' and b = mk)',
            'exists(API::CallNode op | op = API::builtin("open").getACall() and '
            + write.format(s="op.getScope()") + ' and b = op.getArg(0))',
        ]
    step_body = "\n    or ".join(steps)
    # Xi_cwe sanitizers (resources/xi_cwe.yaml, the list Mut and V_spec use): the
    # result of a call to one is clean.
    bars = []
    for sym in sanitizers:
        parts = sym.split(".")
        if len(parts) == 2 and parts[0][:1].islower():
            bars.append(f'n = API::moduleImport("{parts[0]}").getMember("{parts[1]}").getACall()')
    barrier = ("  predicate isBarrier(DataFlow::Node n) { " + " or ".join(bars) + " }\n") if bars else ""
    return f'''/**
 * @name vexds V_stat: input reaches the seed call
 * @kind path-problem
 * @problem.severity error
 * @id vexds/vstat
 */
import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.Concepts
import semmle.python.ApiGraphs

module Cfg implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node src) {{ src instanceof ThreatModelSource }}
  predicate isSink(DataFlow::Node k) {{ {sink_pred(module, fq_call)} }}
  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {{
    {step_body}
  }}
{barrier}}}
module F = TaintTracking::Global<Cfg>;
import F::PathGraph
from F::PathNode source, F::PathNode sink
where F::flowPath(source, sink)
select sink.getNode(), source, sink, "input reaches the seed call", source.getNode(), "source"
'''


if __name__ == "__main__":
    print(query(sys.argv[2], sys.argv[3]))
