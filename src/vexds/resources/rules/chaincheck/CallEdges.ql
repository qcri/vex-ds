/**
 * @name chain-check call edges
 * @description The library release's resolved call graph: one row per call made inside a
 *              function, with what the call resolved to. A library function (`call`), a class
 *              of the release, i.e. its constructor (`class`), or an outside API by the name it
 *              is imported under (`api`: `pickle.load`, `urllib.request.urlopen`, `open`).
 *              chain-check walks these rows from the entry point to the root cause and on to
 *              the sink. Resolution is CodeQL's own (type tracking through self, cls, super,
 *              imports and returned functions), not chain-check's ast guesses.
 * @kind table
 * @id vexds/chaincheck/call-edges
 */

import python
import semmle.python.dataflow.new.internal.DataFlowDispatch as D
import semmle.python.ApiGraphs

/** The dotted name an outside API node is reached by: a module import, a builtin, a member. */
string apiName(API::Node n) {
  n = API::moduleImport(result) and not result.matches("%.%.%.%")
  or
  n = API::builtin(result)
  or
  exists(API::Node p, string a, string s0 |
    s0 = apiName(p) and n = p.getMember(a) and result = s0 + "." + a and s0.length() < 100
  )
}

from CallNode call, Function caller, string kind, string tpath, string tqual
where
  caller = call.getScope() and
  (
    exists(Function f | D::resolveCall(call, f, _) |
      kind = "call" and
      tpath = f.getLocation().getFile().getRelativePath() and
      tqual = f.getQualifiedName()
    )
    or
    exists(Class c | D::resolveClassCall(call, c) |
      kind = "class" and
      tpath = c.getLocation().getFile().getRelativePath() and
      tqual = c.getQualifiedName()
    )
    or
    exists(API::Node n | n.getACall().asCfgNode() = call |
      kind = "api" and tpath = "" and tqual = apiName(n)
    )
  )
select caller.getLocation().getFile().getRelativePath(), caller.getQualifiedName(), kind, tpath, tqual
