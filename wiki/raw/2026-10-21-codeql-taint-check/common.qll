import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.ApiGraphs
import generated

/** A parameter of a route function: "the input enters here". */
predicate routeParam(DataFlow::Node n, string label) {
  exists(DataFlow::ParameterNode p, Function f |
    n = p and routeFunc(f) and p.getParameter() = f.getAnArg() and
    not p.getParameter().getName() in ["self", "cls"] and
    label = f.getName() + "(" + p.getParameter().getName() + ")"
  )
}

/** A cross-process hop CodeQL cannot see: pool.<map>(partial(g, ...), items) -> g's parameters. */
predicate poolHop(DataFlow::Node a, DataFlow::Node b) {
  exists(DataFlow::MethodCallNode c, DataFlow::CallCfgNode pc, Function g, DataFlow::ParameterNode p |
    c.getMethodName() in ["map", "imap", "imap_unordered", "starmap", "apply_async", "submit"] and
    a = c.getArg(1) and
    pc = API::moduleImport("functools").getMember("partial").getACall() and
    c.getArg(0).getALocalSource() = pc and
    pc.getArg(0).asExpr().(Name).getId() = g.getName() and
    p.getParameter() = g.getAnArg() and b = p
  )
}
