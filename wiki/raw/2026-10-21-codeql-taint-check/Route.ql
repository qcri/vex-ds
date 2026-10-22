/**
 * @name reach-routes: CodeQL guided by the route (route parameters as sources, pool hops bridged)
 * @kind problem
 * @id vexds/rr-route
 * @problem.severity error
 */
import python
import semmle.python.dataflow.new.TaintTracking
import common

module Cfg implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node s) { routeParam(s, _) }
  predicate isSink(DataFlow::Node s) { isKnownSinkArg(s) }
  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { poolHop(a, b) }
}
module Flow = TaintTracking::Global<Cfg>;
from DataFlow::Node src, DataFlow::Node snk, string label
where Flow::flow(src, snk) and routeParam(src, label)
select snk, label
