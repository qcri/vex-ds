/**
 * @name reach-routes: CodeQL alone, remote sources
 * @kind problem
 * @id vexds/rr-remote
 * @problem.severity error
 */
import python
import semmle.python.dataflow.new.TaintTracking
import semmle.python.dataflow.new.RemoteFlowSources
import common

module Cfg implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node s) { s instanceof RemoteFlowSource }
  predicate isSink(DataFlow::Node s) { isKnownSinkArg(s) }
}
module Flow = TaintTracking::Global<Cfg>;
from DataFlow::Node src, DataFlow::Node snk
where Flow::flow(src, snk)
select snk, "remote: " + src.getLocation().getFile().getRelativePath() + ":" + src.getLocation().getStartLine()
