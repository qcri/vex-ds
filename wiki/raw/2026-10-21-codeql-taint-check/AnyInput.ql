/**
 * @name reach-routes: CodeQL alone, every threat model (CLI, stdin, env, files, database)
 * @kind problem
 * @id vexds/rr-any
 * @problem.severity error
 */
import python
import semmle.python.dataflow.new.TaintTracking
import semmle.python.Concepts
import common

module Cfg implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node s) { s instanceof ThreatModelSource }
  predicate isSink(DataFlow::Node s) { isKnownSinkArg(s) }
}
module Flow = TaintTracking::Global<Cfg>;
from DataFlow::Node src, DataFlow::Node snk
where Flow::flow(src, snk)
select snk, src.(ThreatModelSource).getThreatModel() + ": " + src.getLocation().getFile().getRelativePath() + ":" + src.getLocation().getStartLine()
