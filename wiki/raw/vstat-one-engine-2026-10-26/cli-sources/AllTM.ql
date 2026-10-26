/** @kind problem @id vexds/tm-all */
import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.dataflow.new.RemoteFlowSources
import semmle.python.Concepts
import semmle.python.ApiGraphs
module Cfg implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node s) { s instanceof ThreatModelSource }
  predicate isSink(DataFlow::Node k) { k = API::moduleImport("yaml").getMember("load").getACall().getArg(0) }
}
module F = TaintTracking::Global<Cfg>;
from DataFlow::Node s, DataFlow::Node k where F::flow(s, k)
select k.getLocation().getStartLine(), s.(ThreatModelSource).getThreatModel()
