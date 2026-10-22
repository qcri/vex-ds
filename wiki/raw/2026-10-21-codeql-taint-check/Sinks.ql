/**
 * @name reach-routes: the sink calls present
 * @kind problem
 * @id vexds/rr-sinks
 * @problem.severity note
 */
import python
import common
from API::CallNode c
where c = knownSinkCall()
select c, "sink call"
