/**
 * @name VEX-DS V_stat (construction): external input reaches the seed sink
 * @description CONSTRUCTION-side reachability V_stat (verify.py ::
 *              _v_stat_codeql). Reports a tainted data flow from a
 *              remote/CLI/env source to a call of the seed's
 *              `cve.location.fq_call` symbol. Formerly shipped as
 *              resources/rules/codeql/RelabelTaint.ql (retired) and dual-used by the
 *              CodeQL re-labeler; relocated + renamed per PR #7 review A4 --
 *              CodeQL is the engine that CONSTRUCTS the transitive cohort's
 *              labels, so it must never double as the "independent" re-labeler
 *              (kappa against itself is tautological). The independent
 *              re-labeler for the transitive cohort is Pysa
 *              (vexds/relabel/pysa.py).
 * @kind path-problem
 * @id vexds/vstat-taint
 * @problem.severity error
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.dataflow.new.RemoteFlowSources
import semmle.python.ApiGraphs

/**
 * The seed sink symbol, injected by the driver at query-compile time via the
 * external predicate below. The driver writes a small CSV/extensible predicate
 * file `sink.txt` containing the dotted symbol (e.g. "pickle.loads") so a single
 * query serves every seed without editing the .ql source.
 */
external predicate seedSink(string dottedName);

/** A call to the seed's sink symbol, resolved through import aliases. */
class SeedSinkCall extends DataFlow::Node {
  SeedSinkCall() {
    exists(string dotted, API::Node target |
      seedSink(dotted) and
      target = apiNodeForDotted(dotted) and
      this = target.getACall()
    )
  }
}

/**
 * Map a dotted name to an API node. Handles the seed set actually present in
 * datasets/rq1_run2: two-part `module.member` (pickle.loads, os.system,
 * subprocess.run), and bare names that are either builtins (eval, exec) or
 * `from mod import name` imports (urlopen). Import aliases are resolved by the
 * API graph, so the `alias_imports` obfuscator is covered.
 */
bindingset[dotted]
API::Node apiNodeForDotted(string dotted) {
  // Two-part dotted: module.member
  exists(string modu, string mem |
    modu = dotted.regexpCapture("^([^.]+)\\.([^.]+)$", 1) and
    mem = dotted.regexpCapture("^([^.]+)\\.([^.]+)$", 2) and
    result = API::moduleImport(modu).getMember(mem)
  )
  or
  // Bare name: a builtin (eval/exec) ...
  not dotted.matches("%.%") and
  result = API::builtin(dotted)
  or
  // ... or a member of any module reached via `from mod import name`.
  not dotted.matches("%.%") and
  result = API::moduleImport(_).getMember(dotted)
}

module RelabelConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { source instanceof RemoteFlowSource }

  predicate isSink(DataFlow::Node sink) {
    exists(SeedSinkCall c | sink = getSinkArg(c))
  }
}

/** Positional args of a sink call are where adversary data must land. */
DataFlow::Node getSinkArg(SeedSinkCall c) {
  exists(CallNode call | call = c.asCfgNode() | result.asCfgNode() = call.getAnArg())
}

module RelabelFlow = TaintTracking::Global<RelabelConfig>;

import RelabelFlow::PathGraph

from RelabelFlow::PathNode source, RelabelFlow::PathNode sink
where RelabelFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "External input reaches the seed sink."
