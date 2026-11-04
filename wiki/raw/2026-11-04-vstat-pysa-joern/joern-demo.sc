// Same logic as .claude/exp/codebadger/joern/taint_all.sc (CodeBadger's taint_flows_auto): calls matched by short name.
import io.shiftleft.codepropertygraph.generated.nodes._
import io.shiftleft.semanticcpg.language._
import java.io.File

@main def exec(appsDir: String) = {
  new File(appsDir).listFiles.filter(_.isDirectory).sortBy(_.getName).foreach { d =>
    val t0 = System.currentTimeMillis
    importCode(inputPath = d.getAbsolutePath, projectName = d.getName, language = "PYTHONSRC")
    val sources = cpg.call.name("read").l
    val sinkCalls = cpg.call.name("load").l
    val sinks: List[CfgNode] = sinkCalls.flatMap(c => c :: c.argument.l)
    val flows = if (sources.isEmpty || sinkCalls.isEmpty) List() else sinks.reachableByFlows(sources).l
    println(f"RESULT ${d.getName}%-14s joern_flows=${flows.size}  (${(System.currentTimeMillis - t0) / 1000.0}s)")
    workspace.reset
  }
}
