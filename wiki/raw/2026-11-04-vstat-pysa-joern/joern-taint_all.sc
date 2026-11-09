// CodeBadger's taint_flows_auto logic (src/tools/queries/taint_flows_auto.scala), run per sample.
// Sources/sinks/sanitizers are matched by short call name, as CodeBadger does.
import io.shiftleft.codepropertygraph.generated.nodes._
import io.shiftleft.semanticcpg.language._
import java.io.{File, PrintWriter}

// CodeBadger's default Python sources + the two our apps use (rfile.read, request.get_data)
val SRC = "input|raw_input|argv|environ|getenv|args|form|json|data|cookies|headers|files|read|get_data"
def seedOf(group: String): (String, String) = group match {
  case g if g.startsWith("terminal")   => ("execute_command", "quote")
  case "pyyaml-transitive"             => ("load", "")
  case _                               => ("full_load", "")
}

@main def exec(samplesDir: String, outFile: String) = {
  val out = new PrintWriter(new File(outFile))
  val metas = new File(samplesDir).listFiles.filter(_.isDirectory).sortBy(_.getName).flatMap { g =>
    g.listFiles.filter(d => new File(d, "meta.json").exists).sortBy(_.getName).map(d => (g.getName, d)) }
  metas.foreach { case (group, d) =>
    val (sinkPat, sanPat) = seedOf(group)
    val t0 = System.currentTimeMillis
    val res = try {
      importCode(inputPath = new File(d, "code").getAbsolutePath, projectName = s"${group}__${d.getName}", language = "PYTHONSRC")
      val sources = cpg.call.name(SRC).l
      val sinkCalls = cpg.call.name(sinkPat).l
      val effectiveSinks: List[CfgNode] = sinkCalls.flatMap(c => c :: c.argument.l)
      val raw = if (sources.isEmpty || sinkCalls.isEmpty) List() else effectiveSinks.reachableByFlows(sources).l.take(51)
      val flows = if (sanPat.isEmpty) raw else raw.filterNot { f =>
        val e = f.elements.l
        e.size > 2 && e.slice(1, e.size - 1).exists { case c: Call => c.name.matches(sanPat); case _ => false } }
      val r = s"""{"seed": "$group", "sample": "${d.getName}", "joern": ${flows.size}, "sources": ${sources.size}, "sinks": ${sinkCalls.size}, "s": ${(System.currentTimeMillis - t0) / 1000.0}}"""
      workspace.reset
      r
    } catch { case e: Throwable =>
      s"""{"seed": "$group", "sample": "${d.getName}", "joern": null, "error": "${e.getClass.getSimpleName}: ${Option(e.getMessage).getOrElse("").take(300).replace("\"","").replace("\n"," ")}"}""" }
    out.println(res); out.flush(); println(res)
  }
  out.close()
}
