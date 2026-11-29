import scala.util.Try
import scala.collection.immutable.ListMap

@main def exec(
  cpgPath: String,
  knownVulnSpec: String = "",
  sinkSpec: String = "memcpy,memmove,strcpy,strncpy,sprintf,vsprintf,snprintf"
) = {
  importCpg(cpgPath)

  val sinkNames = sinkSpec
    .split(",")
    .map(_.trim)
    .filter(_.nonEmpty)
    .toList
    .distinct

  val sinkCalls = cpg.call.nameExact(sinkNames*)
  val sinkFindings = Try {
    sinkCalls.l.map { call =>
      val file = Try(call.location.filename).getOrElse("")
      val line = Try(call.location.lineNumber.getOrElse(-1)).getOrElse(-1)
      val code = Option(call.code).getOrElse("").replace("\n", "\\n").replace("\r", "\\r").replace("|", "\\|")
      val method = Option(call.method.name).getOrElse("")
      (call.name, file, line, code, method)
    }
  }.getOrElse(List())
  val sinkBreakdown = sinkNames.map { name =>
    val n = Try(cpg.call.nameExact(name).size).getOrElse(0)
    (name, n)
  }

  val methodCount = Try(cpg.method.size).getOrElse(0)
  val callCount = Try(cpg.call.size).getOrElse(0)
  val identifierCount = Try(cpg.identifier.size).getOrElse(0)
  val totalNodes = methodCount + callCount + identifierCount

  val configIdentifierCount = Try(cpg.identifier.name("CONFIG_.*").size).getOrElse(0)
  val configParamNodeCount = 0
  val hasConfigParamNodes = false

  val src = cpg.method.parameter
  val taintFlows = Try(sinkCalls.reachableByFlows(src).l).getOrElse(List())
  val taintFlowCount = taintFlows.size

  println(s"BUILD_METHOD_COUNT=$methodCount")
  println(s"BUILD_CALL_COUNT=$callCount")
  println(s"BUILD_IDENTIFIER_COUNT=$identifierCount")
  println(s"BUILD_TOTAL_COUNT=$totalNodes")
  println(s"BUILD_HAS_CONFIG_PARAM_NODES=$hasConfigParamNodes")
  println(s"BUILD_CONFIG_PARAM_NODE_COUNT=$configParamNodeCount")
  println(s"BUILD_CONFIG_IDENTIFIER_COUNT=$configIdentifierCount")
  println(s"COPYSINK_TOTAL_FINDINGS=${Try(sinkCalls.size).getOrElse(0)}")
  println(s"COPYSINK_FINDINGS_EXPORTED=${sinkFindings.size}")
  sinkBreakdown.foreach { case (name, n) =>
    println(s"COPYSINK_BREAKDOWN_${name.toUpperCase}=$n")
  }
  sinkFindings.foreach { case (name, file, line, code, method) =>
    println(s"FINDING|$name|$file|$line|$method|$code")
  }
  println(s"TAINT_TOTAL_FINDINGS=$taintFlowCount")

  val vulnEntries = knownVulnSpec
    .split(";")
    .map(_.trim)
    .filter(_.nonEmpty)
    .flatMap { entry =>
      val parts = entry.split("\\|", -1).map(_.trim)
      if (parts.length == 4) Some((parts(0), parts(1), parts(2), parts(3))) else None
    }

  vulnEntries.foreach { case (vulnId, configName, sinkFile, sinkLine) =>
    val configRegex = ".*\\b" + java.util.regex.Pattern.quote(configName) + "\\b.*"
    val configNodeCount = Try {
      cpg.identifier.name(configName).size + cpg.literal.code(configRegex).size + cpg.call.code(configRegex).size
    }.getOrElse(0)

    val sinkLineInt = Try(sinkLine.toInt).getOrElse(-1)
    val sinkCallCount = Try {
      cpg.call
        .nameExact(sinkNames*)
        .where(_.file.name(s".*${java.util.regex.Pattern.quote(sinkFile)}$$"))
        .where(_.lineNumber(sinkLineInt))
        .size
    }.getOrElse(0)

    val linkCount = Try {
      cpg.call
        .nameExact(sinkNames*)
        .where(_.file.name(s".*${java.util.regex.Pattern.quote(sinkFile)}$$"))
        .where(_.lineNumber(sinkLineInt))
        .argument
        .where(_.code(configRegex))
        .size
    }.getOrElse(0)

    val taintHit = Try {
      cpg.call
        .nameExact(sinkNames*)
        .where(_.file.name(s".*${java.util.regex.Pattern.quote(sinkFile)}$$"))
        .where(_.lineNumber(sinkLineInt))
        .reachableByFlows(src)
        .nonEmpty
    }.getOrElse(false)

    println(s"VULN_${vulnId}_CONFIG_NODE_COUNT=$configNodeCount")
    println(s"VULN_${vulnId}_SINK_CALL_COUNT=$sinkCallCount")
    println(s"VULN_${vulnId}_CONFIG_TO_SINK_LINK_COUNT=$linkCount")
    println(s"VULN_${vulnId}_TAINT_HIT=$taintHit")
  }
}
