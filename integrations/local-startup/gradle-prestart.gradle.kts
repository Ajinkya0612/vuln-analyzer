// Add to your build.gradle.kts to run vuln-analyzer automatically before local app startup (bootRun / run).
// Set VULN_ANALYZER_BIN to the absolute path of bin/vuln-analyzer.mjs (or pass -PvulnAnalyzerBin=...).

val vulnAnalyzerBin = (findProperty("vulnAnalyzerBin") as String?)
    ?: System.getenv("VULN_ANALYZER_BIN")
    ?: "${rootDir}/tools/vuln-analyzer/bin/vuln-analyzer.mjs"

tasks.register<Exec>("vulnPreStart") {
    group = "verification"
    description = "Run vulnerability analyzer before starting the application locally"
    commandLine(
        "node",
        vulnAnalyzerBin,
        rootDir.absolutePath,
        "--pre-start",
        "--fail-on",
        (findProperty("vulnFailOn") as String?) ?: "high"
    )
    // Optional: allow bypass with `./gradlew bootRun -PskipVulnScan=true`
    onlyIf { (findProperty("skipVulnScan") as String?) != "true" }
}

// Automatically attach to Spring Boot `bootRun` or Application plugin `run` if present
tasks.matching { it.name == "bootRun" || it.name == "run" }.configureEach {
    dependsOn("vulnPreStart")
}
