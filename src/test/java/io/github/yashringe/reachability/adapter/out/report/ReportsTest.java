package io.github.yashringe.reachability.adapter.out.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.application.model.TriageReport;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Dependency;
import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.MethodRef;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.model.Verdict;
import io.github.yashringe.reachability.domain.model.VersionRange;
import io.github.yashringe.reachability.domain.model.VulnerableSymbol;
import io.github.yashringe.reachability.domain.service.FixPlanner;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static io.github.yashringe.reachability.testing.Data.dependency;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportsTest {

    static final ObjectMapper MAPPER = new ObjectMapper();
    static final Dependency LOG4J = dependency("org.apache.logging.log4j:log4j-core:2.14.1", true);
    static final Dependency TEXT = new Dependency(new io.github.yashringe.reachability.domain.model.Coordinates(
            "org.apache.commons", "commons-text", "1.9"), false, List.of(
            new io.github.yashringe.reachability.domain.model.Coordinates("com.example", "templating", "2.1")));

    static TriageReport report() {
        Advisory log4shell = new Advisory("GHSA-jfh8-c2jp-5v3q", List.of("CVE-2021-44228"),
                "Remote code injection in <b>Log4j</b> [click](https://evil.example) @team", "", Severity.CRITICAL, 10.0,
                "org.apache.logging.log4j:log4j-core", List.of(new VersionRange("2.13.0", "2.15.0", null)), List.of(),
                List.of("https://logging.apache.org/security.html"));
        Advisory text4shell = new Advisory("GHSA-599f-7c49-w659", List.of("CVE-2022-42889"), "Arbitrary code execution",
                "", Severity.CRITICAL, 9.8, "org.apache.commons:commons-text",
                List.of(new VersionRange("1.5", "1.10.0", null)), List.of(), List.of());
        Finding reachable = new Finding(LOG4J, log4shell, Verdict.REACHABLE,
                List.of(new VulnerableSymbol("org.apache.logging.log4j.core.lookup.JndiLookup", "lookup",
                        VulnerableSymbol.Source.CATALOG)),
                List.of(new MethodRef("com/example/shop/OrderController", "create", "(Ljava/lang/String;)V"),
                        new MethodRef("org/apache/logging/log4j/core/lookup/JndiLookup", "lookup",
                                "(Lorg/apache/logging/log4j/core/LogEvent;Ljava/lang/String;)Ljava/lang/String;")),
                "Application code can reach a vulnerable method.", "Log4Shell note", "Model says | check `this`", "2.15.0");
        Finding notReachable = new Finding(TEXT, text4shell, Verdict.NOT_REACHABLE, List.of(), List.of(),
                "No call path from application code to the vulnerable methods.", "", null, "1.10.0");
        List<Finding> findings = List.of(reachable, notReachable);
        return new TriageReport("com.example:shop:1.0.0", Instant.parse("2026-11-14T12:00:00Z"), findings,
                FixPlanner.plan(findings), new TriageReport.Statistics(40, 2, 2, 39, 1, 12, 3456, true, 1),
                List.of("1 of 40 dependency jars were not found"), "anthropic:claude-test");
    }

    @Test
    void markdownNeutralisesExternalText() {
        String md = new MarkdownReport("1.0.0").render(report());
        assertTrue(md.contains("# Vulnerability reachability: com.example:shop:1.0.0"));
        assertTrue(md.contains("| 1 | 0 | 1 | 2 | 40 |"), md);
        assertTrue(md.contains("&lt;b&gt;Log4j&lt;/b&gt; \\[click\\](https://evil.example) @​team"), md);
        assertFalse(md.contains("<b>"));
        assertTrue(md.contains("1. `com.example.shop.OrderController.create(String)`"));
        assertTrue(md.contains("_Model's explanation (check before acting):_ Model says | check 'this'"), md);
        assertTrue(md.contains("Upgrade org.apache.logging.log4j:log4j-core from 2.14.1 to 2.15.0."));
        assertTrue(md.contains("Pin org.apache.commons:commons-text to 1.10.0 in &lt;dependencyManagement&gt;"), md);
        assertTrue(md.indexOf("## Reachable") < md.indexOf("## Not reachable"));
        assertTrue(md.contains("## Analysis notes"));
    }

    @Test
    void jsonHasAStableSchema() throws Exception {
        JsonNode json = MAPPER.readTree(new JsonReport(MAPPER, "1.0.0").render(report()));
        assertEquals(1, json.path("schemaVersion").asInt());
        assertEquals(2, json.path("findings").size());
        JsonNode first = json.path("findings").path(0);
        assertEquals("reachable", first.path("verdict").asText());
        assertEquals("CVE-2021-44228", first.path("advisory").path("displayId").asText());
        assertEquals(10.0, first.path("advisory").path("cvssScore").asDouble(), 0.0);
        assertEquals("catalog", first.path("vulnerableMethods").path(0).path("source").asText());
        assertEquals(2, first.path("callPath").size());
        assertTrue(json.path("findings").path(1).path("modelExplanation").isNull());
        assertEquals("2.15.0", json.path("fixPlan").path(0).path("targetVersion").asText());
        assertFalse(json.path("statistics").path("analysisComplete").isMissingNode());
    }

    @Test
    void reportsShowWhichDependencyPullsInATransitiveOne() throws Exception {
        String md = new MarkdownReport("1.0.0").render(report());
        assertTrue(md.contains("transitive dependency via `com.example:templating:2.1`"), md);
        JsonNode json = MAPPER.readTree(new JsonReport(MAPPER, "1.0.0").render(report()));
        assertEquals("com.example:templating:2.1", json.path("findings").path(1).path("dependency").path("via").path(0).asText());
    }

    @Test
    void sarifPointsAtTheLineThatDeclaresTheDependency(@org.junit.jupiter.api.io.TempDir java.nio.file.Path temp)
            throws Exception {
        java.nio.file.Path pom = java.nio.file.Files.writeString(temp.resolve("pom.xml"), """
                <project>
                  <dependencies>
                    <dependency>
                      <groupId>com.example</groupId>
                      <artifactId>templating</artifactId>
                    </dependency>
                    <dependency>
                      <groupId>org.apache.logging.log4j</groupId>
                      <artifactId>log4j-core</artifactId>
                    </dependency>
                  </dependencies>
                </project>
                """);
        JsonNode results = MAPPER.readTree(new SarifReport(MAPPER, "1.0.0", pom.toString()).render(report()))
                .path("runs").path(0).path("results");
        assertEquals(9, region(results.path(0)), "log4j-core is declared on line 9");
        assertEquals(5, region(results.path(1)), "commons-text comes in through templating, line 5");
        java.nio.file.Path gradle = java.nio.file.Files.writeString(temp.resolve("build.gradle.kts"),
                "dependencies {\n    implementation(\"org.apache.logging.log4j:log4j-core:2.14.1\")\n}\n");
        assertEquals(2, region(MAPPER.readTree(new SarifReport(MAPPER, "1.0.0", gradle.toString()).render(report()))
                .path("runs").path(0).path("results").path(0)));
    }

    static int region(JsonNode result) {
        return result.path("locations").path(0).path("physicalLocation").path("region").path("startLine").asInt();
    }

    @Test
    void sarifLocationsAreUrisEvenForWindowsPaths() {
        assertEquals("pom.xml", SarifReport.artifactUri("./pom.xml"));
        assertEquals("examples/demo%20app/pom.xml", SarifReport.artifactUri("examples\\demo app\\pom.xml"));
        assertEquals("services/k%C3%BCche/build.gradle.kts", SarifReport.artifactUri("services/k\u00fcche/build.gradle.kts"));
        assertEquals("file:///C:/work/shop/pom.xml", SarifReport.artifactUri("C:\\work\\shop\\pom.xml"));
        assertEquals("file:///home/dev/pom.xml", SarifReport.artifactUri("/home/dev/pom.xml"));
    }

    @Test
    void openVexMakesOnlyClaimsTheAnalysisSupports() throws Exception {
        JsonNode vex = MAPPER.readTree(new OpenVexReport(MAPPER, "1.3.0", "team-shop", null).render(report()));
        assertEquals("https://openvex.dev/ns/v0.2.0", vex.path("@context").asText());
        assertTrue(vex.path("@id").asText().startsWith("urn:uuid:"));
        assertEquals("team-shop", vex.path("author").asText());
        assertEquals("2026-11-14T12:00:00Z", vex.path("timestamp").asText());
        JsonNode affected = vex.path("statements").path(0);
        assertEquals("CVE-2021-44228", affected.path("vulnerability").path("name").asText());
        assertEquals("GHSA-jfh8-c2jp-5v3q", affected.path("vulnerability").path("aliases").path(0).asText());
        assertEquals("pkg:maven/com.example/shop@1.0.0", affected.path("products").path(0).path("@id").asText());
        assertEquals("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                affected.path("products").path(0).path("subcomponents").path(0).path("@id").asText());
        assertEquals("affected", affected.path("status").asText());
        assertTrue(affected.path("action_statement").asText().startsWith("Upgrade org.apache.logging.log4j:log4j-core"));
        JsonNode notAffected = vex.path("statements").path(1);
        assertEquals("not_affected", notAffected.path("status").asText());
        assertEquals("vulnerable_code_not_in_execute_path", notAffected.path("justification").asText());
        assertTrue(notAffected.path("impact_statement").asText().contains("No call path"));
        assertEquals("pkg:custom/shop", MAPPER.readTree(new OpenVexReport(MAPPER, "1.3.0", "a", "pkg:custom/shop")
                .render(report())).path("statements").path(0).path("products").path(0).path("@id").asText());
    }

    @Test
    void purlsAreEncoded() {
        assertEquals("pkg:maven/g/a@1.0%2Bbuild", OpenVexReport.purl(new io.github.yashringe.reachability.domain.model
                .Coordinates("g", "a", "1.0+build")));
        assertEquals("pkg:generic/my%20app", OpenVexReport.product("my app"));
    }

    @Test
    void sarifFollowsTheVerdicts() throws Exception {
        JsonNode sarif = MAPPER.readTree(new SarifReport(MAPPER, "1.0.0", "shop/pom.xml").render(report()));
        assertEquals("2.1.0", sarif.path("version").asText());
        JsonNode run = sarif.path("runs").path(0);
        assertEquals(2, run.path("tool").path("driver").path("rules").size());
        assertEquals("10.0", run.path("tool").path("driver").path("rules").path(0).path("properties")
                .path("security-severity").asText());
        JsonNode results = run.path("results");
        assertEquals("error", results.path(0).path("level").asText());
        assertEquals("note", results.path(1).path("level").asText());
        assertEquals("shop/pom.xml", results.path(0).path("locations").path(0).path("physicalLocation")
                .path("artifactLocation").path("uri").asText());
        assertEquals(64, results.path(0).path("partialFingerprints").path("dependencyAdvisory/v1").asText().length());
        assertTrue(results.path(0).path("message").path("text").asText().contains("2 steps"));
        assertEquals("1.0.0", run.path("tool").path("driver").path("semanticVersion").asText());
        assertEquals("0.0.0", MAPPER.readTree(new SarifReport(MAPPER, "dev", "pom.xml").render(report()))
                .path("runs").path(0).path("tool").path("driver").path("semanticVersion").asText());
    }
}
