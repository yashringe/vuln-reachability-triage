package io.github.yashringe.reachability.adapter.in.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.testing.SampleProject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** End to end: real SBOM, real class files, real jar, OSV records on disk, all adapters. */
class MainTest {

    @TempDir
    Path temp;

    SampleProject project;
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    final ByteArrayOutputStream err = new ByteArrayOutputStream();

    @BeforeEach
    void setUp() throws Exception {
        project = SampleProject.create(temp);
    }

    int run(String... extra) throws Exception {
        List<String> args = new ArrayList<>(List.of("scan", "--sbom", project.sbom().toString(),
                "--classes", project.classes.toString(), "--maven-repo", project.repository.toString(),
                "--osv-offline", project.osvRecords().toString(), "--catalog", project.catalog().toString()));
        args.addAll(List.of(extra));
        return Main.run(args.toArray(String[]::new), new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8), Map.of(),
                Clock.fixed(Instant.parse("2026-11-14T12:00:00Z"), ZoneOffset.UTC));
    }

    @Test
    void triagesTheSampleProject() throws Exception {
        Path json = temp.resolve("out/report.json");
        Path sarif = temp.resolve("out/report.sarif");
        Path markdown = temp.resolve("out/report.md");
        int exit = run("--json", json.toString(), "--sarif", sarif.toString(), "--markdown", markdown.toString());

        assertEquals(Main.POLICY_FAILED, exit, err.toString());
        JsonNode report = new ObjectMapper().readTree(json.toFile());
        Map<String, String> verdicts = new java.util.TreeMap<>();
        for (JsonNode f : report.path("findings")) {
            verdicts.put(f.path("advisory").path("displayId").asText(), f.path("verdict").asText());
        }
        assertEquals(Map.of(
                "CVE-2099-0001", "reachable",       // catalog symbol, called through an interface
                "CVE-2099-0002", "not_reachable",   // catalog symbol, never called
                "CVE-2099-0003", "unknown",         // no catalog entry and no model
                "CVE-2099-0004", "unknown"), verdicts); // jar not in the repository
        JsonNode reachable = report.path("findings").path(0);
        assertEquals(List.of("app.Main.main(String[])", "lib.Substitutor.replace(String)",
                "lib.DangerousLookup.lookup(String)"), toList(reachable.path("callPath")));
        assertEquals("1.3", report.path("fixPlan").path(0).path("targetVersion").asText());
        assertTrue(report.path("fixPlan").path(0).path("instruction").asText().startsWith("Upgrade com.example:lib"));
        assertEquals("error", new ObjectMapper().readTree(sarif.toFile()).path("runs").path(0).path("results")
                .path(0).path("level").asText());
        assertTrue(Files.readString(markdown).contains("## Reachable (1)"));
        assertTrue(err.toString().contains("4 advisories in 2 of 2 dependencies: 1 reachable, 2 unknown, 1 not reachable"),
                err.toString());
        assertEquals("", out.toString(), "nothing on stdout when reports go to files");
    }

    @Test
    void acceptedRisksKeepTheBuildGreenButStayVisible() throws Exception {
        Path accepted = Files.writeString(temp.resolve("accepted.json"), """
                {"version": 1, "accepted": [{"id": "CVE-2099-0001", "package": "com.example:lib",
                  "expires": "2099-12-31", "reason": "Only called by the admin tool", "reference": "EXC-7"}]}""");
        Path sarif = temp.resolve("accepted.sarif");
        Path markdown = temp.resolve("accepted.md");
        assertEquals(Main.OK, run("--accepted", accepted.toString(), "--sarif", sarif.toString(),
                "--markdown", markdown.toString()));
        assertTrue(err.toString().contains("(1 accepted)"), err.toString());
        assertTrue(Files.readString(markdown).contains("**Accepted risk**, accepted until 2099-12-31 (EXC-7)"));
        assertTrue(Files.readString(markdown).contains("1 finding is accepted as a known risk"));
        JsonNode result = new ObjectMapper().readTree(sarif.toFile()).path("runs").path(0).path("results").path(0);
        assertEquals("accepted", result.path("suppressions").path(0).path("status").asText());
    }

    @Test
    void writesOpenVexStatements() throws Exception {
        Path vex = temp.resolve("out/triage.openvex.json");
        assertEquals(Main.POLICY_FAILED, run("--openvex", vex.toString(), "--vex-author", "shop-team"));
        JsonNode document = new ObjectMapper().readTree(vex.toFile());
        Map<String, String> statuses = new java.util.TreeMap<>();
        document.path("statements").forEach(s -> statuses.put(s.path("vulnerability").path("name").asText(),
                s.path("status").asText()));
        assertEquals(Map.of("CVE-2099-0001", "affected", "CVE-2099-0002", "not_affected",
                "CVE-2099-0003", "under_investigation", "CVE-2099-0004", "under_investigation"), statuses);
        assertEquals("pkg:maven/com.example/app@1.0.0",
                document.path("statements").path(0).path("products").path(0).path("@id").asText());
    }

    @Test
    void policyDecidesTheExitCode() throws Exception {
        assertEquals(Main.OK, run("--fail-on", "never"));
        assertTrue(out.toString().contains("# Vulnerability reachability"), "markdown goes to stdout by default");
        assertEquals(Main.POLICY_FAILED, run("--min-severity", "critical"), "the reachable finding is critical (9.8)");
        assertTrue(err.toString().contains("1 finding(s) match --fail-on reachable --min-severity critical"), err.toString());
        assertEquals(Main.POLICY_FAILED, run("--fail-on", "unknown", "--min-severity", "medium"));
        assertTrue(err.toString().contains("2 finding(s) match --fail-on unknown --min-severity medium"), err.toString());
    }

    @Test
    void invalidInputAndLookupFailuresHaveTheirOwnExitCodes() throws Exception {
        assertEquals(Main.INVALID_INPUT, Main.run(new String[] {"scan", "--sbom", "missing.json"},
                new PrintStream(out), new PrintStream(err), Map.of(), Clock.systemUTC()));
        assertEquals(Main.INVALID_INPUT, Main.run(new String[] {"scan", "--sbom", temp.resolve("none.json").toString(),
                "--classes", project.classes.toString(), "--osv-offline", project.osvRecords().toString()},
                new PrintStream(out), new PrintStream(err), Map.of(), Clock.systemUTC()));
        Path brokenOsv = Files.createDirectories(temp.resolve("broken-osv"));
        Files.writeString(brokenOsv.resolve("x.json"), "{");
        assertEquals(Main.ERROR, Main.run(new String[] {"scan", "--sbom", project.sbom().toString(),
                "--classes", project.classes.toString(), "--osv-offline", brokenOsv.toString()},
                new PrintStream(out), new PrintStream(err), Map.of(), Clock.systemUTC()));
        assertTrue(err.toString().contains("not the same as no vulnerabilities"));
        assertEquals(Main.INVALID_INPUT, run("--llm", "anthropic", "--explain"), "missing API key");
        assertTrue(err.toString().contains("ANTHROPIC_API_KEY is not set"));
    }

    @Test
    void unexpectedFailuresExitWithThreeNotWithThePolicyCode() throws Exception {
        Map<String, String> broken = new java.util.AbstractMap<>() {
            @Override
            public java.util.Set<Map.Entry<String, String>> entrySet() {
                throw new IllegalStateException("broken environment");
            }
        };
        List<String> args = new ArrayList<>(List.of("scan", "--sbom", project.sbom().toString(), "--classes",
                project.classes.toString(), "--osv-offline", project.osvRecords().toString(), "--llm", "anthropic",
                "--explain"));
        assertEquals(Main.ERROR, Main.run(args.toArray(String[]::new), new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8), broken, Clock.systemUTC()));
        assertTrue(err.toString().contains("unexpected failure: java.lang.IllegalStateException: broken environment"),
                err.toString());
    }

    @Test
    void scansASpringBootJarWithItsOwnSbomAndNestedJars() throws Exception {
        Path jar = project.springBootJar(temp.resolve("dist/app.jar"), true);
        Path json = temp.resolve("boot.json");
        int exit = Main.run(new String[] {"scan", "--jar", jar.toString(), "--maven-repo",
                temp.resolve("no-repo").toString(), "--osv-offline", project.osvRecords().toString(), "--catalog",
                project.catalog().toString(), "--json", json.toString()},
                new PrintStream(out), new PrintStream(err), Map.of(), Clock.systemUTC());
        assertEquals(Main.POLICY_FAILED, exit, err.toString());
        JsonNode report = new ObjectMapper().readTree(json.toFile());
        assertEquals("reachable", report.path("findings").path(0).path("verdict").asText());
        assertEquals(6, report.path("statistics").path("applicationClasses").asInt());
        assertEquals(1, report.path("statistics").path("jarsAnalysed").asInt(), "lib from BOOT-INF/lib");

        Path noSbom = project.springBootJar(temp.resolve("dist/plain.jar"), false);
        assertEquals(Main.INVALID_INPUT, Main.run(new String[] {"scan", "--jar", noSbom.toString(), "--osv-offline",
                project.osvRecords().toString()}, new PrintStream(out), new PrintStream(err), Map.of(), Clock.systemUTC()));
        assertTrue(err.toString().contains("contains no SBOM"), err.toString());
    }

    @Test
    void jarsCanComeFromAPlainFolder() throws Exception {
        Path jars = Files.createDirectories(temp.resolve("jars"));
        project.libraryJarWithPom(jars.resolve("renamed-library.jar"));
        Path json = temp.resolve("folder.json");
        int exit = Main.run(new String[] {"scan", "--sbom", project.sbom().toString(), "--classes",
                project.classes.toString(), "--maven-repo", temp.resolve("no-repo").toString(), "--jars-dir",
                jars.toString(), "--osv-offline", project.osvRecords().toString(), "--catalog",
                project.catalog().toString(), "--json", json.toString()},
                new PrintStream(out), new PrintStream(err), Map.of(), Clock.systemUTC());
        assertEquals(Main.POLICY_FAILED, exit, err.toString());
        assertTrue(Files.readString(json).contains("\"verdict\" : \"reachable\""));
    }

    @Test
    void codeInAMissingJarIsNotTakenAsProofThatNothingIsReachable() throws Exception {
        SampleProject.Bridge bridge = project.bridge();
        Path withoutJar = temp.resolve("without.json");
        Path withJar = temp.resolve("with.json");
        List<String> base = List.of("scan", "--sbom", project.sbom().toString(), "--classes", bridge.classes().toString(),
                "--maven-repo", project.repository.toString(), "--osv-offline", project.osvRecords().toString(),
                "--catalog", project.catalog().toString(), "--fail-on", "never");
        // com.example:other:2.0 is not in the repository; the application calls into it
        assertEquals(Main.OK, runArgs(base, "--json", withoutJar.toString()), err.toString());
        JsonNode without = new ObjectMapper().readTree(withoutJar.toFile());
        assertEquals("unknown", verdictOf(without, "CVE-2099-0002"), "not 'not_reachable': other.Bridge was not analysed");
        assertTrue(without.path("warnings").toString().contains("other.Bridge"), without.path("warnings").toString());

        assertEquals(Main.OK, runArgs(base, "--json", withJar.toString(), "--jars-dir", bridge.jars().toString()),
                err.toString());
        JsonNode with = new ObjectMapper().readTree(withJar.toFile());
        assertEquals("reachable", verdictOf(with, "CVE-2099-0002"), "with the jar, the path through it is found");
    }

    private int runArgs(List<String> base, String... extra) {
        List<String> args = new ArrayList<>(base);
        args.addAll(List.of(extra));
        return Main.run(args.toArray(String[]::new), new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8), Map.of(),
                Clock.fixed(Instant.parse("2026-11-14T12:00:00Z"), ZoneOffset.UTC));
    }

    private static String verdictOf(JsonNode report, String displayId) {
        for (JsonNode f : report.path("findings")) {
            if (f.path("advisory").path("displayId").asText().equals(displayId)) {
                return f.path("verdict").asText();
            }
        }
        return "absent";
    }

    @Test
    void anEmptyRepositoryIsAConfigurationErrorNotACleanResult() throws Exception {
        Path empty = Files.createDirectories(temp.resolve("empty-repo"));
        int exit = Main.run(new String[] {"scan", "--sbom", project.sbom().toString(), "--classes",
                project.classes.toString(), "--maven-repo", empty.toString(), "--osv-offline",
                project.osvRecords().toString()}, new PrintStream(out), new PrintStream(err), Map.of(), Clock.systemUTC());
        assertEquals(Main.INVALID_INPUT, exit);
        assertTrue(err.toString().contains("None of the 2 dependency jars were found in Maven repository"), err.toString());
    }

    @Test
    void helpAndVersion() throws Exception {
        assertEquals(Main.OK, Main.run(new String[] {"--help"}, new PrintStream(out), new PrintStream(err), Map.of(),
                Clock.systemUTC()));
        assertTrue(out.toString().contains("Exit codes"));
        assertEquals(Main.INVALID_INPUT, Main.run(new String[] {"scan", "--nope"}, new PrintStream(out),
                new PrintStream(err), Map.of(), Clock.systemUTC()));
    }

    static List<String> toList(JsonNode array) {
        List<String> list = new ArrayList<>();
        array.forEach(n -> list.add(n.asText()));
        return list;
    }
}
