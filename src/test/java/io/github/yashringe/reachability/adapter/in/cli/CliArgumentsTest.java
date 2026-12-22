package io.github.yashringe.reachability.adapter.in.cli;

import io.github.yashringe.reachability.adapter.in.cli.CliArguments.UsageException;
import io.github.yashringe.reachability.config.ScanOptions;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.service.FailurePolicy;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CliArgumentsTest {

    static final Path HOME = Path.of("/home/dev");

    static ScanOptions scan(String... args) throws UsageException {
        return assertInstanceOf(CliArguments.Scan.class, CliArguments.parse(args, HOME)).options();
    }

    @Test
    void defaults() throws Exception {
        ScanOptions o = scan("scan", "--sbom", "bom.json", "--classes", "target/classes");
        assertEquals(Path.of("bom.json"), o.sbom());
        assertEquals(List.of(Path.of("target/classes")), o.classes());
        assertEquals(Path.of("/home/dev/.m2/repository"), o.mavenRepository());
        assertEquals(Path.of("/home/dev/.gradle/caches/modules-2/files-2.1"), o.gradleCache());
        assertTrue(o.jarDirectories().isEmpty());
        assertEquals("https://api.osv.dev", o.osvUrl());
        assertNull(o.osvOffline());
        assertEquals(FailurePolicy.FailOn.REACHABLE, o.failurePolicy().failOn());
        assertEquals(Severity.LOW, o.failurePolicy().minimumSeverity());
        assertEquals(ScanOptions.Llm.NONE, o.llm());
        assertTrue(o.outputs().isEmpty());
    }

    @Test
    void allOptionsIncludingEqualsSyntaxAndRepeats() throws Exception {
        ScanOptions o = scan("scan", "--sbom=bom.json", "--classes", "a", "--classes=b", "--maven-repo", "/repo",
                "--gradle-cache", "/gradle", "--jars-dir", "target/dependency", "--jars-dir", "libs",
                "--osv-offline", "osv.zip", "--catalog", "c1.json", "--catalog", "c2.json", "--markdown", "r.md",
                "--json", "r.json", "--sarif", "r.sarif", "--sarif-manifest", "svc/pom.xml", "--openvex", "r.vex.json",
                "--vex-author", "team", "--vex-product", "pkg:maven/g/app@1", "--fail-on", "unknown",
                "--min-severity", "high", "--max-methods", "2_000_000", "--llm", "openai", "--llm-url",
                "http://localhost:11434/v1", "--llm-model", "qwen2.5:7b", "--suggest-symbols", "--explain",
                "--max-model-calls", "5");
        assertEquals(List.of(Path.of("a"), Path.of("b")), o.classes());
        assertEquals(Path.of("osv.zip"), o.osvOffline());
        assertEquals(Path.of("/gradle"), o.gradleCache());
        assertEquals(List.of(Path.of("target/dependency"), Path.of("libs")), o.jarDirectories());
        assertEquals(2, o.catalogs().size());
        assertEquals(4, o.outputs().size());
        assertEquals("team", o.vexAuthor());
        assertEquals("pkg:maven/g/app@1", o.vexProduct());
        assertEquals(FailurePolicy.FailOn.UNKNOWN, o.failurePolicy().failOn());
        assertEquals(Severity.HIGH, o.failurePolicy().minimumSeverity());
        assertEquals(2_000_000, o.maxMethods());
        assertTrue(o.suggestSymbols() && o.explain());
        assertEquals(5, o.maxModelCalls());
    }

    @Test
    void aPackagedJarReplacesClassesAndMayBringItsOwnSbom() throws Exception {
        ScanOptions o = scan("scan", "--jar", "target/app.jar");
        assertEquals(Path.of("target/app.jar"), o.jar());
        assertNull(o.sbom());
        assertTrue(o.classes().isEmpty());
        assertEquals(Path.of("bom.json"), scan("scan", "--jar", "app.jar", "--sbom", "bom.json").sbom());
        assertUsage("scan", "--jar", "app.jar", "--classes", "target/classes");
        assertUsage("scan", "--jar", "a.jar", "--jar", "b.jar");
    }

    @Test
    void helpAndVersion() throws Exception {
        assertInstanceOf(CliArguments.Help.class, CliArguments.parse(new String[0], HOME));
        assertInstanceOf(CliArguments.Help.class, CliArguments.parse(new String[] {"scan", "--help"}, HOME));
        assertInstanceOf(CliArguments.Version.class, CliArguments.parse(new String[] {"--version"}, HOME));
    }

    @Test
    void rejectsMistakesInsteadOfGuessing() {
        assertUsage("scna", "--sbom", "x");
        assertUsage("scan", "--classes", "c");
        assertUsage("scan", "--sbom", "b");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--fail-on", "reachble");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--min-severity", "unknown");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--sbom", "d");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--typo");
        assertUsage("scan", "--sbom", "--classes", "c");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--max-methods", "10");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--max-methods", "lots");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--osv-url", "u", "--osv-offline", "o");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--json", "r", "--sarif", "r");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--explain");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--llm", "anthropic");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--llm", "gemini", "--explain");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--explain=yes");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--llm", "openai", "--explain");
    }

    @Test
    void pathsMayStartWithTildeAndMustBeValid() throws Exception {
        ScanOptions o = ((CliArguments.Scan) CliArguments.parse(new String[] {"scan", "--sbom", "~/app/bom.json",
                "--classes", "c", "--maven-repo", "~\\repo", "--jars-dir", "~"}, HOME)).options();
        assertEquals(HOME.resolve("app/bom.json"), o.sbom());
        assertEquals(HOME.resolve("repo"), o.mavenRepository(), "PowerShell does not expand ~ for programs");
        assertEquals(List.of(HOME), o.jarDirectories());
        assertEquals(Path.of("~user/bom.json"), ((CliArguments.Scan) CliArguments.parse(new String[] {"scan", "--sbom",
                "~user/bom.json", "--classes", "c"}, HOME)).options().sbom(), "only ~ alone means the home folder");
        assertUsage("scan", "--sbom", "b\u0000x", "--classes", "c");
        assertUsage("scan", "--sbom", "b", "--classes", "c", "--json", "out/r.json", "--sarif", "./out/r.json");
    }

    static void assertUsage(String... args) {
        assertThrows(UsageException.class, () -> CliArguments.parse(args, HOME), String.join(" ", args));
    }
}
