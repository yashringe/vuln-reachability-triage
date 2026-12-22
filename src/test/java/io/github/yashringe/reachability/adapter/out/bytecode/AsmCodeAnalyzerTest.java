package io.github.yashringe.reachability.adapter.out.bytecode;

import io.github.yashringe.reachability.application.port.CodeAnalyzer.AnalyzedCode;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.model.MethodRef;
import io.github.yashringe.reachability.domain.service.Reachability;
import io.github.yashringe.reachability.testing.SampleProject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AsmCodeAnalyzerTest {

    static final Coordinates LIB = new Coordinates("com.example", "lib", "1.0");

    @TempDir
    Path temp;

    SampleProject project;

    @BeforeEach
    void setUp() throws Exception {
        project = SampleProject.create(temp);
    }

    @Test
    void followsInterfaceCallsToEveryImplementation() throws Exception {
        try (AnalyzedCode code = analyze(project.libraryJar)) {
            Reachability r = Reachability.explore(code.callGraph(), 10_000);
            assertTrue(r.complete());
            List<String> path = path(r, "lib/DangerousLookup", "lookup").orElseThrow();
            assertEquals(List.of("app.Main.main(String[])", "lib.Substitutor.replace(String)",
                    "lib.DangerousLookup.lookup(String)"), path);
        }
    }

    @Test
    void findsCallsThatDoNotLookLikeCalls() throws Exception {
        try (AnalyzedCode code = analyze(project.libraryJar)) {
            Reachability r = Reachability.explore(code.callGraph(), 10_000);
            assertEquals(List.of("app.Threads.start()", "lib.Worker.run()", "lib.Hidden.go()"),
                    path(r, "lib/Hidden", "go").orElseThrow(), "Thread subclass called back by the JDK");
            assertEquals(List.of("app.Statics.name()", "lib.Config.<clinit>()", "lib.Init.boot()"),
                    path(r, "lib/Init", "boot").orElseThrow(), "static initialiser");
            assertTrue(path(r, "app/Helper", "touch").isPresent(), "lambda body");
            assertEquals(List.of("app.Templates.go(Impl)", "lib.Base.template()", "lib.Impl.step()", "lib.Deep.call()"),
                    path(r, "lib/Deep", "call").orElseThrow(), "template method in an abstract class");
        }
    }

    @Test
    void constructorsWorkAsCatalogSymbols() throws Exception {
        try (AnalyzedCode code = analyze(project.libraryJar)) {
            Reachability r = Reachability.explore(code.callGraph(), 10_000);
            var created = new io.github.yashringe.reachability.domain.model.VulnerableSymbol("lib.Substitutor", "<init>",
                    io.github.yashringe.reachability.domain.model.VulnerableSymbol.Source.CATALOG);
            assertTrue(r.shortestPathTo(created::matches).isPresent());
            assertTrue(code.declaredIn(LIB).orElseThrow().declares("lib.Substitutor", "<init>"));
            var neverCreated = new io.github.yashringe.reachability.domain.model.VulnerableSymbol("lib.Unused", "<init>",
                    io.github.yashringe.reachability.domain.model.VulnerableSymbol.Source.CATALOG);
            assertTrue(r.shortestPathTo(neverCreated::matches).isEmpty());
        }
    }

    @Test
    void codeThatTheApplicationNeverCallsIsNotReachable() throws Exception {
        try (AnalyzedCode code = analyze(project.libraryJar)) {
            Reachability r = Reachability.explore(code.callGraph(), 10_000);
            assertTrue(path(r, "lib/Secret", "leak").isEmpty());
            assertTrue(path(r, "lib/Unused", "danger").isEmpty());
        }
    }

    @Test
    void reportsWhatEachDependencyDeclares() throws Exception {
        try (AnalyzedCode code = analyze(project.libraryJar)) {
            assertEquals(6, code.applicationClasses());
            assertTrue(code.complete(), code.warnings().toString());
            var declared = code.declaredIn(LIB).orElseThrow();
            assertTrue(declared.declares("lib.DangerousLookup", "lookup"));
            assertTrue(declared.declares("lib.Substitutor", "<init>"));
            assertFalse(declared.declares("lib.DangerousLookup", "missing"));
            assertFalse(declared.declares("app.Main", "main"), "application classes are not part of a dependency");
            assertTrue(code.declaredIn(new Coordinates("g", "absent", "1")).isEmpty());
        }
    }

    @Test
    void recordsCallsIntoClassesThatNoJarProvides() throws Exception {
        try (AnalyzedCode code = analyze(project.libraryJar)) {
            Reachability.explore(code.callGraph(), 10_000);
            assertEquals(java.util.Set.of(), code.unresolvedTypes(), "JDK classes (System, List, Thread) are known");
        }
        SampleProject.Bridge bridge = project.bridge();
        try (AnalyzedCode code = new AsmCodeAnalyzer().analyze(List.of(bridge.classes()), Map.of(LIB, project.libraryJar))) {
            Reachability r = Reachability.explore(code.callGraph(), 10_000);
            assertEquals(java.util.Set.of("other.Bridge"), code.unresolvedTypes());
            assertTrue(path(r, "lib/Secret", "leak").isEmpty(), "the path through the missing jar is invisible");
            assertTrue(code.complete(), "every class that was found could be read");
        }
        Coordinates other = new Coordinates("com.example", "other", "2.0");
        try (AnalyzedCode code = new AsmCodeAnalyzer().analyze(List.of(bridge.classes()),
                Map.of(LIB, project.libraryJar, other, bridge.jars().resolve("other-2.0.jar")))) {
            Reachability r = Reachability.explore(code.callGraph(), 10_000);
            assertEquals(java.util.Set.of(), code.unresolvedTypes());
            assertEquals(List.of("app.UsesOther.go()", "other.Bridge.run()", "lib.Unused.danger()", "lib.Secret.leak()"),
                    path(r, "lib/Secret", "leak").orElseThrow());
        }
    }

    @Test
    void jdkPackagesComeFromTheRuntime() {
        assertTrue(JdkTypes.isJdk("java/lang/String"));
        assertTrue(JdkTypes.isJdk("javax/net/ssl/SSLContext"));
        assertTrue(JdkTypes.isJdk("sun/misc/Unsafe"));
        assertTrue(JdkTypes.isJdk("[Ljava/lang/Object;"));
        assertFalse(JdkTypes.isJdk("javax/servlet/http/HttpServlet"), "Servlet API comes from a jar");
        assertFalse(JdkTypes.isJdk("org/yaml/snakeyaml/Yaml"));
        assertFalse(JdkTypes.isJdk("NoPackage"));
    }

    @Test
    void unreadableJarsMakeTheAnalysisIncomplete() throws Exception {
        Path corrupt = Files.writeString(temp.resolve("corrupt.jar"), "not a zip file");
        try (AnalyzedCode code = analyze(corrupt)) {
            assertFalse(code.complete());
            assertTrue(code.declaredIn(LIB).isEmpty());
            assertTrue(code.warnings().stream().anyMatch(w -> w.contains("Cannot read com.example:lib:1.0")));
        }
    }

    @Test
    void corruptClassFilesMakeTheAnalysisIncomplete() throws Exception {
        Path jar = temp.resolve("broken.jar");
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            out.putNextEntry(new JarEntry("lib/Broken.class"));
            out.write(new byte[] {(byte) 0xCA, (byte) 0xFE, 1, 2, 3});
            out.closeEntry();
            out.putNextEntry(new JarEntry("META-INF/versions/21/lib/Ignored.class"));
            out.write(new byte[] {1});
            out.closeEntry();
        }
        try (AnalyzedCode code = analyze(jar)) {
            assertFalse(code.complete());
            assertTrue(code.declaredIn(LIB).orElseThrow().classNames().isEmpty());
        }
    }

    @Test
    void rejectsMissingApplicationInput() {
        assertThrows(InputException.class,
                () -> new AsmCodeAnalyzer().analyze(List.of(temp.resolve("missing")), Map.of()));
    }

    @Test
    void readsOnlyBootInfClassesOfASpringBootJar() throws Exception {
        Path boot = project.springBootJar(temp.resolve("boot/app.jar"), false);
        try (AnalyzedCode code = new AsmCodeAnalyzer().analyze(List.of(boot), Map.of(LIB, project.libraryJar))) {
            assertEquals(6, code.applicationClasses(), "the launcher at the root is not application code");
            Reachability r = Reachability.explore(code.callGraph(), 10_000);
            assertEquals(3, path(r, "lib/DangerousLookup", "lookup").orElseThrow().size());
        }
    }

    @Test
    void theFirstClassOnTheClasspathWins() throws Exception {
        Path copy = SampleProject.jar(project.libraryClasses, temp.resolve("copy.jar"));
        Coordinates shaded = new Coordinates("com.example", "shaded", "1.0");
        Map<Coordinates, Path> jars = new java.util.LinkedHashMap<>();
        jars.put(LIB, project.libraryJar);
        jars.put(shaded, copy);
        try (AnalyzedCode code = new AsmCodeAnalyzer().analyze(List.of(project.classes), jars)) {
            assertTrue(code.warnings().stream().anyMatch(w -> w.contains("more than once")));
            assertTrue(code.declaredIn(shaded).orElseThrow().declares("lib.Secret", "leak"));
        }
    }

    @Test
    void aClassLimitStopsReadingAndIsReported() throws Exception {
        try (AnalyzedCode code = new AsmCodeAnalyzer(8).analyze(List.of(project.classes), Map.of(LIB, project.libraryJar))) {
            assertFalse(code.complete());
            assertTrue(code.warnings().stream().anyMatch(w -> w.contains("More than 8 classes")));
        }
    }

    private AnalyzedCode analyze(Path libJar) throws InputException {
        return new AsmCodeAnalyzer().analyze(List.of(project.classes), Map.of(LIB, libJar));
    }

    private static Optional<List<String>> path(Reachability r, String owner, String name) {
        return r.shortestPathTo(m -> m.owner().equals(owner) && m.name().equals(name))
                .map(p -> p.stream().map(MethodRef::display).toList());
    }
}
