package io.github.yashringe.reachability.testing;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.stream.Stream;

/**
 * A small application and library compiled at test time, laid out like a real build: classes of
 * the application, the library jar in a Maven repository, a CycloneDX SBOM, OSV records and a
 * catalog. The library contains one method of each kind the call graph has to handle.
 */
public final class SampleProject {

    public static final String LIB = "com.example:lib:1.0";

    static final Map<String, String> LIBRARY = Map.ofEntries(
            Map.entry("lib/Lookup.java", "package lib; public interface Lookup { String lookup(String key); }"),
            Map.entry("lib/DangerousLookup.java", """
                    package lib;
                    public final class DangerousLookup implements Lookup {
                        public String lookup(String key) { return "jndi:" + key; }
                    }"""),
            Map.entry("lib/SafeLookup.java", """
                    package lib;
                    public final class SafeLookup implements Lookup { public String lookup(String key) { return key; } }"""),
            Map.entry("lib/Substitutor.java", """
                    package lib;
                    public class Substitutor {
                        private final Lookup lookup;
                        public Substitutor(Lookup lookup) { this.lookup = lookup; }
                        public String replace(String text) { return text.startsWith("${") ? lookup.lookup(text) : text; }
                    }"""),
            Map.entry("lib/Unused.java", "package lib; public class Unused { public static void danger() { Secret.leak(); } }"),
            Map.entry("lib/Secret.java", "package lib; public class Secret { public static void leak() { } }"),
            Map.entry("lib/Worker.java", """
                    package lib;
                    public class Worker extends Thread { @Override public void run() { Hidden.go(); } }"""),
            Map.entry("lib/Hidden.java", "package lib; public class Hidden { public static void go() { } }"),
            Map.entry("lib/Config.java", """
                    package lib;
                    public class Config {
                        public static final String NAME;
                        static { NAME = String.valueOf(System.nanoTime()); Init.boot(); }
                    }"""),
            Map.entry("lib/Init.java", "package lib; public class Init { public static void boot() { } }"),
            Map.entry("lib/Base.java", """
                    package lib;
                    public abstract class Base { public void template() { step(); } protected abstract void step(); }"""),
            Map.entry("lib/Impl.java", "package lib; public class Impl extends Base { @Override protected void step() { Deep.call(); } }"),
            Map.entry("lib/Deep.java", "package lib; public class Deep { public static void call() { } }"));

    static final Map<String, String> APPLICATION = Map.ofEntries(
            Map.entry("app/Main.java", """
                    package app;
                    public class Main {
                        public static void main(String[] args) {
                            System.out.println(new lib.Substitutor(new lib.SafeLookup()).replace(args[0]));
                        }
                    }"""),
            Map.entry("app/Lambdas.java", """
                    package app;
                    public class Lambdas { void run() { java.util.List.of("a").forEach(s -> Helper.touch(s)); } }"""),
            Map.entry("app/Helper.java", "package app; public class Helper { static void touch(String s) { } }"),
            Map.entry("app/Threads.java", "package app; public class Threads { void start() { new lib.Worker().start(); } }"),
            Map.entry("app/Statics.java", "package app; public class Statics { String name() { return lib.Config.NAME; } }"),
            Map.entry("app/Templates.java", "package app; public class Templates { void go(lib.Impl impl) { impl.template(); } }"));

    public final Path root;
    public final Path classes;
    public final Path libraryClasses;
    public final Path repository;
    public final Path libraryJar;

    private SampleProject(Path root) throws IOException {
        this.root = root;
        this.libraryClasses = compile(root.resolve("lib-classes"), LIBRARY, List.of());
        this.classes = compile(root.resolve("app-classes"), APPLICATION, List.of(libraryClasses));
        this.repository = root.resolve("repository");
        this.libraryJar = jar(libraryClasses, repository.resolve("com/example/lib/1.0/lib-1.0.jar"));
    }

    public static SampleProject create(Path root) throws IOException {
        return new SampleProject(root);
    }

    public Path sbom() throws IOException {
        return write("bom.json", """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "metadata": { "component": {
                    "bom-ref": "pkg:maven/com.example/app@1.0.0?type=jar",
                    "group": "com.example", "name": "app", "version": "1.0.0",
                    "purl": "pkg:maven/com.example/app@1.0.0?type=jar" } },
                  "components": [
                    { "bom-ref": "pkg:maven/com.example/lib@1.0?type=jar", "group": "com.example", "name": "lib",
                      "version": "1.0", "purl": "pkg:maven/com.example/lib@1.0?type=jar", "scope": "required" },
                    { "bom-ref": "pkg:maven/com.example/other@2.0?type=jar", "group": "com.example", "name": "other",
                      "version": "2.0", "purl": "pkg:maven/com.example/other@2.0?type=jar" },
                    { "bom-ref": "pkg:npm/left-pad@1.3.0", "name": "left-pad", "version": "1.3.0",
                      "purl": "pkg:npm/left-pad@1.3.0" }
                  ],
                  "dependencies": [
                    { "ref": "pkg:maven/com.example/app@1.0.0?type=jar",
                      "dependsOn": ["pkg:maven/com.example/lib@1.0?type=jar"] },
                    { "ref": "pkg:maven/com.example/lib@1.0?type=jar",
                      "dependsOn": ["pkg:maven/com.example/other@2.0?type=jar"] }
                  ]
                }""");
    }

    /** OSV records: reachable (catalog), not reachable (catalog), no catalog entry, missing jar, not affected, withdrawn. */
    public Path osvRecords() throws IOException {
        Path dir = Files.createDirectories(root.resolve("osv"));
        record(dir, "GHSA-2c3f-4g5h-6j7m", "CVE-2099-0001", "com.example:lib", "0", "1.2",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Remote code execution in DangerousLookup", "");
        record(dir, "GHSA-3f4g-5h6j-7m8p", "CVE-2099-0002", "com.example:lib", "0", "1.1",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "Secret leaks credentials", "");
        record(dir, "GHSA-4g5h-6j7m-8p9q", "CVE-2099-0003", "com.example:lib", "0.5", "1.3",
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", "Hidden.go hangs on crafted input",
                "The Hidden class loops forever when go() is called during startup.");
        record(dir, "GHSA-5h6j-7m8p-9q2r", "CVE-2099-0004", "com.example:other", "0", "2.1",
                "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "Information exposure in other", "");
        record(dir, "GHSA-6j7m-8p9q-2r3v", "CVE-2099-0005", "com.example:lib", "2.0", "2.4",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Only affects 2.x", "");
        Files.writeString(dir.resolve("GHSA-7m8p-9q2r-3v4w.json"), """
                {"id": "GHSA-7m8p-9q2r-3v4w", "withdrawn": "2099-01-01T00:00:00Z", "summary": "withdrawn",
                 "affected": [{"package": {"ecosystem": "Maven", "name": "com.example:lib"},
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}""");
        return dir;
    }

    public Path catalog() throws IOException {
        return write("catalog.json", """
                {"version": 1, "entries": [
                  {"ids": ["CVE-2099-0001"], "package": "com.example:lib", "callGraphSound": true,
                   "symbols": [{"class": "lib.DangerousLookup", "method": "lookup"}], "note": "Needs the dangerous lookup."},
                  {"ids": ["GHSA-3f4g-5h6j-7m8p", "CVE-2099-0002"], "package": "com.example:lib", "callGraphSound": true,
                   "symbols": [{"class": "lib.Secret", "method": "leak"}]}
                ]}""");
    }

    private static void record(Path dir, String id, String cve, String pkg, String introduced, String fixed,
                               String vector, String summary, String details) throws IOException {
        Files.writeString(dir.resolve(id + ".json"), """
                {"id": "%s", "aliases": ["%s"], "summary": "%s", "details": "%s",
                 "severity": [{"type": "CVSS_V3", "score": "%s"}],
                 "affected": [{"package": {"ecosystem": "Maven", "name": "%s"},
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "%s"}, {"fixed": "%s"}]}]}],
                 "references": [{"type": "ADVISORY", "url": "https://example.org/%s"}]}"""
                .formatted(id, cve, summary, details, vector, pkg, introduced, fixed, id));
    }

    private Path write(String name, String content) throws IOException {
        Path file = root.resolve(name);
        Files.writeString(file, content);
        return file;
    }

    public static Path compile(Path output, Map<String, String> sources, List<Path> classpath) throws IOException {
        Path src = Files.createDirectories(output.resolveSibling(output.getFileName() + "-src"));
        List<String> files = new ArrayList<>();
        for (Map.Entry<String, String> source : sources.entrySet()) {
            Path file = src.resolve(source.getKey());
            Files.createDirectories(file.getParent());
            Files.writeString(file, source.getValue());
            files.add(file.toString());
        }
        Files.createDirectories(output);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("Tests need a JDK (javax.tools.JavaCompiler)");
        }
        List<String> args = new ArrayList<>(List.of("--release", "21", "-d", output.toString()));
        if (!classpath.isEmpty()) {
            args.add("-cp");
            args.add(String.join(java.io.File.pathSeparator, classpath.stream().map(Path::toString).toList()));
        }
        args.addAll(files);
        ByteArrayOutputStream errors = new ByteArrayOutputStream();
        int result = compiler.run(null, OutputStream.nullOutputStream(), errors, args.toArray(String[]::new));
        if (result != 0) {
            throw new IllegalStateException("Fixture compilation failed:\n" + errors.toString(StandardCharsets.UTF_8));
        }
        return output;
    }

    /**
     * Application classes that also call {@code other.Bridge.run()}, which calls the otherwise unused
     * {@code lib.Unused.danger()} and so {@code lib.Secret.leak()}. The bridge is the SBOM's
     * {@code com.example:other:2.0}; its jar is in {@code jars}, not in the Maven repository.
     */
    public record Bridge(Path classes, Path jars) {
    }

    public Bridge bridge() throws IOException {
        Path bridgeClasses = compile(root.resolve("other-classes"), Map.of("other/Bridge.java",
                "package other; public class Bridge { public static void run() { lib.Unused.danger(); } }"),
                List.of(libraryClasses));
        Path jars = root.resolve("other-jars");
        jar(bridgeClasses, jars.resolve("other-2.0.jar"));
        Map<String, String> application = new java.util.HashMap<>(APPLICATION);
        application.put("app/UsesOther.java", "package app; public class UsesOther { void go() { other.Bridge.run(); } }");
        return new Bridge(compile(root.resolve("app-with-other-classes"), application,
                List.of(libraryClasses, bridgeClasses)), jars);
    }

    /** The library jar under another file name, with the pom.properties Maven writes into every jar. */
    public Path libraryJarWithPom(Path jarFile) throws IOException {
        Path withPom = root.resolve("lib-with-pom");
        if (!Files.exists(withPom)) {
            try (Stream<Path> files = Files.walk(libraryClasses)) {
                for (Path file : (Iterable<Path>) files::iterator) {
                    Path target = withPom.resolve(libraryClasses.relativize(file).toString());
                    if (Files.isDirectory(file)) {
                        Files.createDirectories(target);
                    } else {
                        Files.copy(file, target);
                    }
                }
            }
            Path pom = withPom.resolve("META-INF/maven/com.example/lib/pom.properties");
            Files.createDirectories(pom.getParent());
            Files.writeString(pom, "groupId=com.example\nartifactId=lib\nversion=1.0\n");
        }
        return jar(withPom, jarFile);
    }

    /**
     * The application packaged like Spring Boot does: launcher classes at the root, application classes in
     * BOOT-INF/classes, the library as a nested jar in BOOT-INF/lib and, if {@code withSbom}, the SBOM in
     * META-INF/sbom/application.cdx.json named by the manifest.
     */
    public Path springBootJar(Path jarFile, boolean withSbom) throws IOException {
        java.util.jar.Manifest manifest = new java.util.jar.Manifest();
        java.util.jar.Attributes main = manifest.getMainAttributes();
        main.put(java.util.jar.Attributes.Name.MANIFEST_VERSION, "1.0");
        main.putValue("Main-Class", "org.springframework.boot.loader.launch.JarLauncher");
        main.putValue("Start-Class", "app.Main");
        if (withSbom) {
            main.putValue("Sbom-Location", "META-INF/sbom/application.cdx.json");
            main.putValue("Sbom-Format", "CycloneDX");
        }
        Files.createDirectories(jarFile.getParent());
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jarFile), manifest);
             Stream<Path> files = Files.walk(classes)) {
            // a launcher class at the root: not application code
            out.putNextEntry(new JarEntry("org/springframework/boot/loader/launch/JarLauncher.class"));
            out.write(Files.readAllBytes(classes.resolve("app/Helper.class")));
            out.closeEntry();
            for (Path file : (Iterable<Path>) files.sorted()::iterator) {
                if (Files.isRegularFile(file)) {
                    out.putNextEntry(new JarEntry("BOOT-INF/classes/" + classes.relativize(file).toString().replace('\\', '/')));
                    out.write(Files.readAllBytes(file));
                    out.closeEntry();
                }
            }
            out.putNextEntry(new JarEntry("BOOT-INF/lib/lib-1.0.jar"));
            out.write(Files.readAllBytes(libraryJar));
            out.closeEntry();
            if (withSbom) {
                out.putNextEntry(new JarEntry("META-INF/sbom/application.cdx.json"));
                out.write(Files.readAllBytes(sbom()));
                out.closeEntry();
            }
        }
        return jarFile;
    }

    public static Path jar(Path classesDir, Path jarFile) throws IOException {
        Files.createDirectories(jarFile.getParent());
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jarFile));
             Stream<Path> files = Files.walk(classesDir)) {
            for (Path file : (Iterable<Path>) files.sorted()::iterator) {
                if (Files.isRegularFile(file)) {
                    out.putNextEntry(new JarEntry(classesDir.relativize(file).toString().replace('\\', '/')));
                    out.write(Files.readAllBytes(file));
                    out.closeEntry();
                }
            }
        }
        return jarFile;
    }
}
