package io.github.yashringe.reachability.adapter.out.bytecode;

import io.github.yashringe.reachability.application.port.CodeAnalyzer;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.service.CallGraph;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;

/** {@link CodeAnalyzer} on top of ASM: reads class headers eagerly and method bodies on demand. */
public final class AsmCodeAnalyzer implements CodeAnalyzer {

    private final int maxClasses;

    public AsmCodeAnalyzer(int maxClasses) {
        if (maxClasses < 1) {
            throw new IllegalArgumentException("maxClasses must be positive");
        }
        this.maxClasses = maxClasses;
    }

    public AsmCodeAnalyzer() {
        this(1_000_000);
    }

    @Override
    public AnalyzedCode analyze(List<Path> applicationRoots, Map<Coordinates, Path> dependencyJars)
            throws InputException {
        ZipFiles zips = new ZipFiles();
        try {
            return index(applicationRoots, dependencyJars, zips);
        } catch (InputException | RuntimeException e) {
            zips.close();
            throw e;
        }
    }

    private AnalyzedCode index(List<Path> applicationRoots, Map<Coordinates, Path> dependencyJars, ZipFiles zips)
            throws InputException {
        Interner interner = new Interner();
        Map<String, ClassInfo> classes = new HashMap<>();
        List<String> warnings = new ArrayList<>();
        AtomicInteger unreadable = new AtomicInteger();
        int duplicates = 0;

        int applicationClasses = 0;
        for (Path root : applicationRoots) {
            if (!Files.exists(root)) {
                throw new InputException("Application classes not found: " + root);
            }
            if (ClassFiles.looksLikeSpringBootJar(root)) {
                throw new InputException(root.getFileName() + " is a Spring Boot executable jar; "
                        + "pass target/classes instead.");
            }
            List<ClassFiles.Location> locations;
            try {
                locations = ClassFiles.list(root, maxClasses);
            } catch (IOException e) {
                throw new InputException("Cannot read application classes in " + root + ": " + e.getMessage(), e);
            }
            for (ClassFiles.Location location : locations) {
                if (classes.size() >= maxClasses) {
                    throw new InputException("The application has more than " + maxClasses + " classes");
                }
                ClassInfo info = header(location, -1, interner, unreadable, zips);
                if (info == null) {
                    continue;
                }
                if (classes.putIfAbsent(info.name(), info) == null) {
                    applicationClasses++;
                } else {
                    duplicates++;
                }
            }
        }

        List<Coordinates> order = new ArrayList<>(dependencyJars.keySet());
        Map<Coordinates, Map<String, Set<String>>> declared = new LinkedHashMap<>();
        boolean full = false;
        for (int index = 0; index < order.size() && !full; index++) {
            Coordinates coordinates = order.get(index);
            Path jar = dependencyJars.get(coordinates);
            Map<String, Set<String>> methodsByClass = new HashMap<>();
            List<ClassFiles.Location> locations;
            try {
                locations = ClassFiles.list(jar, maxClasses);
            } catch (IOException e) {
                warnings.add("Cannot read " + coordinates.display() + " (" + e.getMessage() + "); it is skipped.");
                unreadable.incrementAndGet();
                continue;
            }
            for (ClassFiles.Location location : locations) {
                if (classes.size() >= maxClasses) {
                    unreadable.incrementAndGet();
                    warnings.add("More than " + maxClasses + " classes; the rest of the classpath is skipped.");
                    full = true;
                    break;
                }
                ClassInfo info = header(location, index, interner, unreadable, zips);
                if (info == null) {
                    continue;
                }
                Set<String> methodNames = new TreeSet<>();
                info.methods().keySet().forEach(key -> methodNames.add(key.substring(0, key.indexOf('('))));
                methodsByClass.put(info.name().replace('/', '.'), Set.copyOf(methodNames));
                if (classes.putIfAbsent(info.name(), info) != null) {
                    duplicates++; // first on the classpath wins, like the JVM
                }
            }
            declared.put(coordinates, methodsByClass);
        }
        if (duplicates > 0) {
            warnings.add(duplicates + " classes exist more than once on the classpath; the first one is used.");
        }
        ChaCallGraph graph = new ChaCallGraph(Map.copyOf(classes), zips, interner, unreadable);
        return new Result(graph, declared, warnings, unreadable, applicationClasses, zips);
    }

    private static ClassInfo header(ClassFiles.Location location, int dependency, Interner interner,
                                    AtomicInteger unreadable, ZipFiles zips) {
        try {
            return HeaderReader.read(ClassFiles.read(location, zips), dependency, location, interner);
        } catch (IOException | RuntimeException e) {
            // ASM throws IllegalArgumentException for unsupported or corrupt class files
            unreadable.incrementAndGet();
            return null;
        }
    }

    private static final class Result implements AnalyzedCode {

        private final ChaCallGraph graph;
        private final Map<Coordinates, Map<String, Set<String>>> declared;
        private final List<String> warnings;
        private final AtomicInteger unreadable;
        private final int applicationClasses;
        private final ZipFiles zips;

        Result(ChaCallGraph graph, Map<Coordinates, Map<String, Set<String>>> declared, List<String> warnings,
               AtomicInteger unreadable, int applicationClasses, ZipFiles zips) {
            this.graph = graph;
            this.declared = declared;
            this.warnings = warnings;
            this.unreadable = unreadable;
            this.applicationClasses = applicationClasses;
            this.zips = zips;
        }

        @Override
        public CallGraph callGraph() {
            return graph;
        }

        @Override
        public Optional<DeclaredCode> declaredIn(Coordinates dependency) {
            Map<String, Set<String>> methods = declared.get(dependency);
            return methods == null ? Optional.empty() : Optional.of(new DeclaredCode(methods));
        }

        @Override
        public boolean complete() {
            return unreadable.get() == 0;
        }

        @Override
        public List<String> warnings() {
            List<String> all = new ArrayList<>(warnings);
            if (unreadable.get() > 0) {
                all.add(unreadable.get() + " class files or jars could not be read (corrupt, or newer than the analyser "
                        + "supports); findings without a path are UNKNOWN.");
            }
            return List.copyOf(all);
        }

        @Override
        public int applicationClasses() {
            return applicationClasses;
        }

        @Override
        public void close() {
            zips.close();
        }
    }
}
