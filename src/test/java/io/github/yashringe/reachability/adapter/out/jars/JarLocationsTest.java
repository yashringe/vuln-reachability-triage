package io.github.yashringe.reachability.adapter.out.jars;

import io.github.yashringe.reachability.application.port.ArtifactResolver;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.testing.SampleProject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JarLocationsTest {

    static final Coordinates LIB = new Coordinates("com.example", "lib", "1.0");
    static final Coordinates YAML = new Coordinates("org.yaml", "snakeyaml", "1.33");

    @TempDir
    Path temp;

    @Test
    void findsJarsInGradlesChecksumFolders() throws Exception {
        Path cache = GradleCache.filesDirectory(temp.resolve(".gradle"));
        Path sources = cache.resolve("org.yaml/snakeyaml/1.33/aaaa/snakeyaml-1.33-sources.jar");
        Path jar = cache.resolve("org.yaml/snakeyaml/1.33/bbbb/snakeyaml-1.33.jar");
        Files.createDirectories(sources.getParent());
        Files.createDirectories(jar.getParent());
        Files.writeString(sources, "sources");
        Files.writeString(jar, "jar");
        GradleCache gradle = new GradleCache(cache);
        assertEquals(Optional.of(jar.toAbsolutePath().normalize()), gradle.jarFor(YAML));
        assertEquals(Optional.empty(), gradle.jarFor(new Coordinates("org.yaml", "snakeyaml", "2.0")));
        assertTrue(new GradleCache(temp.resolve("nope")).description().endsWith("(missing)"));
    }

    @Test
    void findsJarsInAFolderByNameOrByTheirPomProperties() throws Exception {
        SampleProject project = SampleProject.create(temp.resolve("project"));
        Path dir = Files.createDirectories(temp.resolve("jars"));
        Files.copy(project.libraryJar, dir.resolve("lib-1.0.jar"));
        assertEquals(Optional.of(dir.resolve("lib-1.0.jar").toAbsolutePath().normalize()),
                new JarDirectory(dir).jarFor(LIB));

        Path renamed = Files.createDirectories(temp.resolve("renamed"));
        project.libraryJarWithPom(renamed.resolve("library.jar"));
        assertEquals(Optional.of(renamed.resolve("library.jar").toAbsolutePath().normalize()),
                new JarDirectory(renamed).jarFor(LIB), "found through META-INF/maven/.../pom.properties");
        assertEquals(Optional.empty(), new JarDirectory(renamed).jarFor(YAML));
        assertEquals(Optional.empty(), new JarDirectory(temp.resolve("missing")).jarFor(LIB));
    }

    @Test
    void theRootOfAMultiModuleBuildFindsTheModulesJarsButNotTheirSources() throws Exception {
        SampleProject project = SampleProject.create(temp.resolve("project"));
        Path build = temp.resolve("build");
        Path gradleModule = build.resolve("lib/build/libs/library.jar"); // four levels down, renamed
        Files.createDirectories(gradleModule.getParent());
        // sorts before library.jar and has the same pom.properties
        project.libraryJarWithPom(gradleModule.resolveSibling("library-1.0-sources.jar"));
        project.libraryJarWithPom(gradleModule);
        assertEquals(Optional.of(gradleModule.toAbsolutePath().normalize()), new JarDirectory(build).jarFor(LIB));
    }

    @Test
    void theFirstPlaceThatHasTheJarWins() throws Exception {
        Path a = Files.writeString(temp.resolve("a.jar"), "a");
        ArtifactResolver first = c -> c.equals(LIB) ? Optional.of(a) : Optional.empty();
        ArtifactResolver second = c -> Optional.of(temp.resolve("b.jar"));
        CompositeResolver composite = new CompositeResolver(List.of(first, second));
        assertEquals(Optional.of(a), composite.jarFor(LIB));
        assertEquals(Optional.of(temp.resolve("b.jar")), composite.jarFor(YAML));
        assertTrue(new CompositeResolver(List.of(new LocalMavenRepository(temp), new GradleCache(temp.resolve("g"))))
                .description().startsWith("Maven repository "));
        assertThrows(IllegalArgumentException.class, () -> new CompositeResolver(List.of()));
    }
}
