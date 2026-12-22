package io.github.yashringe.reachability.adapter.out.jars;

import io.github.yashringe.reachability.application.port.ArtifactResolver;
import io.github.yashringe.reachability.domain.model.Coordinates;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.stream.Stream;

/**
 * Jars in Gradle's dependency cache: {@code ~/.gradle/caches/modules-2/files-2.1/<group>/<artifact>/<version>/<sha1>/<artifact>-<version>.jar}.
 * The group keeps its dots, and every file sits in a folder named after its checksum.
 */
public final class GradleCache implements ArtifactResolver {

    private final Path root;

    public GradleCache(Path root) {
        this.root = root.toAbsolutePath().normalize();
    }

    /** The cache below a Gradle user home ({@code GRADLE_USER_HOME}, by default {@code ~/.gradle}). */
    public static Path filesDirectory(Path gradleUserHome) {
        return gradleUserHome.resolve("caches").resolve("modules-2").resolve("files-2.1");
    }

    @Override
    public Optional<Path> jarFor(Coordinates c) {
        Path versionDir = root.resolve(c.groupId()).resolve(c.artifactId()).resolve(c.version()).normalize();
        if (!versionDir.startsWith(root) || !Files.isDirectory(versionDir)) {
            return Optional.empty();
        }
        String fileName = c.artifactId() + "-" + c.version() + ".jar";
        try (Stream<Path> checksumDirs = Files.list(versionDir)) {
            return checksumDirs.sorted()
                    .map(dir -> dir.resolve(fileName))
                    .filter(Files::isRegularFile)
                    .findFirst();
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    @Override
    public String description() {
        return "Gradle cache " + root + (Files.isDirectory(root) ? "" : " (missing)");
    }
}
