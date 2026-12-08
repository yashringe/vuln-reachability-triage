package io.github.yashringe.reachability.adapter.out.maven;

import io.github.yashringe.reachability.application.port.ArtifactResolver;
import io.github.yashringe.reachability.domain.model.Coordinates;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

/** Jars in a local Maven repository ({@code ~/.m2/repository} layout). Nothing is downloaded. */
public final class LocalMavenRepository implements ArtifactResolver {

    private final Path root;

    public LocalMavenRepository(Path root) {
        this.root = root.toAbsolutePath().normalize();
    }

    @Override
    public Optional<Path> jarFor(Coordinates c) {
        Path jar = root.resolve(c.groupId().replace('.', '/'))
                .resolve(c.artifactId())
                .resolve(c.version())
                .resolve(c.artifactId() + "-" + c.version() + ".jar")
                .normalize();
        if (!jar.startsWith(root)) {
            return Optional.empty(); // defence in depth: Coordinates already rejects ".."
        }
        return Files.isRegularFile(jar) ? Optional.of(jar) : Optional.empty();
    }

    @Override
    public String description() {
        return "Maven repository " + root;
    }

    public Path root() {
        return root;
    }
}
