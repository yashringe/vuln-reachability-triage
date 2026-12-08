package io.github.yashringe.reachability.adapter.out.report;

import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.model.Dependency;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Finds the line of the build file that declares a dependency, so a code scanning alert points at
 * the line to change: for a transitive dependency the direct dependency that brings it in. Works for
 * {@code pom.xml} ({@code <artifactId>}) and Gradle string notation ({@code "group:artifact:version"}).
 * Falls back to line 1.
 */
final class ManifestLines {

    private static final long MAX_BYTES = 5L * 1024 * 1024;

    private final List<String> lines;

    private ManifestLines(List<String> lines) {
        this.lines = lines;
    }

    static ManifestLines read(Path manifest) {
        try {
            if (Files.isRegularFile(manifest) && Files.size(manifest) <= MAX_BYTES) {
                return new ManifestLines(Files.readAllLines(manifest, StandardCharsets.UTF_8));
            }
        } catch (IOException | RuntimeException e) {
            // unreadable or not UTF-8: point at the first line
        }
        return new ManifestLines(List.of());
    }

    int lineOf(Dependency dependency) {
        return dependency.declaredAs().map(this::lineOf).orElse(1);
    }

    int lineOf(Coordinates declared) {
        String xml = "<artifactId>" + declared.artifactId() + "</artifactId>";
        String gradle = declared.groupId() + ":" + declared.artifactId();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.contains(xml) || line.contains(gradle)) {
                return i + 1;
            }
        }
        return 1;
    }
}
