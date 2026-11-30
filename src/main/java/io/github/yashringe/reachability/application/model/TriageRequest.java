package io.github.yashringe.reachability.application.model;

import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

/**
 * @param sbom             CycloneDX JSON of the application
 * @param applicationRoots compiled classes of the application (directories or jars)
 */
public record TriageRequest(Path sbom, List<Path> applicationRoots) {

    public TriageRequest {
        Objects.requireNonNull(sbom, "sbom");
        applicationRoots = List.copyOf(applicationRoots);
        if (applicationRoots.isEmpty()) {
            throw new IllegalArgumentException("At least one directory or jar with application classes is required");
        }
    }
}
