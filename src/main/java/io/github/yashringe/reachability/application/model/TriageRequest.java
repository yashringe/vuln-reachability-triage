package io.github.yashringe.reachability.application.model;

import io.github.yashringe.reachability.domain.model.AcceptedRisk;

import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

/**
 * @param sbom             CycloneDX JSON of the application
 * @param applicationRoots compiled classes of the application (directories or jars)
 * @param acceptedRisks    findings the team has accepted until a date
 */
public record TriageRequest(Path sbom, List<Path> applicationRoots, List<AcceptedRisk> acceptedRisks) {

    public TriageRequest(Path sbom, List<Path> applicationRoots) {
        this(sbom, applicationRoots, List.of());
    }

    public TriageRequest {
        Objects.requireNonNull(sbom, "sbom");
        applicationRoots = List.copyOf(applicationRoots);
        acceptedRisks = List.copyOf(acceptedRisks);
        if (applicationRoots.isEmpty()) {
            throw new IllegalArgumentException("At least one directory or jar with application classes is required");
        }
    }
}
