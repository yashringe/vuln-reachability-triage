package io.github.yashringe.reachability.domain.model;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * A resolved dependency of the analysed application.
 *
 * @param direct true if the application declares it itself (fix: change the version in the pom),
 *               false if it comes in transitively (fix: override it in dependencyManagement)
 * @param via    for a transitive dependency, the chain that pulls it in, starting with the direct
 *               dependency; empty if unknown (an SBOM without dependency graph) or direct
 */
public record Dependency(Coordinates coordinates, boolean direct, List<Coordinates> via) {

    public Dependency {
        Objects.requireNonNull(coordinates, "coordinates");
        via = via == null ? List.of() : List.copyOf(via);
        if (direct && !via.isEmpty()) {
            throw new IllegalArgumentException("A direct dependency is not pulled in by another one");
        }
    }

    public Dependency(Coordinates coordinates, boolean direct) {
        this(coordinates, direct, List.of());
    }

    /** The dependency declared in the build file that brings this one in: itself if direct. */
    public Optional<Coordinates> declaredAs() {
        if (direct) {
            return Optional.of(coordinates);
        }
        return via.isEmpty() ? Optional.empty() : Optional.of(via.getFirst());
    }
}
