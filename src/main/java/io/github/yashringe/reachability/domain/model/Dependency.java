package io.github.yashringe.reachability.domain.model;

import java.util.Objects;

/**
 * A resolved dependency of the analysed application.
 *
 * @param direct true if the application declares it itself (fix: change the version in the pom),
 *               false if it comes in transitively (fix: override it in dependencyManagement)
 */
public record Dependency(Coordinates coordinates, boolean direct) {

    public Dependency {
        Objects.requireNonNull(coordinates, "coordinates");
    }
}
