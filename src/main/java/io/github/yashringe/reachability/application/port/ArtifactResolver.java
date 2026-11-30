package io.github.yashringe.reachability.application.port;

import io.github.yashringe.reachability.domain.model.Coordinates;

import java.nio.file.Path;
import java.util.Optional;

/** Finds the jar of a dependency, e.g. in the local Maven repository. */
public interface ArtifactResolver {

    Optional<Path> jarFor(Coordinates coordinates);
}
