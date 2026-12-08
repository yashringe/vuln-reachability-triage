package io.github.yashringe.reachability.adapter.out.jars;

import io.github.yashringe.reachability.application.port.ArtifactResolver;
import io.github.yashringe.reachability.domain.model.Coordinates;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

/** Asks several places in order and takes the first jar found. */
public final class CompositeResolver implements ArtifactResolver {

    private final List<ArtifactResolver> resolvers;

    public CompositeResolver(List<ArtifactResolver> resolvers) {
        if (resolvers.isEmpty()) {
            throw new IllegalArgumentException("at least one place to look for jars is needed");
        }
        this.resolvers = List.copyOf(resolvers);
    }

    @Override
    public Optional<Path> jarFor(Coordinates coordinates) {
        for (ArtifactResolver resolver : resolvers) {
            Optional<Path> jar = resolver.jarFor(coordinates);
            if (jar.isPresent()) {
                return jar;
            }
        }
        return Optional.empty();
    }

    @Override
    public String description() {
        return resolvers.stream().map(ArtifactResolver::description).collect(Collectors.joining(", "));
    }
}
