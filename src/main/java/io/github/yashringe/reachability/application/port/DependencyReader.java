package io.github.yashringe.reachability.application.port;

import io.github.yashringe.reachability.domain.model.Dependency;

import java.nio.file.Path;
import java.util.List;

/** Reads the resolved dependencies of an application, e.g. from a CycloneDX SBOM. */
public interface DependencyReader {

    /**
     * @param name     the application, e.g. "com.example:shop:1.0.0"
     * @param warnings things the reader skipped or could not determine
     */
    record DependencySet(String name, List<Dependency> dependencies, List<String> warnings) {
        public DependencySet {
            dependencies = List.copyOf(dependencies);
            warnings = List.copyOf(warnings);
        }
    }

    DependencySet read(Path file) throws InputException;
}
