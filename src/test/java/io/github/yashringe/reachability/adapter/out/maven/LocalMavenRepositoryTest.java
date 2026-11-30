package io.github.yashringe.reachability.adapter.out.maven;

import io.github.yashringe.reachability.domain.model.Coordinates;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

class LocalMavenRepositoryTest {

    @TempDir
    Path temp;

    @Test
    void findsJarsInTheStandardLayout() throws Exception {
        Path jar = temp.resolve("org/yaml/snakeyaml/1.33/snakeyaml-1.33.jar");
        Files.createDirectories(jar.getParent());
        Files.writeString(jar, "jar");
        LocalMavenRepository repository = new LocalMavenRepository(temp);
        assertEquals(Optional.of(jar.toAbsolutePath().normalize()),
                repository.jarFor(new Coordinates("org.yaml", "snakeyaml", "1.33")));
        assertEquals(Optional.empty(), repository.jarFor(new Coordinates("org.yaml", "snakeyaml", "2.0")));
    }
}
