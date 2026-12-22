package io.github.yashringe.reachability.adapter.out.osv;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.application.port.AdvisorySource;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.testing.SampleProject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OsvOfflineSourceTest {

    static final Coordinates LIB = new Coordinates("com.example", "lib", "1.0");
    static final Coordinates OTHER = new Coordinates("com.example", "other", "2.0");

    @TempDir
    Path temp;

    @Test
    void matchesVersionsAndSkipsWithdrawnRecords() throws Exception {
        Path dir = SampleProject.create(temp).osvRecords();
        Map<Coordinates, List<Advisory>> result = new OsvOfflineSource(dir, new ObjectMapper())
                .advisoriesFor(List.of(LIB, OTHER, new Coordinates("com.example", "lib", "1.2")));
        assertEquals(List.of("GHSA-2c3f-4g5h-6j7m", "GHSA-3f4g-5h6j-7m8p", "GHSA-4g5h-6j7m-8p9q"),
                result.get(LIB).stream().map(Advisory::id).sorted().toList());
        assertEquals(1, result.get(OTHER).size());
        assertEquals(List.of("GHSA-4g5h-6j7m-8p9q"),
                result.get(new Coordinates("com.example", "lib", "1.2")).stream().map(Advisory::id).toList());
    }

    @Test
    void laterQueriesForOtherPackagesStillFindTheirRecords() throws Exception {
        Path dir = SampleProject.create(temp).osvRecords();
        OsvOfflineSource source = new OsvOfflineSource(dir, new ObjectMapper());
        assertEquals(3, source.advisoriesFor(List.of(LIB)).get(LIB).size());
        assertEquals(1, source.advisoriesFor(List.of(OTHER)).get(OTHER).size(), "only LIB was indexed at first");
    }

    @Test
    void readsTheZipExport() throws Exception {
        Path dir = SampleProject.create(temp).osvRecords();
        Path zip = temp.resolve("all.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip)); Stream<Path> files = Files.list(dir)) {
            for (Path file : (Iterable<Path>) files.sorted()::iterator) {
                out.putNextEntry(new ZipEntry(file.getFileName().toString()));
                out.write(Files.readAllBytes(file));
                out.closeEntry();
            }
        }
        assertEquals(3, new OsvOfflineSource(zip, new ObjectMapper()).advisoriesFor(List.of(LIB)).get(LIB).size());
    }

    @Test
    void failsLoudlyOnUnusableData() throws Exception {
        assertThrows(AdvisorySource.LookupException.class,
                () -> new OsvOfflineSource(temp.resolve("missing"), new ObjectMapper()).advisoriesFor(List.of(LIB)));
        Path dir = Files.createDirectories(temp.resolve("bad"));
        Files.writeString(dir.resolve("x.json"), "{ not json");
        assertThrows(AdvisorySource.LookupException.class,
                () -> new OsvOfflineSource(dir, new ObjectMapper()).advisoriesFor(List.of(LIB)));
        Path empty = Files.createDirectories(temp.resolve("empty"));
        assertTrue(new OsvOfflineSource(empty, new ObjectMapper()).advisoriesFor(List.of(LIB)).isEmpty());
    }
}
