package io.github.yashringe.reachability.adapter.out.osv;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.application.port.AdvisorySource;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.service.AffectedVersions;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Advisories from local OSV files: a directory of {@code *.json} records or the ecosystem export
 * {@code https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip}. For air-gapped builds
 * and reproducible tests. Version matching is done here, with {@link AffectedVersions}.
 */
public final class OsvOfflineSource implements AdvisorySource {

    private static final int MAX_RECORD_BYTES = 5 * 1024 * 1024;
    private static final int MAX_RECORDS = 2_000_000;

    private final Path location;
    private final ObjectMapper mapper;
    private Map<String, List<JsonNode>> byPackage;
    private Set<String> indexedPackages = Set.of();

    public OsvOfflineSource(Path location, ObjectMapper mapper) {
        this.location = location;
        this.mapper = mapper;
    }

    @Override
    public synchronized Map<Coordinates, List<Advisory>> advisoriesFor(Collection<Coordinates> coordinates)
            throws LookupException {
        Set<String> wanted = new HashSet<>();
        coordinates.forEach(c -> wanted.add(c.packageName()));
        try {
            if (byPackage == null || !indexedPackages.containsAll(wanted)) {
                // The Maven export holds thousands of records; keep only the ones for these packages
                byPackage = index(wanted);
                indexedPackages = Set.copyOf(wanted);
            }
        } catch (IOException | RuntimeException e) {
            throw new LookupException("Cannot read OSV data in " + location + ": " + e.getMessage(), e);
        }
        Map<Coordinates, List<Advisory>> result = new LinkedHashMap<>();
        for (Coordinates c : new LinkedHashSet<>(coordinates)) {
            List<Advisory> advisories = new ArrayList<>();
            for (JsonNode vuln : byPackage.getOrDefault(c.packageName(), List.of())) {
                Advisory advisory = OsvJson.toAdvisory(vuln, c.packageName());
                if (isAffected(advisory, c.version())) {
                    advisories.add(advisory);
                }
            }
            if (!advisories.isEmpty()) {
                result.put(c, List.copyOf(advisories));
            }
        }
        return result;
    }

    private static boolean isAffected(Advisory advisory, String version) {
        try {
            return AffectedVersions.isAffected(advisory, version);
        } catch (IllegalArgumentException e) {
            return true; // a version we cannot compare is reported rather than silently dropped
        }
    }

    private Map<String, List<JsonNode>> index(Set<String> wanted) throws IOException {
        Map<String, List<JsonNode>> index = new HashMap<>();
        if (Files.isDirectory(location)) {
            try (Stream<Path> files = Files.walk(location)) {
                int count = 0;
                for (Path file : (Iterable<Path>) files::iterator) {
                    if (Files.isRegularFile(file) && file.getFileName().toString().endsWith(".json")) {
                        if (++count > MAX_RECORDS || Files.size(file) > MAX_RECORD_BYTES) {
                            throw new IOException("OSV record too large or too many records: " + file.getFileName());
                        }
                        add(index, mapper.readTree(file.toFile()), wanted);
                    }
                }
            }
        } else if (Files.isRegularFile(location) && location.getFileName().toString().endsWith(".zip")) {
            try (ZipFile zip = new ZipFile(location.toFile())) {
                int count = 0;
                var entries = zip.entries();
                while (entries.hasMoreElements()) {
                    ZipEntry entry = entries.nextElement();
                    if (entry.isDirectory() || !entry.getName().endsWith(".json")) {
                        continue;
                    }
                    if (++count > MAX_RECORDS) {
                        throw new IOException("too many records in " + location.getFileName());
                    }
                    try (InputStream in = zip.getInputStream(entry)) {
                        byte[] bytes = in.readNBytes(MAX_RECORD_BYTES + 1);
                        if (bytes.length > MAX_RECORD_BYTES) {
                            throw new IOException("OSV record too large: " + entry.getName());
                        }
                        add(index, mapper.readTree(bytes), wanted);
                    }
                }
            }
        } else {
            throw new IOException("expected a directory of OSV JSON files or a .zip export");
        }
        return index;
    }

    private static void add(Map<String, List<JsonNode>> index, JsonNode vuln, Set<String> wanted) {
        if (!vuln.isObject() || OsvJson.isWithdrawn(vuln) || !OsvJson.ID.matcher(vuln.path("id").asText("")).matches()) {
            return;
        }
        for (String name : OsvJson.mavenPackages(vuln)) {
            if (wanted.contains(name)) {
                index.computeIfAbsent(name, k -> new ArrayList<>()).add(vuln);
            }
        }
    }
}
