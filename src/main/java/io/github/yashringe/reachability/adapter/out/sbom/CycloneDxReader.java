package io.github.yashringe.reachability.adapter.out.sbom;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.application.port.DependencyReader;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.model.Dependency;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Reads a CycloneDX JSON SBOM (1.4 to 1.6), as written by {@code cyclonedx-maven-plugin}.
 * Direct dependencies are taken from the dependency graph entry of the root component.
 */
public final class CycloneDxReader implements DependencyReader {

    private static final long MAX_BYTES = 64L * 1024 * 1024;
    private static final int MAX_DEPTH = 20;

    private final ObjectMapper mapper;

    public CycloneDxReader(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    @Override
    public DependencySet read(Path file) throws InputException {
        JsonNode bom;
        try {
            if (!Files.isRegularFile(file)) {
                throw new InputException("SBOM not found: " + file);
            }
            if (Files.size(file) > MAX_BYTES) {
                throw new InputException("SBOM is larger than " + MAX_BYTES / (1024 * 1024) + " MB: " + file);
            }
            bom = mapper.readTree(file.toFile());
        } catch (JsonProcessingException e) {
            throw new InputException("SBOM is not valid JSON (" + e.getOriginalMessage() + "): " + file, e);
        } catch (IOException e) {
            throw new InputException("Cannot read SBOM " + file + ": " + e.getMessage(), e);
        }
        if (bom == null || !"CycloneDX".equals(bom.path("bomFormat").asText())) {
            throw new InputException("Not a CycloneDX JSON SBOM (bomFormat is missing): " + file
                    + ". Generate one with: mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom -DoutputFormat=json");
        }

        List<String> warnings = new ArrayList<>();
        JsonNode rootComponent = bom.path("metadata").path("component");
        String rootRef = rootComponent.path("bom-ref").asText("");
        Optional<Coordinates> rootCoordinates = parse(rootComponent.path("purl").asText(""), warnings);
        String name = rootCoordinates.map(Coordinates::display)
                .orElse(rootComponent.path("name").asText("application"));

        Map<String, Coordinates> byRef = new LinkedHashMap<>();
        List<Coordinates> ordered = new ArrayList<>();
        int[] otherEcosystems = {0};
        collect(bom.path("components"), 0, byRef, ordered, otherEcosystems, warnings);
        if (otherEcosystems[0] > 0) {
            warnings.add(otherEcosystems[0] + (otherEcosystems[0] == 1 ? " non-Maven component" : " non-Maven components")
                    + " in the SBOM skipped.");
        }

        Set<Coordinates> direct = new HashSet<>();
        boolean graphFound = false;
        for (JsonNode node : bom.path("dependencies")) {
            if (!rootRef.isEmpty() && rootRef.equals(node.path("ref").asText())) {
                graphFound = true;
                for (JsonNode child : node.path("dependsOn")) {
                    Coordinates c = byRef.get(child.asText());
                    if (c != null) {
                        direct.add(c);
                    }
                }
            }
        }
        if (!graphFound && !ordered.isEmpty()) {
            warnings.add("The SBOM has no dependency graph for the root component; all dependencies are "
                    + "treated as transitive in the fix advice.");
        }

        List<Dependency> dependencies = new ArrayList<>();
        Set<Coordinates> seen = new HashSet<>();
        for (Coordinates c : ordered) {
            if (rootCoordinates.map(c::equals).orElse(false) || !seen.add(c)) {
                continue;
            }
            dependencies.add(new Dependency(c, direct.contains(c)));
        }
        return new DependencySet(name, dependencies, warnings);
    }

    private static void collect(JsonNode components, int depth, Map<String, Coordinates> byRef,
                                List<Coordinates> ordered, int[] otherEcosystems, List<String> warnings) {
        if (depth > MAX_DEPTH) {
            return;
        }
        for (JsonNode component : components) {
            if ("excluded".equals(component.path("scope").asText())) {
                continue;
            }
            String purl = component.path("purl").asText("");
            Optional<Coordinates> coordinates = parse(purl, warnings);
            if (coordinates.isPresent()) {
                ordered.add(coordinates.get());
                String ref = component.path("bom-ref").asText(purl);
                byRef.put(ref, coordinates.get());
            } else if (!purl.isEmpty() && !purl.regionMatches(true, 0, "pkg:maven/", 0, 10)) {
                otherEcosystems[0]++;
            }
            collect(component.path("components"), depth + 1, byRef, ordered, otherEcosystems, warnings);
        }
    }

    private static Optional<Coordinates> parse(String purl, List<String> warnings) {
        try {
            return PackageUrl.maven(purl);
        } catch (IllegalArgumentException e) {
            warnings.add("Skipped component with invalid package URL: " + purl.substring(0, Math.min(purl.length(), 200)));
            return Optional.empty();
        }
    }
}
