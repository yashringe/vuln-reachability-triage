package io.github.yashringe.reachability.adapter.out.sbom;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import io.github.yashringe.reachability.application.port.DependencyReader.DependencySet;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.model.Dependency;
import io.github.yashringe.reachability.testing.SampleProject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CycloneDxReaderTest {

    static final CycloneDxReader READER =
            new CycloneDxReader(JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build());

    @TempDir
    Path temp;

    @Test
    void readsMavenComponentsAndTellsDirectFromTransitive() throws Exception {
        DependencySet set = READER.read(SampleProject.create(temp).sbom());
        assertEquals("com.example:app:1.0.0", set.name());
        assertEquals(List.of(
                new Dependency(new Coordinates("com.example", "lib", "1.0"), true),
                new Dependency(new Coordinates("com.example", "other", "2.0"), false,
                        List.of(new Coordinates("com.example", "lib", "1.0")))), set.dependencies());
        assertTrue(set.warnings().stream().anyMatch(w -> w.contains("1 non-Maven component in the SBOM skipped")), set.warnings().toString());
    }

    @Test
    void recordsTheShortestChainThatPullsInEachDependency() throws Exception {
        Path bom = Files.writeString(temp.resolve("graph.json"), """
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"bom-ref": "root", "purl": "pkg:maven/g/app@1"}},
                 "components": [
                   {"bom-ref": "starter", "purl": "pkg:maven/g/starter@1"},
                   {"bom-ref": "core", "purl": "pkg:maven/g/core@1"},
                   {"bom-ref": "yaml", "purl": "pkg:maven/org.yaml/snakeyaml@1.33"},
                   {"bom-ref": "orphan", "purl": "pkg:maven/g/orphan@1"}],
                 "dependencies": [
                   {"ref": "root", "dependsOn": ["starter", "core"]},
                   {"ref": "starter", "dependsOn": ["core", "yaml"]},
                   {"ref": "core", "dependsOn": ["starter"]},
                   {"ref": "yaml", "dependsOn": []}]}""");
        List<Dependency> deps = READER.read(bom).dependencies();
        Dependency yaml = deps.stream().filter(d -> d.coordinates().artifactId().equals("snakeyaml")).findFirst().orElseThrow();
        assertEquals(List.of(new Coordinates("g", "starter", "1")), yaml.via());
        assertEquals(Optional.of(new Coordinates("g", "starter", "1")), yaml.declaredAs());
        assertTrue(deps.stream().filter(d -> d.coordinates().artifactId().equals("core")).findFirst().orElseThrow().direct(),
                "a cycle does not make a direct dependency transitive");
        Dependency orphan = deps.stream().filter(d -> d.coordinates().artifactId().equals("orphan")).findFirst().orElseThrow();
        assertTrue(!orphan.direct() && orphan.via().isEmpty() && orphan.declaredAs().isEmpty());
    }

    @Test
    void nestedComponentsExcludedScopeAndDuplicates() throws Exception {
        Path bom = Files.writeString(temp.resolve("bom.json"), """
                {"bomFormat": "CycloneDX", "specVersion": "1.5",
                 "metadata": {"component": {"name": "app"}},
                 "components": [
                   {"purl": "pkg:maven/g/a@1.0", "components": [{"purl": "pkg:maven/g/nested@2.0?type=jar"}]},
                   {"purl": "pkg:maven/g/a@1.0?classifier=tests"},
                   {"purl": "pkg:maven/g/excluded@1.0", "scope": "excluded"},
                   {"purl": "pkg:maven/g/parent@1.0?type=pom"},
                   {"purl": "pkg:maven/g/broken"}
                 ]}""");
        DependencySet set = READER.read(bom);
        assertEquals("app", set.name());
        assertEquals(List.of("g:a:1.0", "g:nested:2.0"),
                set.dependencies().stream().map(d -> d.coordinates().display()).toList());
        assertTrue(set.warnings().stream().anyMatch(w -> w.contains("invalid package URL")));
        assertTrue(set.warnings().stream().anyMatch(w -> w.contains("no dependency graph")));
    }

    @Test
    void rejectsFilesThatAreNotCycloneDxJson() throws Exception {
        assertThrows(InputException.class, () -> READER.read(temp.resolve("missing.json")));
        Path xml = Files.writeString(temp.resolve("bom.xml"), "<bom/>");
        assertThrows(InputException.class, () -> READER.read(xml));
        Path spdx = Files.writeString(temp.resolve("spdx.json"), "{\"spdxVersion\": \"SPDX-2.3\"}");
        InputException e = assertThrows(InputException.class, () -> READER.read(spdx));
        assertTrue(e.getMessage().contains("cyclonedx-maven-plugin"));
        Path duplicate = Files.writeString(temp.resolve("dup.json"), "{\"bomFormat\": \"CycloneDX\", \"bomFormat\": \"x\"}");
        assertThrows(InputException.class, () -> READER.read(duplicate));
    }

    @Test
    void parsesPackageUrls() {
        assertEquals(Optional.of(new Coordinates("org.yaml", "snakeyaml", "1.33")),
                PackageUrl.maven("pkg:maven/org.yaml/snakeyaml@1.33?type=jar"));
        assertEquals(Optional.of(new Coordinates("g", "a", "1.0+build.5")), PackageUrl.maven("pkg:maven/g/a@1.0%2Bbuild.5"));
        assertEquals(Optional.of(new Coordinates("g", "a", "1.0+x")), PackageUrl.maven("pkg:maven/g/a@1.0+x#sub"));
        assertEquals(Optional.empty(), PackageUrl.maven("pkg:npm/left-pad@1.3.0"));
        assertEquals(Optional.empty(), PackageUrl.maven("pkg:maven/g/a@1.0?type=pom"));
        assertThrows(IllegalArgumentException.class, () -> PackageUrl.maven("pkg:maven/a@1.0"));
        assertThrows(IllegalArgumentException.class, () -> PackageUrl.maven("pkg:maven/g/a@1.0%2"));
        assertThrows(IllegalArgumentException.class, () -> PackageUrl.maven("pkg:maven/%2E%2E/a@1"));
    }
}
