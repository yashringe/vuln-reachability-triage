package io.github.yashringe.reachability.adapter.out.jars;

import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.testing.SampleProject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExecutableArchiveTest {

    static final Coordinates LIB = new Coordinates("com.example", "lib", "1.0");

    @TempDir
    Path temp;

    @Test
    void readsNestedJarsAndTheEmbeddedSbom() throws Exception {
        SampleProject project = SampleProject.create(temp);
        Path jar = project.springBootJar(temp.resolve("app.jar"), true);
        Path folder;
        try (ExecutableArchive archive = ExecutableArchive.open(jar)) {
            assertEquals(1, archive.nestedJarCount());
            Path nested = archive.jarFor(LIB).orElseThrow();
            assertEquals(Files.size(project.libraryJar), Files.size(nested));
            assertTrue(archive.jarFor(new Coordinates("com.example", "other", "2.0")).isEmpty());
            Path sbom = archive.embeddedSbom().orElseThrow();
            assertTrue(Files.readString(sbom).contains("\"bomFormat\": \"CycloneDX\""));
            assertEquals("1 nested jar of app.jar", archive.description());
            folder = nested.getParent().getParent();
        }
        assertFalse(Files.exists(folder), "temporary files are deleted on close");

        ExecutableArchive again = ExecutableArchive.open(jar);
        again.close();
        again.close(); // closing twice is harmless (the shutdown hook is already gone)
    }

    @Test
    void nestedJarNamesNeverLeaveTheTemporaryFolder() throws Exception {
        Path lib = Files.createDirectories(temp.resolve("lib")).toAbsolutePath().normalize();
        for (String name : List.of("BOOT-INF/lib/..\\..\\evil.jar", "BOOT-INF/lib/C:\\Windows\\evil.jar",
                "BOOT-INF/lib/..jar", "BOOT-INF/lib/.jar", "BOOT-INF/lib/\u2025\u2025\u2215evil.jar",
                "BOOT-INF/lib/snakeyaml-1.33.jar")) {
            Path target = ExecutableArchive.nestedJarTarget(lib, name, 1);
            assertEquals(lib, target.getParent(), name + " -> " + target);
        }
        assertEquals(lib.resolve("snakeyaml-1.33.jar"), ExecutableArchive.nestedJarTarget(lib, "BOOT-INF/lib/snakeyaml-1.33.jar", 1));
        Files.writeString(lib.resolve("a.jar"), "first");
        assertEquals(lib.resolve("7-a.jar"), ExecutableArchive.nestedJarTarget(lib, "WEB-INF/lib/a.jar", 7),
                "a second jar with the same name gets its own file");
    }

    @Test
    void findsTheSbomWithoutTheManifestAttributeAndWorksWithoutOne() throws Exception {
        SampleProject project = SampleProject.create(temp);
        try (ExecutableArchive archive = ExecutableArchive.open(project.springBootJar(temp.resolve("no-sbom.jar"), false))) {
            assertTrue(archive.embeddedSbom().isEmpty());
            assertTrue(archive.jarFor(LIB).isPresent());
        }
        Path fallback = temp.resolve("fallback.jar");
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(fallback))) {
            out.putNextEntry(new JarEntry("BOOT-INF/classes/META-INF/sbom/application.cdx.json"));
            out.write("{}".getBytes());
            out.closeEntry();
        }
        try (ExecutableArchive archive = ExecutableArchive.open(fallback)) {
            assertEquals("{}", Files.readString(archive.embeddedSbom().orElseThrow()));
        }
    }

    @Test
    void entryNamesNeverBecomePathsAndSizesAreLimited() throws Exception {
        Path evil = temp.resolve("evil.jar");
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(evil))) {
            out.putNextEntry(new JarEntry("BOOT-INF/lib/..\\..\\x y$.jar"));
            out.write(new byte[100]);
            out.closeEntry();
            out.putNextEntry(new JarEntry("BOOT-INF/lib/sub/../../../escape.jar"));
            out.write(new byte[100]);
            out.closeEntry();
        }
        try (ExecutableArchive archive = ExecutableArchive.open(evil)) {
            assertEquals(1, archive.nestedJarCount(), "only direct children of BOOT-INF/lib are read");
        }
        assertFalse(Files.exists(temp.resolve("escape.jar")));
        InputException tooBig = assertThrows(InputException.class,
                () -> ExecutableArchive.open(evil, new ExecutableArchive.Limits(50, 1000, 10, 1000)));
        assertTrue(tooBig.getMessage().contains("larger than"));
        assertThrows(InputException.class,
                () -> ExecutableArchive.open(evil, new ExecutableArchive.Limits(1000, 1000, 0, 1000)));
        assertThrows(InputException.class, () -> ExecutableArchive.open(temp.resolve("missing.jar")));
        Path notAZip = Files.writeString(temp.resolve("text.jar"), "not a zip");
        assertThrows(InputException.class, () -> ExecutableArchive.open(notAZip));
    }
}
