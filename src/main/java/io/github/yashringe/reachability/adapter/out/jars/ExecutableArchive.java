package io.github.yashringe.reachability.adapter.out.jars;

import io.github.yashringe.reachability.application.port.ArtifactResolver;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.domain.model.Coordinates;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.jar.Attributes;
import java.util.jar.JarFile;
import java.util.jar.Manifest;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;

/**
 * A Spring Boot executable jar or war: application classes in {@code BOOT-INF/classes} (or
 * {@code WEB-INF/classes}), dependencies as nested jars in {@code BOOT-INF/lib}, and since Spring
 * Boot 3.3 the CycloneDX SBOM in {@code META-INF/sbom/application.cdx.json}, named by the manifest
 * attribute {@code Sbom-Location}. Scanning the archive checks exactly what is shipped.
 * <p>
 * Nested jars are copied to a private temporary folder, under generated names (entry names never
 * become paths), with size limits against zip bombs. {@link #close()} deletes the folder, and so
 * does a shutdown hook if the scan is interrupted (Ctrl+C) before that.
 */
public final class ExecutableArchive implements ArtifactResolver, AutoCloseable {

    public static final List<String> SBOM_FALLBACKS = List.of("META-INF/sbom/application.cdx.json",
            "BOOT-INF/classes/META-INF/sbom/application.cdx.json", "META-INF/sbom/bom.json");
    private static final List<String> LIB_FOLDERS = List.of("BOOT-INF/lib/", "WEB-INF/lib/", "WEB-INF/lib-provided/");
    private static final Pattern UNSAFE = Pattern.compile("[^A-Za-z0-9._-]");

    /** Size limits; the defaults allow large applications and stop decompression bombs. */
    public record Limits(long maxNestedJarBytes, long maxTotalBytes, int maxNestedJars, long maxSbomBytes) {
        public static Limits defaults() {
            return new Limits(512L << 20, 4L << 30, 5_000, 64L << 20);
        }
    }

    private final Path archive;
    private final TempFolder folder;
    private final Optional<Path> sbom;
    private final JarDirectory nestedJars;
    private final int nestedJarCount;

    private ExecutableArchive(Path archive, TempFolder folder, Optional<Path> sbom, int nestedJarCount) {
        this.archive = archive;
        this.folder = folder;
        this.sbom = sbom;
        this.nestedJars = new JarDirectory(folder.path().resolve("lib"));
        this.nestedJarCount = nestedJarCount;
    }

    /** A temporary folder that is deleted on close, or when the JVM shuts down before that. */
    private static final class TempFolder implements AutoCloseable {

        private final Path path;
        private final Thread cleanup;

        TempFolder(Path path) {
            this.path = path;
            this.cleanup = new Thread(() -> deleteQuietly(path), "vuln-triage-cleanup");
            Runtime.getRuntime().addShutdownHook(cleanup);
        }

        Path path() {
            return path;
        }

        @Override
        public void close() {
            try {
                Runtime.getRuntime().removeShutdownHook(cleanup);
            } catch (IllegalStateException e) {
                // already shutting down: the hook deletes the folder
            }
            deleteQuietly(path);
        }
    }

    public static ExecutableArchive open(Path archive) throws InputException {
        return open(archive, Limits.defaults());
    }

    public static ExecutableArchive open(Path archive, Limits limits) throws InputException {
        if (!Files.isRegularFile(archive)) {
            throw new InputException("Jar not found: " + archive);
        }
        TempFolder folder;
        try {
            folder = new TempFolder(Files.createTempDirectory("vuln-triage-"));
        } catch (IOException e) {
            throw new InputException("Cannot create a temporary folder: " + e.getMessage(), e);
        }
        try (JarFile jar = new JarFile(archive.toFile(), false)) {
            Path lib = Files.createDirectories(folder.path().resolve("lib")).toAbsolutePath().normalize();
            long total = 0;
            int count = 0;
            for (ZipEntry entry : jar.stream().toList()) {
                String name = entry.getName();
                if (entry.isDirectory() || !name.endsWith(".jar") || !isDirectChild(name)) {
                    continue;
                }
                if (++count > limits.maxNestedJars()) {
                    throw new InputException(archive.getFileName() + " has more than " + limits.maxNestedJars()
                            + " nested jars");
                }
                Path target = nestedJarTarget(lib, name, count);
                total += copy(jar, entry, target, limits.maxNestedJarBytes(), archive);
                if (total > limits.maxTotalBytes()) {
                    throw new InputException("The nested jars of " + archive.getFileName() + " are larger than "
                            + (limits.maxTotalBytes() >> 20) + " MiB in total");
                }
            }
            Optional<Path> sbom = Optional.empty();
            Optional<String> sbomEntry = sbomEntry(jar);
            if (sbomEntry.isPresent()) {
                Path target = folder.path().resolve("embedded-sbom.json");
                copy(jar, jar.getEntry(sbomEntry.get()), target, limits.maxSbomBytes(), archive);
                sbom = Optional.of(target);
            }
            return new ExecutableArchive(archive, folder, sbom, count);
        } catch (IOException e) {
            folder.close();
            throw new InputException("Cannot read " + archive + ": " + e.getMessage(), e);
        } catch (InputException | RuntimeException e) {
            folder.close();
            throw e;
        }
    }

    /** The CycloneDX SBOM packaged in the archive, if there is one. */
    public Optional<Path> embeddedSbom() {
        return sbom;
    }

    public int nestedJarCount() {
        return nestedJarCount;
    }

    @Override
    public Optional<Path> jarFor(Coordinates coordinates) {
        return nestedJars.jarFor(coordinates);
    }

    @Override
    public String description() {
        return nestedJarCount + (nestedJarCount == 1 ? " nested jar of " : " nested jars of ") + archive.getFileName();
    }

    @Override
    public void close() {
        folder.close();
    }

    /**
     * Where a nested jar is copied: directly in {@code lib}, under its file name (kept for matching
     * {@code artifactId-version.jar}) with every character other than letters, digits, '.', '_' and
     * '-' replaced, so no separator or drive survives. Zip Slip protection.
     *
     * @param lib an absolute, normalised folder
     * @throws InputException if the result would not be a direct child of {@code lib}; unreachable with
     *                        the replacement above, kept as the explicit containment check
     */
    static Path nestedJarTarget(Path lib, String entryName, int index) throws InputException {
        String safeName = UNSAFE.matcher(entryName.substring(entryName.lastIndexOf('/') + 1)).replaceAll("_");
        Path target = lib.resolve(safeName).normalize();
        if (Files.exists(target)) {
            target = lib.resolve(index + "-" + safeName).normalize(); // two entries with the same file name
        }
        if (!target.startsWith(lib) || !lib.equals(target.getParent())) {
            throw new InputException("Unsafe nested jar name in the archive: " + entryName);
        }
        return target;
    }

    private static boolean isDirectChild(String name) {
        for (String prefix : LIB_FOLDERS) {
            if (name.startsWith(prefix) && name.indexOf('/', prefix.length()) < 0) {
                return true;
            }
        }
        return false;
    }

    private static Optional<String> sbomEntry(JarFile jar) throws IOException {
        Manifest manifest = jar.getManifest();
        if (manifest != null) {
            String location = manifest.getMainAttributes().getValue(new Attributes.Name("Sbom-Location"));
            if (location != null && jar.getEntry(location.strip()) != null) {
                return Optional.of(location.strip());
            }
        }
        return SBOM_FALLBACKS.stream().filter(name -> jar.getEntry(name) != null).findFirst();
    }

    /** Copies one entry, counting the bytes actually written (the size in the zip header can lie). */
    private static long copy(JarFile jar, ZipEntry entry, Path target, long maxBytes, Path archive)
            throws IOException, InputException {
        long written = 0;
        byte[] buffer = new byte[64 * 1024];
        try (InputStream in = jar.getInputStream(entry); OutputStream out = Files.newOutputStream(target)) {
            int n;
            while ((n = in.read(buffer)) > 0) {
                written += n;
                if (written > maxBytes) {
                    throw new InputException(entry.getName() + " in " + archive.getFileName() + " is larger than "
                            + (maxBytes >> 20) + " MiB");
                }
                out.write(buffer, 0, n);
            }
        }
        return written;
    }

    private static void deleteQuietly(Path folder) {
        try (Stream<Path> files = Files.walk(folder)) {
            List<Path> all = new ArrayList<>(files.sorted(Comparator.reverseOrder()).toList());
            for (Path p : all) {
                Files.deleteIfExists(p);
            }
        } catch (IOException | UncheckedIOException e) {
            // a temporary folder; nothing else to do
        }
    }
}
