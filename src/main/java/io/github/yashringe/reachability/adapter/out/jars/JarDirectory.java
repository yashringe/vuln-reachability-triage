package io.github.yashringe.reachability.adapter.out.jars;

import io.github.yashringe.reachability.application.port.ArtifactResolver;
import io.github.yashringe.reachability.domain.model.Coordinates;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * A folder of jars, for example from {@code mvn dependency:copy-dependencies} or a Gradle copy task.
 * A jar is found by its file name ({@code artifactId-version.jar}) or, if it was renamed, by the
 * {@code META-INF/maven/.../pom.properties} that Maven writes into every jar it builds.
 * <p>
 * Subfolders are searched four levels deep, so the root of a multi-module build finds the
 * modules' own jars ({@code module/target/module-1.0.jar}, {@code module/build/libs/module-1.0.jar}).
 */
public final class JarDirectory implements ArtifactResolver {

    private static final int MAX_JARS = 20_000;
    private static final int DEPTH = 4;
    /** Jars with these classifiers carry the same pom.properties as the real jar but no usable classes. */
    private static final Pattern NOT_CODE = Pattern.compile(".*-(sources|javadoc|test-sources|tests)\\.jar");

    private final Path root;
    private Map<String, Path> byFileName;
    private Map<Coordinates, Path> byPomProperties;

    public JarDirectory(Path root) {
        this.root = root.toAbsolutePath().normalize();
    }

    @Override
    public synchronized Optional<Path> jarFor(Coordinates c) {
        if (byFileName == null) {
            index();
        }
        Path jar = byFileName.get(c.artifactId() + "-" + c.version() + ".jar");
        return Optional.ofNullable(jar != null ? jar : byPomProperties.get(c));
    }

    @Override
    public String description() {
        return "jar folder " + root + (Files.isDirectory(root) ? "" : " (missing)");
    }

    private void index() {
        byFileName = new HashMap<>();
        byPomProperties = new HashMap<>();
        if (!Files.isDirectory(root)) {
            return;
        }
        List<Path> jars;
        try (Stream<Path> files = Files.walk(root, DEPTH)) {
            jars = files.filter(p -> Files.isRegularFile(p) && p.getFileName().toString().endsWith(".jar"))
                    .sorted()
                    .limit(MAX_JARS)
                    .toList();
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot list jars in " + root, e);
        }
        for (Path jar : jars) {
            String name = jar.getFileName().toString();
            byFileName.putIfAbsent(name, jar);
            if (!NOT_CODE.matcher(name).matches()) {
                pomCoordinates(jar).ifPresent(c -> byPomProperties.putIfAbsent(c, jar));
            }
        }
    }

    /** Coordinates from the single {@code pom.properties} of a jar, if it has exactly one. */
    static Optional<Coordinates> pomCoordinates(Path jar) {
        try (ZipFile zip = new ZipFile(jar.toFile())) {
            List<? extends ZipEntry> poms = zip.stream()
                    .filter(e -> e.getName().startsWith("META-INF/maven/") && e.getName().endsWith("/pom.properties"))
                    .limit(2)
                    .toList();
            if (poms.size() != 1 || poms.getFirst().getSize() > 64 * 1024) {
                return Optional.empty(); // shaded jars carry several; then the file name has to do
            }
            Properties properties = new Properties();
            try (InputStream in = zip.getInputStream(poms.getFirst())) {
                properties.load(in);
            }
            return Optional.of(new Coordinates(properties.getProperty("groupId"), properties.getProperty("artifactId"),
                    properties.getProperty("version")));
        } catch (IOException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
