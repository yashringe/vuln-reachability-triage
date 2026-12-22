package io.github.yashringe.reachability.adapter.out.bytecode;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Lists and reads class files in directories and jars, with size limits. */
final class ClassFiles {

    static final int MAX_CLASS_FILE_BYTES = 8 * 1024 * 1024;

    private ClassFiles() {
    }

    /** Where the bytes of one class come from. */
    sealed interface Location permits FileLocation, JarLocation {
    }

    record FileLocation(Path file) implements Location {
    }

    record JarLocation(Path jar, String entry) implements Location {
    }

    static boolean isClassEntry(String name) {
        return name.endsWith(".class")
                && !name.startsWith("META-INF/")          // multi-release variants: the base version is used
                && !name.endsWith("module-info.class")
                && !name.endsWith("package-info.class");
    }

    /** At most {@code limit + 1} locations, so the caller can tell that the limit was exceeded. */
    static List<Location> list(Path root, int limit) throws IOException {
        List<Location> result = new ArrayList<>();
        if (Files.isDirectory(root)) {
            try (Stream<Path> files = Files.walk(root)) { // does not follow symbolic links
                for (Path file : (Iterable<Path>) files::iterator) {
                    String relative = root.relativize(file).toString().replace('\\', '/');
                    if (Files.isRegularFile(file) && isClassEntry(relative)) {
                        result.add(new FileLocation(file));
                        if (result.size() > limit) {
                            break; // the caller reports the limit
                        }
                    }
                }
            }
            return result;
        }
        try (ZipFile zip = new ZipFile(root.toFile())) {
            // In a Spring Boot jar or war only BOOT-INF/classes (WEB-INF/classes) is application code;
            // the classes at the root are the Spring Boot launcher.
            String prefix = classesFolder(zip).orElse("");
            var entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (!entry.isDirectory() && name.startsWith(prefix) && isClassEntry(name.substring(prefix.length()))) {
                    result.add(new JarLocation(root, name));
                    if (result.size() > limit) {
                        break; // the caller reports the limit
                    }
                }
            }
        }
        return result;
    }

    /** {@code BOOT-INF/classes/} or {@code WEB-INF/classes/} if the jar is an executable archive. */
    static Optional<String> classesFolder(ZipFile zip) {
        return zip.stream().map(ZipEntry::getName)
                .filter(name -> name.startsWith("BOOT-INF/classes/") || name.startsWith("WEB-INF/classes/"))
                .findFirst()
                .map(name -> name.substring(0, name.indexOf("/classes/") + "/classes/".length()));
    }

    static byte[] read(Location location, ZipFiles zips) throws IOException {
        return switch (location) {
            case FileLocation f -> {
                if (Files.size(f.file()) > MAX_CLASS_FILE_BYTES) {
                    throw new IOException("class file too large: " + f.file());
                }
                yield Files.readAllBytes(f.file());
            }
            case JarLocation j -> {
                ZipFile zip = zips.open(j.jar());
                ZipEntry entry = zip.getEntry(j.entry());
                if (entry == null) {
                    throw new IOException("entry disappeared: " + j.entry());
                }
                try (InputStream in = zip.getInputStream(entry)) {
                    byte[] bytes = in.readNBytes(MAX_CLASS_FILE_BYTES + 1);
                    if (bytes.length > MAX_CLASS_FILE_BYTES) {
                        throw new IOException("class file too large: " + j.entry());
                    }
                    yield bytes;
                }
            }
        };
    }
}
