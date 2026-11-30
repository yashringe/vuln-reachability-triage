package io.github.yashringe.reachability.adapter.out.bytecode;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipFile;

/** A small cache of open jars, so classes can be read lazily without reopening a jar each time. */
final class ZipFiles implements AutoCloseable {

    private static final int MAX_OPEN = 32;

    private final Map<Path, ZipFile> open = new LinkedHashMap<>(16, 0.75f, true) {
        @java.io.Serial
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(Map.Entry<Path, ZipFile> eldest) {
            if (size() > MAX_OPEN) {
                closeQuietly(eldest.getValue());
                return true;
            }
            return false;
        }
    };

    synchronized ZipFile open(Path jar) throws IOException {
        try {
            return open.computeIfAbsent(jar, path -> {
                try {
                    return new ZipFile(path.toFile());
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            });
        } catch (UncheckedIOException e) {
            throw e.getCause();
        }
    }

    @Override
    public synchronized void close() {
        open.values().forEach(ZipFiles::closeQuietly);
        open.clear();
    }

    private static void closeQuietly(ZipFile zip) {
        try {
            zip.close();
        } catch (IOException ignored) {
            // nothing useful to do: the file was only read
        }
    }
}
