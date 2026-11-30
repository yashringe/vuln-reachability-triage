package io.github.yashringe.reachability.adapter.out.bytecode;

import java.util.HashMap;
import java.util.Map;

/** Shares equal strings: class and method names repeat millions of times in a large classpath. */
final class Interner {

    private final Map<String, String> pool = new HashMap<>();

    synchronized String intern(String value) {
        String existing = pool.putIfAbsent(value, value);
        return existing == null ? value : existing;
    }
}
