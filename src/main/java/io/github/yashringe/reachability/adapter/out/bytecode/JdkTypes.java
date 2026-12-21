package io.github.yashringe.reachability.adapter.out.bytecode;

import java.util.Set;
import java.util.stream.Collectors;

/**
 * Packages of the Java runtime the tool runs on. Classes in them come with every JVM, so a call
 * to one of them is not a call into a dependency jar that might be missing.
 */
final class JdkTypes {

    private static final Set<String> PACKAGES = ModuleLayer.boot().modules().stream()
            .filter(m -> m.getClassLoader() == null || m.getClassLoader() == ClassLoader.getPlatformClassLoader())
            .flatMap(m -> m.getPackages().stream())
            .map(p -> p.replace('.', '/'))
            .collect(Collectors.toUnmodifiableSet());

    private JdkTypes() {
    }

    /** @param internalName a class name with slashes, as in class files, or an array descriptor */
    static boolean isJdk(String internalName) {
        if (internalName.startsWith("[")) {
            return true; // arrays only have Object's methods and clone()
        }
        int slash = internalName.lastIndexOf('/');
        return slash > 0 && PACKAGES.contains(internalName.substring(0, slash));
    }
}
