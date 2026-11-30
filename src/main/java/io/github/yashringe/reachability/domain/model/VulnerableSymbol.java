package io.github.yashringe.reachability.domain.model;

import java.util.Objects;

/**
 * A method whose execution is required to exploit a vulnerability, e.g. Log4Shell needs
 * {@code JndiLookup.lookup}.
 *
 * @param className binary name with dots, e.g. {@code org.apache.logging.log4j.core.lookup.JndiLookup}
 * @param method    method name; {@code <init>} for a constructor
 * @param source    who said so: a reviewed catalog entry or a model suggestion
 */
public record VulnerableSymbol(String className, String method, Source source) {

    public enum Source { CATALOG, MODEL }

    public VulnerableSymbol {
        Objects.requireNonNull(source, "source");
        if (className == null || !className.matches("[A-Za-z_$][\\w$]*(\\.[A-Za-z_$][\\w$]*)*")) {
            throw new IllegalArgumentException("Invalid class name: " + className);
        }
        if (method == null || !method.matches("<init>|<clinit>|[A-Za-z_$][\\w$]*")) {
            throw new IllegalArgumentException("Invalid method name: " + method);
        }
    }

    public String internalClassName() {
        return className.replace('.', '/');
    }

    public boolean matches(MethodRef ref) {
        return ref.owner().equals(internalClassName()) && ref.name().equals(method);
    }

    public String display() {
        return className + "." + method;
    }
}
