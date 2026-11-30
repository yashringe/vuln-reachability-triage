package io.github.yashringe.reachability.domain.model;

/**
 * A method in JVM terms: owner in internal form ({@code org/apache/x/Foo}), name, descriptor.
 */
public record MethodRef(String owner, String name, String descriptor) {

    /** {@code org.apache.x.Foo.bar(String)} for people. */
    public String display() {
        return owner.replace('/', '.') + "." + name + "(" + parameters() + ")";
    }

    private String parameters() {
        if (descriptor == null || !descriptor.startsWith("(")) {
            return "";
        }
        String params = descriptor.substring(1, descriptor.indexOf(')'));
        StringBuilder out = new StringBuilder();
        int i = 0;
        while (i < params.length()) {
            int dims = 0;
            while (params.charAt(i) == '[') {
                dims++;
                i++;
            }
            String type;
            char c = params.charAt(i);
            if (c == 'L') {
                int end = params.indexOf(';', i);
                String full = params.substring(i + 1, end);
                type = full.substring(full.lastIndexOf('/') + 1);
                i = end + 1;
            } else {
                type = switch (c) {
                    case 'Z' -> "boolean";
                    case 'B' -> "byte";
                    case 'C' -> "char";
                    case 'S' -> "short";
                    case 'I' -> "int";
                    case 'J' -> "long";
                    case 'F' -> "float";
                    case 'D' -> "double";
                    default -> "?";
                };
                i++;
            }
            if (!out.isEmpty()) {
                out.append(", ");
            }
            out.append(type).append("[]".repeat(dims));
        }
        return out.toString();
    }
}
