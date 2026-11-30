package io.github.yashringe.reachability.adapter.out.sbom;

import io.github.yashringe.reachability.domain.model.Coordinates;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Optional;

/** Parses Maven package URLs: {@code pkg:maven/org.yaml/snakeyaml@1.33?type=jar}. */
final class PackageUrl {

    private PackageUrl() {
    }

    /** Empty for other ecosystems; throws for a Maven purl that is malformed. */
    static Optional<Coordinates> maven(String purl) {
        if (purl == null || !purl.regionMatches(true, 0, "pkg:maven/", 0, 10)) {
            return Optional.empty();
        }
        String rest = purl.substring(10);
        int hash = rest.indexOf('#');
        if (hash >= 0) {
            rest = rest.substring(0, hash);
        }
        String qualifiers = "";
        int question = rest.indexOf('?');
        if (question >= 0) {
            qualifiers = rest.substring(question + 1);
            rest = rest.substring(0, question);
        }
        int at = rest.lastIndexOf('@');
        int slash = rest.lastIndexOf('/');
        if (at < 0 || slash < 0 || slash > at) {
            throw new IllegalArgumentException("Maven purl needs namespace, name and version: " + purl);
        }
        for (String qualifier : qualifiers.split("&")) {
            String lower = qualifier.toLowerCase(Locale.ROOT);
            if (lower.startsWith("type=") && !lower.equals("type=jar") && !lower.equals("type=bundle")) {
                return Optional.empty(); // poms and other packaging types have no code to analyse
            }
        }
        return Optional.of(new Coordinates(decode(rest.substring(0, slash)), decode(rest.substring(slash + 1, at)),
                decode(rest.substring(at + 1))));
    }

    /** Percent-decoding only; unlike URLDecoder it keeps '+', which is common in versions. */
    static String decode(String text) {
        if (text.indexOf('%') < 0) {
            return text;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '%' && i + 2 < text.length()) {
                int hi = Character.digit(text.charAt(i + 1), 16);
                int lo = Character.digit(text.charAt(i + 2), 16);
                if (hi < 0 || lo < 0) {
                    throw new IllegalArgumentException("Invalid percent-encoding in " + text);
                }
                out.write(hi * 16 + lo);
                i += 2;
            } else if (c == '%') {
                throw new IllegalArgumentException("Invalid percent-encoding in " + text);
            } else {
                byte[] bytes = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                out.write(bytes, 0, bytes.length);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }
}
