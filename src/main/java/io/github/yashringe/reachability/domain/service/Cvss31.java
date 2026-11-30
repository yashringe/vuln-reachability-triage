package io.github.yashringe.reachability.domain.service;

import java.util.HashMap;
import java.util.Map;
import java.util.OptionalDouble;

/**
 * CVSS v3.1 base score from a vector such as {@code CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H}
 * (Log4Shell, 10.0). OSV publishes vectors, not scores. Formula and constants from the FIRST
 * specification, section 7.
 */
public final class Cvss31 {

    private Cvss31() {
    }

    public static OptionalDouble baseScore(String vector) {
        if (vector == null || !(vector.startsWith("CVSS:3.1/") || vector.startsWith("CVSS:3.0/"))) {
            return OptionalDouble.empty();
        }
        Map<String, String> m = new HashMap<>();
        for (String part : vector.substring(9).split("/")) {
            String[] kv = part.split(":", 2);
            if (kv.length == 2) {
                m.put(kv[0], kv[1]);
            }
        }
        try {
            boolean changed = "C".equals(require(m, "S"));
            double av = switch (require(m, "AV")) {
                case "N" -> 0.85;
                case "A" -> 0.62;
                case "L" -> 0.55;
                case "P" -> 0.2;
                default -> throw new IllegalArgumentException("AV");
            };
            double ac = switch (require(m, "AC")) {
                case "L" -> 0.77;
                case "H" -> 0.44;
                default -> throw new IllegalArgumentException("AC");
            };
            double pr = switch (require(m, "PR")) {
                case "N" -> 0.85;
                case "L" -> changed ? 0.68 : 0.62;
                case "H" -> changed ? 0.5 : 0.27;
                default -> throw new IllegalArgumentException("PR");
            };
            double ui = switch (require(m, "UI")) {
                case "N" -> 0.85;
                case "R" -> 0.62;
                default -> throw new IllegalArgumentException("UI");
            };
            double iss = 1 - (1 - impact(require(m, "C"))) * (1 - impact(require(m, "I"))) * (1 - impact(require(m, "A")));
            double impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
            double exploitability = 8.22 * av * ac * pr * ui;
            if (impact <= 0) {
                return OptionalDouble.of(0.0);
            }
            double base = changed ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
            return OptionalDouble.of(roundUp(base));
        } catch (IllegalArgumentException e) {
            return OptionalDouble.empty();
        }
    }

    private static double impact(String value) {
        return switch (value) {
            case "H" -> 0.56;
            case "L" -> 0.22;
            case "N" -> 0.0;
            default -> throw new IllegalArgumentException("impact");
        };
    }

    private static String require(Map<String, String> metrics, String key) {
        String value = metrics.get(key);
        if (value == null) {
            throw new IllegalArgumentException(key);
        }
        return value;
    }

    /** "Roundup" as defined in CVSS 3.1 Appendix A, avoiding floating point surprises. */
    static double roundUp(double value) {
        long scaled = Math.round(value * 100_000);
        if (scaled % 10_000 == 0) {
            return scaled / 100_000.0;
        }
        return (Math.floor(scaled / 10_000.0) + 1) / 10.0;
    }
}
