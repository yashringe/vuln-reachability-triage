package io.github.yashringe.reachability.domain.service;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Maven version ordering, following the rules of Maven's {@code ComparableVersion}:
 * "2.0-beta9" &lt; "2.0-rc1" &lt; "2.0" &lt; "2.0.1", "1.10" &gt; "1.9", "1.0" == "1.0.0" == "1.0.RELEASE".
 * <p>
 * Comparing version strings lexically gets "2.9" vs "2.10" wrong, which would silently mark a
 * patched version as vulnerable or the other way round.
 */
public final class MavenVersion implements Comparable<MavenVersion> {

    /** Known qualifiers in order; "" is a plain release. Unknown qualifiers sort after these, alphabetically. */
    private static final Map<String, Integer> QUALIFIERS = Map.ofEntries(
            Map.entry("alpha", 0), Map.entry("a", 0),
            Map.entry("beta", 1), Map.entry("b", 1),
            Map.entry("milestone", 2), Map.entry("m", 2),
            Map.entry("rc", 3), Map.entry("cr", 3),
            Map.entry("snapshot", 4),
            Map.entry("", 5), Map.entry("ga", 5), Map.entry("final", 5), Map.entry("release", 5),
            Map.entry("sp", 6));

    private sealed interface Item permits NumberItem, TextItem {
    }

    private record NumberItem(BigInteger value) implements Item {
    }

    private record TextItem(String value) implements Item {
    }

    private final String text;
    private final List<Item> items;

    private MavenVersion(String text, List<Item> items) {
        this.text = text;
        this.items = items;
    }

    public static MavenVersion parse(String version) {
        if (version == null || version.isBlank()) {
            throw new IllegalArgumentException("version must not be empty");
        }
        String v = version.strip().toLowerCase(Locale.ROOT);
        List<Item> items = new ArrayList<>();
        StringBuilder token = new StringBuilder();
        Boolean digits = null;
        for (char c : v.toCharArray()) {
            boolean separator = c == '.' || c == '-' || c == '_' || c == '+';
            boolean isDigit = Character.isDigit(c);
            if (separator || (digits != null && !token.isEmpty() && digits != isDigit)) {
                add(items, token, digits);
                token.setLength(0);
                digits = null;
                if (separator) {
                    continue;
                }
            }
            token.append(c);
            digits = isDigit;
        }
        add(items, token, digits);
        // Trailing zeros and release markers carry no meaning: 1.0.0 == 1 == 1.0.final
        while (!items.isEmpty() && isNull(items.getLast())) {
            items.removeLast();
        }
        return new MavenVersion(version.strip(), List.copyOf(items));
    }

    /** Aliases are stored under one name, so that equal versions also have equal hash codes. */
    private static final Map<String, String> CANONICAL = Map.of(
            "a", "alpha", "b", "beta", "m", "milestone", "cr", "rc", "ga", "", "final", "", "release", "");

    private static void add(List<Item> items, StringBuilder token, Boolean digits) {
        if (token.isEmpty()) {
            return;
        }
        String t = token.toString();
        items.add(Boolean.TRUE.equals(digits) ? new NumberItem(new BigInteger(t))
                : new TextItem(CANONICAL.getOrDefault(t, t)));
    }

    private static boolean isNull(Item item) {
        return switch (item) {
            case NumberItem n -> n.value().signum() == 0;
            case TextItem t -> QUALIFIERS.getOrDefault(t.value(), -1) == 5;
        };
    }

    @Override
    public int compareTo(MavenVersion other) {
        int size = Math.max(items.size(), other.items.size());
        for (int i = 0; i < size; i++) {
            Item a = i < items.size() ? items.get(i) : null;
            Item b = i < other.items.size() ? other.items.get(i) : null;
            int result = compare(a, b);
            if (result != 0) {
                return result;
            }
        }
        return 0;
    }

    private static int compare(Item a, Item b) {
        if (a == null && b == null) {
            return 0;
        }
        if (a == null) {
            return -compare(b, null);
        }
        if (b == null) {
            // Missing part counts as 0 / release: 1.0.1 > 1.0, but 1.0-rc1 < 1.0
            return switch (a) {
                case NumberItem n -> n.value().signum();
                case TextItem t -> Integer.compare(rank(t.value()), 5);
            };
        }
        if (a instanceof NumberItem x && b instanceof NumberItem y) {
            return x.value().compareTo(y.value());
        }
        if (a instanceof NumberItem) {
            return 1; // 1.0.1 > 1.0-rc
        }
        if (b instanceof NumberItem) {
            return -1;
        }
        String x = ((TextItem) a).value();
        String y = ((TextItem) b).value();
        int byRank = Integer.compare(rank(x), rank(y));
        if (byRank != 0) {
            return byRank;
        }
        return x.compareTo(y); // same rank: equal for known qualifiers (canonical names), alphabetical otherwise
    }

    private static int rank(String qualifier) {
        return QUALIFIERS.getOrDefault(qualifier, 7);
    }

    public boolean isBefore(MavenVersion other) {
        return compareTo(other) < 0;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof MavenVersion other && compareTo(other) == 0;
    }

    @Override
    public int hashCode() {
        return items.hashCode();
    }

    @Override
    public String toString() {
        return text;
    }
}
