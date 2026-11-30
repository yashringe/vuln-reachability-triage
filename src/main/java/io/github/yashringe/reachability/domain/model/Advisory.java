package io.github.yashringe.reachability.domain.model;

import java.util.List;
import java.util.Objects;

/**
 * A vulnerability affecting one package.
 *
 * @param id       OSV id, usually a GitHub advisory id (GHSA-...)
 * @param aliases  other ids, typically the CVE
 * @param ranges   affected ranges for this package
 * @param versions explicitly listed affected versions (OSV lists them in addition to ranges)
 */
public record Advisory(
        String id,
        List<String> aliases,
        String summary,
        String details,
        Severity severity,
        Double score,
        String packageName,
        List<VersionRange> ranges,
        List<String> versions,
        List<String> references) {

    public Advisory {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(packageName, "packageName");
        aliases = aliases == null ? List.of() : List.copyOf(aliases);
        ranges = ranges == null ? List.of() : List.copyOf(ranges);
        versions = versions == null ? List.of() : List.copyOf(versions);
        references = references == null ? List.of() : List.copyOf(references);
        summary = summary == null ? "" : summary;
        details = details == null ? "" : details;
        severity = severity == null ? Severity.UNKNOWN : severity;
    }

    /** The CVE id if there is one, otherwise the OSV id. */
    public String displayId() {
        return aliases.stream().filter(a -> a.startsWith("CVE-")).findFirst().orElse(id);
    }

    public boolean hasId(String anyId) {
        return id.equalsIgnoreCase(anyId) || aliases.stream().anyMatch(a -> a.equalsIgnoreCase(anyId));
    }
}
