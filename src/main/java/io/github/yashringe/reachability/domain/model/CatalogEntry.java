package io.github.yashringe.reachability.domain.model;

import java.util.List;
import java.util.Objects;

/**
 * A reviewed statement about which code a vulnerability needs.
 *
 * @param ids              advisory ids this entry covers (CVE and GHSA)
 * @param packageName      Maven package "groupId:artifactId"
 * @param symbols          methods that must run for the vulnerability to be exploited
 * @param callGraphSound   true if the vulnerable code can only run through ordinary calls, so a
 *                         missing call path is meaningful; false if reflection, deserialization or
 *                         configuration can trigger it without one
 * @param note             short explanation for people reading the report
 */
public record CatalogEntry(List<String> ids, String packageName, List<VulnerableSymbol> symbols,
                           boolean callGraphSound, String note) {

    public CatalogEntry {
        ids = List.copyOf(ids);
        symbols = List.copyOf(symbols);
        Objects.requireNonNull(packageName, "packageName");
        note = note == null ? "" : note;
        if (ids.isEmpty() || symbols.isEmpty()) {
            throw new IllegalArgumentException("A catalog entry needs at least one id and one symbol");
        }
        if (symbols.stream().anyMatch(s -> s.source() != VulnerableSymbol.Source.CATALOG)) {
            throw new IllegalArgumentException("Catalog symbols must have source CATALOG");
        }
    }

    public boolean covers(Advisory advisory) {
        return advisory.packageName().equals(packageName) && ids.stream().anyMatch(advisory::hasId);
    }
}
