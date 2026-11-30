package io.github.yashringe.reachability.domain.service;

import io.github.yashringe.reachability.domain.model.Advisory;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Helpers for lists of advisories. */
public final class Advisories {

    private Advisories() {
    }

    /**
     * Removes advisories that describe the same vulnerability under another id (a GHSA and a
     * CVE record that alias each other). The first one wins, so callers sort GHSA ids first.
     */
    public static List<Advisory> distinct(Collection<Advisory> advisories) {
        Set<String> seen = new HashSet<>();
        List<Advisory> result = new ArrayList<>();
        for (Advisory advisory : advisories) {
            Set<String> ids = new HashSet<>();
            ids.add(advisory.id().toUpperCase(Locale.ROOT));
            advisory.aliases().forEach(a -> ids.add(a.toUpperCase(Locale.ROOT)));
            boolean duplicate = ids.stream().anyMatch(seen::contains);
            seen.addAll(ids);
            if (!duplicate) {
                result.add(advisory);
            }
        }
        return List.copyOf(result);
    }
}
